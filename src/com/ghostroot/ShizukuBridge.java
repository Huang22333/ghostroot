package com.ghostroot;

import android.content.Context;
import android.content.pm.PackageManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.function.Consumer;

import rikka.shizuku.Shizuku;

/**
 * GhostRoot —— Shizuku 桥接层。
 *
 * 【为什么必须走 Shizuku】漏洞的泄漏层依赖 tracefs 动态 kprobe，执行者必须同时满足：
 *   gid=3012(readtracefs)、域 u:r:shell:s0、seccomp=0。
 *   普通 App（untrusted_app）三项全不满足；Shizuku 转发的身份与 adb shell 等价。
 *
 * 【为什么 khleak 必须脱离 App 进程生命周期（v1.3 关键改动）】
 *   khleak 在「抢页失败但 UAF 窗口已开」时会进入自锁挂起（comm 改成 khleak-park，
 *   不回收子进程、不退出）。此时**任何**对它的 kill 都会让僵尸被 init 回收，
 *   触发 rb_erase 拿别人的空闲页做旋转写回 → kernel panic。
 *   实测：v1.2 直接把 khleak 挂在 Shizuku 的 remoteProcess 上，用户杀掉 App 进程后
 *   Shizuku 连带销毁子进程 → 立刻 panic。
 *   ⇒ 现在一律用 setsid + nohup 起在独立会话里，stdout/stderr 重定向到文件，
 *     App 只 tail 文件。App 死、Shizuku 重启都不影响 khleak 存活。
 *   ⇒ 另有一个守护层：脚本里先 fork 一个 supervisor，父进程写 .supervisor.pid，
 *     子进程真正跑 khleak；App 只看文件，从不持有进程句柄。
 */
public class ShizukuBridge {

    /** khleak 自锁挂起专用退出码 */
    public static final int EXIT_SELF_LOCKED = -233;
    /** 任务仍在后台运行（文件还没写出结束标记） */
    public static final int EXIT_RUNNING = -234;
    /** 结果未知：任务没写出 rc、也没被正常读到 —— 绝不能当作成功 */
    public static final int EXIT_UNKNOWN = -235;

    private final Context ctx;

    public ShizukuBridge(Context c) {
        this.ctx = c;
    }

    public boolean isInstalled() {
        try {
            ctx.getPackageManager().getPackageInfo("moe.shizuku.privileged.api", 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    public boolean isRunning() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    public boolean isGranted() {
        try {
            return Shizuku.pingBinder() && !Shizuku.isPreV11()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Shizuku 服务 uid：2000=shell（正常）/ 0=Shizuku 自身是 root（本工具多余）/ -1=未连通
     */
    public int serverUid() {
        try {
            if (!Shizuku.pingBinder()) return -1;
            if (Shizuku.isPreV11()) return -1;
            return Shizuku.getUid();
        } catch (Throwable t) {
            return -1;
        }
    }

    /** 短命令：同步执行，逐行回调。用于 id/getprop/ls 这类瞬时命令，不跑 khleak。 */
    public int exec(String[] cmd, Consumer<String> onLine) {
        Process p = null;
        try {
            p = shizukuNewProcess(cmd);
            if (p == null) {
                onLine.accept("Shizuku newProcess 不可用（API 变更）");
                return -1;
            }
            final Process proc = p;
            Thread t1 = new Thread(() -> pump(proc.getInputStream(), onLine));
            Thread t2 = new Thread(() -> pump(proc.getErrorStream(), onLine));
            t1.start();
            t2.start();
            int rc = waitExit(proc);
            t1.join(1500);
            t2.join(1500);
            return rc;
        } catch (Throwable e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            onLine.accept("异常: " + c);
            return -1;
        } finally {
            // 只用于瞬时短命令，这里 kill 是安全的（不含 khleak）
            if (p != null) try { p.destroy(); } catch (Throwable ignored) {}
        }
    }

    /** 带 stdin 的短命令（写文件用），如 cat > path。 */
    public int execWithStdin(String[] cmd, byte[] stdin, Consumer<String> onLine) {
        Process p = null;
        try {
            p = shizukuNewProcess(cmd);
            if (p == null) {
                onLine.accept("Shizuku newProcess 不可用（API 变更）");
                return -1;
            }
            try (OutputStream os = p.getOutputStream()) {
                if (stdin != null) os.write(stdin);
            } catch (Throwable ignored) {
            }
            final Process proc = p;
            Thread t1 = new Thread(() -> pump(proc.getInputStream(), onLine));
            Thread t2 = new Thread(() -> pump(proc.getErrorStream(), onLine));
            t1.start();
            t2.start();
            int rc = waitExit(proc);
            t1.join(1500);
            t2.join(1500);
            return rc;
        } catch (Throwable e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            onLine.accept("异常: " + c);
            return -1;
        } finally {
            if (p != null) try { p.destroy(); } catch (Throwable ignored) {}
        }
    }

    /**
     * 【khleak 专用】脱离 App 生命周期启动。
     *
     * 生成一个脚本：
     *   setsid nohup sh -c '... khleak ... > out 2>&1; echo $? > rc' &
     * 立刻返回，不持有任何进程句柄 —— 之后 App 怎么死都不会波及 khleak。
     * 输出、退出码、PID 全部落文件，由 {@link TaskLog} 轮询。
     *
     * @return 启动是否成功（不代表任务成功）
     */
    /**
     * 脱离 App 生命周期启动一个任务。
     *
     * ★ 实现要点（踩过的坑）：内层脚本必须**写成文件**再 `sh 文件` 执行，
     *   绝不能拼进 `sh -c '...'` —— 外层单引号会和命令自身的单引号互相破坏：
     *   参数不含空格时碰巧能跑（root --len 8000），含空格时命令被拆断
     *   （su -c "ksud late-load ..."），`> out` 重定向被甩出命令外，
     *   .out 文件永远不创建 → ENOENT → 上层误判"任务没跑"。
     */
    public boolean startDetached(String[] cmd, TaskLog log) {
        String scriptFile = log.scriptPath();
        String inner = "echo $$ > " + log.pidPath() + "\n"
                + shellJoin(cmd) + " > " + log.outPath() + " 2>&1\n"
                + "echo $? > " + log.rcPath() + "\n"
                + "rm -f " + log.runningPath() + "\n";
        try (java.io.FileOutputStream fos = new java.io.FileOutputStream(scriptFile)) {
            fos.write(inner.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (Throwable t) {
            return false;
        }
        // 外层：无任何引号（路径是我们自己的，无空格），setsid 独立会话
        String outer = "rm -f " + log.outPath() + " " + log.rcPath() + " " + log.pidPath() + "; "
                + ": > " + log.runningPath() + "; "
                + "setsid nohup sh " + scriptFile + " >/dev/null 2>&1 &";
        int rc = exec(new String[]{"sh", "-c", outer}, line -> { /* 忽略 */ });
        return rc == 0;
    }

    /** POSIX 安全拼接（单引号包裹并转义内部单引号） */
    private static String shellJoin(String[] cmd) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cmd.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append('\'').append(cmd[i].replace("'", "'\\''")).append('\'');
        }
        return sb.toString();
    }

    private Process shizukuNewProcess(String[] cmd) throws Exception {
        java.lang.reflect.Method m = Shizuku.class.getDeclaredMethod(
                "newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        return (Process) m.invoke(null, cmd, null, null);
    }

    /**
     * 等进程退出。
     * ⚠ ShizukuRemoteProcess.exitValue() 未结束时抛的是 IllegalArgumentException
     *   （"process hasn't exited"），不是规范的 IllegalThreadStateException —— 两个都要接。
     */
    private int waitExit(Process proc) throws InterruptedException {
        while (true) {
            try {
                return proc.exitValue();
            } catch (IllegalThreadStateException ignored) {
                // 仍在运行
            } catch (IllegalArgumentException ignored) {
                // ShizukuRemoteProcess 的实际行为
            }
            Thread.sleep(120);
        }
    }

    private void pump(InputStream in, Consumer<String> onLine) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(in))) {
            String line;
            while ((line = r.readLine()) != null) onLine.accept(line);
        } catch (Throwable ignored) {
        }
    }

    // ══════════════════ 任务文件句柄 ══════════════════

    /**
     * 一次 detached 任务的文件落点。
     * 目录选 App 自己的外部files目录（shell 可写、App 可直接读，双向无障碍）。
     */
    public static class TaskLog {
        private final File dir;
        private final String tag;

        public TaskLog(File dir, String tag) {
            this.dir = dir;
            this.tag = tag;
        }

        public String outPath()    { return new File(dir, tag + ".out").getAbsolutePath(); }
        public String rcPath()     { return new File(dir, tag + ".rc").getAbsolutePath(); }
        public String pidPath()    { return new File(dir, tag + ".pid").getAbsolutePath(); }
        public String runningPath(){ return new File(dir, tag + ".running").getAbsolutePath(); }
        public String scriptPath()  { return new File(dir, tag + ".sh").getAbsolutePath(); }
    }
}
