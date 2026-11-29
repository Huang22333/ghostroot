package com.ghostroot;

import android.os.Handler;
import android.os.Looper;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * 后台任务运行器 —— App 只当看板，从不持有 khleak 进程句柄。
 *
 * 工作方式：
 *   1. 经 {@link ShizukuBridge#startDetached} 用 setsid 起进程，输出写文件；
 *   2. 本类按 300ms 轮询 tail 文件，增量回调新行；
 *   3. 检测到 .rc 文件 → 任务结束，返回退出码；
 *   4. 检测到自锁文案 → 标记 selfLocked，立刻停止一切后续操作（绝不 kill）。
 *
 * 为什么这样设计：见 ShizukuBridge 头部注释 —— khleak 自锁挂起时，
 * 任何 kill（包括 App 被系统回收导致的连带销毁）都会 panic。
 * 把进程从 App 的生命周期里摘出去，是唯一安全的做法。
 */
public class TaskRunner {

    /** 自锁判定文案（khleak v25 hazardfix 实测输出） */
    private static final String[] SELF_LOCK_MARKS = {
            "不回收、不退出",
            "本进程会一直挂在这里",
            "khleak-park",
            "【已停止】抢页失败"
    };

    private final ShizukuBridge bridge;
    private final File dir;
    private final Handler ui = new Handler(Looper.getMainLooper());

    private volatile boolean selfLocked = false;
    private volatile boolean cancel = false;

    public TaskRunner(ShizukuBridge bridge, File dir) {
        this.bridge = bridge;
        this.dir = dir;
    }

    public boolean isSelfLocked() { return selfLocked; }

    public void requestStop() { cancel = true; }

    /** 结果 */
    public static class Result {
        /** 哨兵：任务尚未得出确定结果，绝不能被当作成功 */
        public int rc = ShizukuBridge.EXIT_UNKNOWN;
        public boolean selfLocked;
        public List<String> lines = new ArrayList<>();
        public boolean started;
    }

    /**
     * 启动并等待任务结束（阻塞，请在工作线程调用）。
     *
     * @param cmd      要执行的命令
     * @param onLine   每行输出回调（工作线程）
     * @param onStart  进程启动成功回调
     */
    public Result run(String[] cmd, Consumer<String> onLine, Runnable onStart) {
        Result res = new Result();
        ShizukuBridge.TaskLog task = new ShizukuBridge.TaskLog(dir, "task-" + System.nanoTime());
        res.started = bridge.startDetached(cmd, task);

        if (!res.started) {
            res.rc = -1;
            return res;
        }
        if (onStart != null) onStart.run();

        RandomAccessFile raf = null;
        long pos = 0;
        String partialLine = "";
        try {
            // 等输出文件出现
            File outFile = new File(task.outPath());
            for (int i = 0; i < 100 && !outFile.exists(); i++) {
                Thread.sleep(50);
            }
            raf = new RandomAccessFile(outFile, "r");

            while (!cancel) {
                long len = raf.length();
                if (len > pos) {
                    raf.seek(pos);
                    int n = (int) (len - pos);
                    byte[] buf = new byte[n];
                    raf.readFully(buf);
                    pos = len;
                    // 关键：缓冲跨 chunk 的半行。否则中文判据会被切成两半导致匹配失效
                    String chunk = partialLine + new String(buf, "UTF-8");
                    int lastNl = chunk.lastIndexOf('\n');
                    if (lastNl < 0) {
                        partialLine = chunk;   // 整块都是半行，等下一轮
                    } else {
                        partialLine = chunk.substring(lastNl + 1);
                        for (String line : chunk.substring(0, lastNl).split("\n", -1)) {
                            if (line.isEmpty()) continue;
                            res.lines.add(line);
                            if (isSelfLock(line)) {
                                selfLocked = true;
                                res.selfLocked = true;
                            }
                            onLine.accept(line);
                        }
                    }
                }
                // 结束标记
                File rcFile = new File(task.rcPath());
                File runFlag = new File(task.runningPath());
                if (rcFile.exists() && !runFlag.exists()) {
                    // 补齐最后一点输出
                    Thread.sleep(120);
                    long l2 = raf.length();
                    if (l2 > pos) {
                        raf.seek(pos);
                        byte[] buf = new byte[(int) (l2 - pos)];
                        raf.readFully(buf);
                        String chunk = new String(buf, "UTF-8");
                        for (String line : chunk.split("\n", -1)) {
                            if (!line.isEmpty()) {
                                res.lines.add(line);
                                if (isSelfLock(line)) {
                                    selfLocked = true;
                                    res.selfLocked = true;
                                }
                                onLine.accept(line);
                            }
                        }
                    }
                    if (!partialLine.isEmpty()) {
                        res.lines.add(partialLine);
                        if (isSelfLock(partialLine)) {
                            selfLocked = true;
                            res.selfLocked = true;
                        }
                        onLine.accept(partialLine);
                        partialLine = "";
                    }
                    res.rc = readInt(rcFile, -1);
                    break;
                }
                // 自锁后不再等待（进程会永远挂着，绝不 kill）
                if (selfLocked) {
                    res.rc = ShizukuBridge.EXIT_SELF_LOCKED;
                    break;
                }
                Thread.sleep(300);
            }
            if (cancel && res.rc == ShizukuBridge.EXIT_UNKNOWN) {
                res.rc = ShizukuBridge.EXIT_RUNNING;
            }
        } catch (Throwable t) {
            res.rc = -1;
            onLine.accept("读取任务输出失败: " + t);
        } finally {
            if (raf != null) try { raf.close(); } catch (IOException ignored) {}
            deleteQuietly(new File(task.outPath()));
            deleteQuietly(new File(task.rcPath()));
            deleteQuietly(new File(task.pidPath()));
            deleteQuietly(new File(task.runningPath()));
        }
        return res;
    }

    private static boolean isSelfLock(String line) {
        for (String m : SELF_LOCK_MARKS) {
            if (line.contains(m)) return true;
        }
        return false;
    }

    private static int readInt(File f, int def) {
        try {
            String s = new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8").trim();
            return Integer.parseInt(s);
        } catch (Throwable t) {
            return def;
        }
    }

    private static void deleteQuietly(File f) {
        try { if (f.exists()) f.delete(); } catch (Throwable ignored) {}
    }
}
