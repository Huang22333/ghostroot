# GhostRoot

> CVE-2026-98260 临时 Root 工具（Android / ARM64）—— 一键提权 + 加载 KernelSU，重启即失效，不改任何分区。

**English**: A temporary root tool for Android (CVE-2026-98260, POSIX timer UAF). One-tap privilege escalation via [Shizuku](https://github.com/RikkaApps/Shizuku) shell identity, then late-load [KernelSU](https://github.com/tiann/KernelSU). Non-persistent: everything is gone after reboot. No partition is ever written.

---

## 它做什么

```
Shizuku (shell uid=2000)
   └─ khleak root --daemon        ← CVE-2026-98260：关 SELinux + 提权 uid=0 + 拉起常驻 rootd
        └─ ksud late-load          ← KernelSU 官方 late-load：加载 kernelsu.ko
             └─ su 接管（u:r:ksu:s0, FULLCAP）
```

- **临时**：root 仅存活到重启，BL 保持锁定，`verifiedbootstate=green`
- **无分区写入**：只碰 `/data`、`/proc`、`/sys`、tracefs，最坏情况是内核 panic 后重启
- **需要 Shizuku**：漏洞利用层依赖 `tracefs` kprobe，只有 shell 身份（`gid=3012 readtracefs`、`u:r:shell:s0`、`seccomp=0`）才具备这些条件

## 已验证设备

| 项 | 值 |
|---|---|
| SoC | Qualcomm SM8750 |
| 内核 | `6.6.118-android15-8-...-4k`（KMI `android15-6.6`） |
| 系统 | HyperOS 4 (Android 17) |

⚠️ **khleak 的 profile 表是按机型内核 build 硬编码的**（`ro.arch` 匹配），换机型不是"调参"能解决的——详见 `docs/khleak-reference.md`。不匹配会直接拒绝运行。

## 构建

依赖：JDK 17 + Android SDK（`build-tools;34.0.0`、`platforms;android-34`）

```bash
git clone <this-repo> && cd ghostroot
./build.sh          # 产物 build/GhostRoot.apk
```

首次构建会自动用 `keytool` 生成开发签名；发布请换自己的 keystore。

## 使用

1. 安装 [Shizuku](https://github.com/RikkaApps/Shizuku) 并启动（无线调试配对，或 adb）
2. 安装 GhostRoot，授予 Shizuku 授权
3. **重启后第一次运行**（冷机成功率最高，原因见 design-notes）→ 点「一键 Root」
4. 提权成功后 App 会自动加载 KernelSU、验证、清理

动作卡里还有两个辅助入口：

- **探测（零风险）**：`khleak task`，只读校验 KASLR slide / task_struct，不动内核
- **补救：只拉起 KernelSU**：提权成功但 KernelSU 没装上时（比如 ksud 那步出错），
  rootd 通常还活着，直接补加载，不必重跑提权

## 架构与坑（精简版，详见 docs/design-notes.md）

- **khleak 必须脱离 App 生命周期运行**（`setsid` + 输出重定向到文件）。挂在
  App 进程上时，杀 App 会连带销毁 khleak；若它正处于危险自锁态 → init 回收
  僵尸 → kernel panic。这是真实踩过的坑。
- **`khleak root` 一条命令跑完**（关 SELinux → 泄漏 → 提权 → rootd）。
  拆成两次 `plant` 会让探针残留互相污染，第一次留下的 kprobe 删不掉（EBUSY）。
- **失败判据看输出不看退出码**：`REAL_CRED_ACTIVE` / `SELinux 已变 Permissive`
  才算数；`[stream] HIT pfn=` 是页级硬判据。
- **同 boot 反复跑会烧负载预算**（150 秒上限），超了是唯一致死用法。失败后
  重启再跑，别反复重试。
- **并发实例必炸**：两个 khleak 同时操作同一批 kprobe / 同一块内核内存。

## 安全边界

| 项 | 结论 |
|---|---|
| 变砖 | 不会（不写块设备、不碰分区；BL 全程 locked） |
| 数据清空 | 不会（不触发 factory reset） |
| panic | 可能（内核竞态失败的极端情况），`CONFIG_PANIC_TIMEOUT=-1` ⇒ 需手动强制重启 |
| 未落盘数据 | panic 时会丢（`/data` 是 `nobarrier` + `discard`） |
| SELinux permissive 期间 | 防护降级，期间勿装不明 APK |

## 致谢与来源

- **khleak**（漏洞利用本体，`jniLibs/arm64-v8a/libkhleak.so`）：
  来自上游 `RMDycz/K80Pro-miro-CVE-2026-98260`（CVE-2026-98260 的公开利用）。
  本仓库只是把它包进 APK 并加了 UI 与流程编排。
- [Shizuku](https://github.com/RikkaApps/Shizuku)（API / provider AAR 在 `libs/`）
- [KernelSU](https://github.com/tiann/KernelSU)（`ksud late-load` 官方机制）

## 免责声明

仅供安全研究与自有设备测试。使用者自行承担全部风险与责任。
本工具不提供任何绕过厂商保修政策的保证。
