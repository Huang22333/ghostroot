# khleak 命令参考

`khleak` 是 CVE-2026-98260（POSIX CPU timer / 非 leader `execve()` UAF）的
利用程序，运行身份必须是：`uid=2000` + `gid=3012(readtracefs)` +
`u:r:shell:s0` + `seccomp=0`（即 Shizuku 借的 shell）。

来源：上游 `RMDycz/K80Pro-miro-CVE-2026-98260`。以下为静态分析整理。

## 子命令

| 命令 | 作用 | 危险度 |
|---|---|---|
| `profile` | 打印内核 profile 与已知 build（零风险，**换机型先跑这个**）| 零 |
| `patch` | 检查 98260 是否已回移植（三态：未修/已修/探针异常）| 零 |
| `slide` | 泄漏 KASLR slide | 零 |
| `task` | 泄漏 task_struct（校验 pid/comm）| 零 |
| `ipc` | 探测 SysV IPC / socket 载体可用性 | 零 |
| `carrier-test [n] [len]` | 验证载体内容可控性与 rb_node 偏移 | 零 |
| `bench [n] [t] [r] [len] [groom] [delay_us]` | order-1 页回收率基准 | 零 |
| `delcount [N]` | 几何诊断：数 del/tq/exec_mmap 次数 | **armed 会留悬挂节点** |
| `plant --target comm\|selinux\|cred` | 触发 UAF 并铺伪造内容 | **高** |
| `root` | 一条命令：关 SELinux→泄漏→提权→拉 rootd | **高** |
| `root --daemon` | 同上，但不 exec sh，拉起常驻 rootd | **高** |
| `su [-c cmd]` | 通过 rootd 执行命令 / 拿 root shell | 由 rootd 代理 |
| `rootd-stop` | 停 rootd + 删 socket | 低 |
| `clean` | 清残留进程 + tracefs 探针 + 目录权限 | 低（uid=0 才彻底）|
| `restore` | 把 `/data/local/tmp` 权限恢复出厂 0771 | 低 |
| `perm PATH...` | chmod 0777（**持久**，需 fsuid=0）| 中 |
| `check PATH...` | 按 DAC 语义检查 rwx + 打印 caps | 零 |
| `kallsyms` | 诊断 kptr_restrict / kallsyms 可见性 | 零 |
| `slab` / `trigger` / `iomem` | 几何/trigger/System RAM 诊断 | 零（iomem 需 root）|
| `purge` | 清残留并显示 trigger | 零 |

## 机型绑定（重要）

khleak 的 profile 表按 `ro.arch` 里的 build token 匹配（也可用 `KH_PROFILE`
环境变量强制），只有两个 profile（同一 SoC 的两个 HyperOS build）。
**不匹配直接拒绝运行，任何参数都救不回来**。换机型需要新增 profile 条目
（21 个内核符号 VA + node_off/objsize/linear_base），不是调参能解决的。

判据：`[task] slab offset % 5312 == 0`（task_struct objsize）。

## 全局时序参数（任何子命令都可加）

| 参数 | 默认 | 范围 | 说明 |
|---|---|---|---|
| `--attempts N` | 8 | 无上限 | 窗口尝试轮数（**实际请用 8000**，见下）|
| `--len N` | 8192 | 1..16384 | socket 写入字节数，**实用 8000** |
| `--writes N` | 80 | 1..4096 | 每轮 socket 写入次数 |
| `--write-rounds N` | 6 | 1..64 | 写入轮数 |
| `--ntimers N` | 2048 | 64..8192 | timer 个数 |
| `--lockers N` | 3 | 1..4 | locker 数量，**>4 必死机** |
| `--vma N` | 30000 | 100..40000 | VMA 球垒个数（≈117MB mprotect）|
| `--phase N` | -1 | 0..23 | 平铺起始字节（猜错安全）|
| `--sweep` | 关 | — | 自动扫 0..23 相位 |
| `--pin N` | 0 | -1 不绑 | 父进程绑 cpuN |
| `--clock process\|thread` | process | — | timer 用哪个 CPU clock |
| `--creator exec\|other` | exec | — | other 实测命中率为 0，别用 |
| `--budget-s N` | 75 | 5..900 | 单命令总时长预算 |
| `--cool-ms N` | 800 | 0..10000 | 每轮之后冷却毫秒 |
| `--exec-delay-us N` | 0 | <15681 | locker 持锁后→execve 的等待 |
| `--selinux-off N` | 0 | 0..7 | enforcing 在 selinux_state 内偏移 |
| `--safe` | 关 | — | 不武装 timer（结构上不产生窗口，安全预演用）|
| `--diag` | 关 | — | 开重负载诊断探针（拖慢时序，只用于排查）|
| `--hold` / `--spawn-rootd` / `--exec-sh` / `--daemon` | — | — | 提权成功后的行为 |
| `--fsuid N` / `--fsgid N` | — | — | **仅 root 分支解析**，plant 里无效 |
| `--run PATH` | /system/bin/sh | — | 提权后 exec 的程序 |

## 失败判据速查

```
[stream] HIT pfn=...                      → 页级命中（最硬）
[stream] MISS pfn=...（无人分配）           → 抢页失败（页卡在 SLUB）
[stream] MISS —— pfn 已被他人/其他 order 占走 → 抢页失败（被别的线程抢了）
[uaf] => 窗口【已打开】                     → 窗口开过（危险态的前提）
[cycle] result=ok | page_miss             → bench 的逐轮结果，不是 plant 的
[cred] 统计：共 N 轮｜窗口没开 X｜页未命中 Y｜窗口开未写中 Z｜页已抢到 W
[renew] REAL_CRED_ACTIVE uid=0            → 提权成功
```

`delcount` 只打印观测数据，退出码不代表成功。
`patch` 三态：**探针异常不能当成"已修"**。

## 必死/高危清单

> 以下仅用于避免误操作、保护自己的设备，勿用于攻击他人设备。

1. **boot 负载账本超限**（`KH_BOOT_BUDGET`，默认 150 秒）→ watchdog 死机（唯一必死）
2. 连续 3 核 120MB mprotect 超 ~90 秒 → watchdog 死机
3. `--lockers >4` / `--locker-pin 1` → 整机死机
4. 自锁挂起（`khleak-park`）时 kill 进程 → kernel panic（僵尸被 init 回收）
5. 两个实例并发 → 同一批 kprobe / 同一块内核内存冲突 → panic
