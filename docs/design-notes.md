# 设计说明与踩坑记录

这份文档整理自实际开发调试过程（Redmi K80 Pro / Xiaomi 15，SM8750，HyperOS 4）。
每条坑都有实测依据。

## 1. 为什么 khleak 必须脱离 App 生命周期

**事故**：khleak 挂在 Shizuku 的 remoteProcess 上运行。用户杀掉 App 前台进程
→ binder 断开 → Shizuku 连带销毁子进程 → khleak 正处于危险自锁态
（"timer 已 free、节点仍在树上"）→ 僵尸被 init 回收 → `rb_erase` 把别人的
空闲页当 rbtree 做旋转写回 → **kernel panic**。

**修法**：`setsid nohup sh runner.sh &` 起独立会话，输出写文件，App 只 tail。
App 怎么死都不影响 khleak。App 的 `onDestroy` 里**不加任何清理**。

**更深的坑**：runner 脚本必须**写成文件**再 `sh 文件` 执行，不能拼进 `sh -c '...'`——
命令里的单引号会和外层单引号互相破坏。参数不含空格时碰巧能跑（`root --len 8000`），
含空格时（`su -c "ksud late-load ..."`）命令被拆断、重定向被甩出命令外，
输出文件永远不创建，上层误判"任务没跑"。

## 2. khleak root 要一条命令跑完

`khleak root` = 关 SELinux → slide/task 泄漏 → plant(cred) → 拉 rootd，
中间态（已泄漏的地址、"基础设施就绪"）跨阶段共享。

拆成 `plant --target selinux` + `plant --target cred` 两次独立调用的后果：
1. 中间态跨进程丢失
2. 第一次退出后 kprobe 仍 enabled，第二次启动时 `删旧探针 ... EBUSY`，
   khleak 自己警告「探针参数可能沿用旧值，本次数据不可信」
3. 每次都重新泄漏，同 boot 负载翻倍
4. `plant --target cred` 不会自己拉 rootd

**实测**：拆两步时每次都在 selinux 阶段 attempt 1 就自锁；改一条命令后一遍过。

## 3. `--daemon` 与 `--spawn-rootd` 不是一回事

- `khleak root`（不带参数）：提权后「进入 root shell」，进程变成 shell，
  不叫 `khleak-rootd`，后续 `pidof` 查不到 → 以为没 root → 跳过 KSU 加载
- `khleak root --daemon`：「不 exec sh，而是拉起常驻 rootd」← 要的是这个

## 4. rootd 的进程名

`NAME=khleak` + `ARGS="khleak rootd"`，**不是** `khleak-rootd`。

- `pidof khleak-rootd` 永远查不到
- `grep 'khleak rootd'` 会匹配到检测命令自身（误报）

可靠判据是**直接试通道**：`khleak su -c 'echo OK'` 通了就等于 rootd 活着。

## 5. 成败判定：看输出，不看退出码

khleak 的退出码不代表成功。判据（按硬度排序）：

| 判据 | 含义 |
|---|---|
| `[stream] HIT pfn=` | 页级命中（最硬） |
| `REAL_CRED_ACTIVE uid=0` | 提权成功 |
| `SELinux 已变 Permissive` | selinux 阶段成功 |
| `rootd 已在 uid=0 + FULLCAP 下常驻` | 通道建立 |

**反例**：`rc==0` 兜底会把"跑完但没提权"判成成功 → 跳过熔断 → 往半成品内核态上
清理，是最危险的一类 bug。统计行（`窗口开未写中 %d`）是**固定字段名**，
必须解析数值，裸子串匹配恒真。

## 6. 失败判读：哪些能重跑、哪些必须重启

`khleak root` 的失败形态在不同轮次会漂移，判据：

| 现象 | 处置 |
|---|---|
| `窗口未开`（`del(head!=0)=0`）| **安全失败**，khleak 自己会继续下一轮 |
| `窗口已开 + 抢页成功` | 成功 |
| `窗口已开 + 抢页失败`（`MISS pfn`）| **危险**：自锁挂起（`khleak-park`），必须硬重启 |
| `khleak-park` / `不回收、不退出` | 同上，绝对不能 kill（kill → init 回收僵尸 → panic） |
| `[load] 达到上限` | 同 boot 负载预算耗尽，唯一"必死"用法，重启 |

**重跑策略**：只有「窗口全程没开」才自动重跑；窗口开过就停手。
同 boot 累计负载预算约 150 秒（`KH_BOOT_BUDGET`），失败后重启再跑。

## 7. 并发实例

两个 khleak 实例同时操作同一批 kprobe / 同一块内核内存 → 必然 panic。
跑之前检查 `ps`：`khleak root` / `plant` / `task` / `khl-task-*` / `khleak-park`
有残留就拒绝执行。注意 `khleak rootd`（常驻守护）和 `khleak su`（瞬时客户端）
是期望状态，不算并发。

## 8. ksud / KernelSU 加载

官方机制（见 KernelSU 官方文档 Late-load 章节）：

```
ksud late-load --kmi android15-6.6
```

- `ksud` 从 KernelSU 管理器 APK 的 `lib/arm64-v8a/libksud.so` 提取
- `/data/adb` 需 uid=0 ⇒ 必须走 `khleak su -c "..."`（rootd 通道），
  系统 `su` 此时还不存在
- rootd 是**临时**的（重启即消失），必须在提权成功后、同一次开机内加载
- 加载成功后 rootd 自行退出，`/system/bin/su` 出现，通道切换到 KernelSU
- **kernelsu 没加载成功之前绝不清理**：`khleak clean` 会 rootd-stop，
  rootd 是此时唯一的 root 通道，杀了就白跑

## 9. 清理

```
khleak restore    → 恢复 /data/local/tmp 权限（0777 是持久修改，重启不恢复）
khleak clean      → 清探针 + 停 rootd（依赖 rootd，要在杀 rootd 之前）
```

注意 `pkill -f khleak-rootd` 零匹配（rootd 的 cmdline 是 "khleak rootd"，带空格）；
`khleak clean` 自己会 rootd-stop，走 socket 请求自杀比 pkill 稳。

## 10. 安全参数红线（khleak 自带强校验）

| 参数 | 默认 | 上限 | 越界后果 |
|---|---|---|---|
| `--lockers` | 3 | 4 | >4 整机死机（mprotect 并发） |
| `--vma` | 30000 | 40000 | 超限拒绝 |
| `--locker-pin` | 0 | — | 设 1 必死机 |
| `--len` | 8192 | 16384 | **实际请用 8000** |
| `--attempts` | 8 | 无上限 | 别拉太大，分段跑 |
| `KH_BOOT_BUDGET` | 150 秒 | — | 超限 watchdog 死机（唯一必死） |

连续跑 3 核 120MB mprotect 超 ~90 秒会 watchdog 死机。
