# 引导目录和服务接管的版本证据

供修改启动器、内核、sysd 和独立服务前复核。本文只描述下列取样。先核目标提交，再查[模块建设顺序](SYSTEM_COMPONENT_ROADMAP.md)和[单写者契约](SERVICE_OWNERSHIP.md)。

## 1. 固定取样边界

| 取样 | 证据 | 能回答的问题 |
|---|---|---|
| 已合入主线 `e8f4c1cb`（PR #79 `be00c2cb` + PR #81 `5fc8d4cf` + PR #82 `e8f4c1cb`） | GEX2 按守护进程配额 + CRC32C 差分、显式 `PortalMapLayout`、Page 3 抗 TOCTOU CRC、`LOGD`/`STORAGED`/`COMPD` 三守护进程 5 步单写者切换、Ring 0 `DRV_GRANT_CMD_TRANSFER_OWNER` 物理 `BLKDRV` 撤权、`DOMAIN_COMPOSITOR` `SurfaceCommitOp` 与 `SYSD` 独占 `TRUSTED_OVERLAY`、5 态 `FramePacer`、10-Mode QEMU CI（Modes 1–10）与 Kani 证明均已合入 `origin/main` | 三个独立守护进程的启动期单写者接管、物理撤权与 10-Mode QEMU 已验证；下一步（M3-B）将 `SYSD` 运行期业务命令热路径全量委派至三守护并移除旧同址写路径 |
| 历史取样 `076f1111`、`9f29d475`、`3372912b` | `git rev-parse 076f1111:os 9f29d475:os 3372912b:os` 均为 `d67df7e894dd8e767df08e0522ddbc9ba0c724cc` | 历史对照：`proc_lifecycle.rs` 当时仍用内联表（容量 4） |
| 历史并行提交 `0ab5e3a66ef85c60c2d7017ded0bde58f91c207c` | 已作为 PR #79 (`be00c2cb`) 合入 `main` | 历史 M1 取样（仅 `LOGD` 接管与 Mode 8） |
| 文档工作树 `2d7d492c` | 相对源码链接解析到本地检出 | 历史 `1209596a` 的预算与 `3372912b` 的光栅结果仍按[原取样](PRODUCTION_OPTIMIZATION_PLAN.md)解释 |

复查未提交变更要同时列 `git diff HEAD -- os` 和 `git ls-files --others --exclude-standard -- os`，包括新测试。隔离清单取 `git ls-files --cached --others --exclude-standard -- os crates/core Cargo.toml Cargo.lock justfile rust-toolchain.toml .cargo` 的 1051 个文件，按路径去重，逐文件复制后重新比对。路径用 `/`，小写十六进制摘要，Python `json.dumps(mapping, sort_keys=True, indent=1)` 的 UTF-8 无尾换行清单，按 LF 取 SHA-256 为 `7935e68c56c57410435f7c9aaf29de74eaf83d4b211eba91c4e8b56a54e93d53`，原 Windows CRLF 清单为 `f9821554d678139c8b8c09d93e28ff9250e63d55c4bd099db10c9ddfc3e621fc`。新取样重新编号，记录生成物差异。不得从原提交或同一分支名推定二进制相同。

## 2. GEX2 有四种上界

以下定位相对 `os/crates/`。核 `kernel/os-abi/src/process/boot_image_catalog.rs`、`boot/os-boot-uefi/src/uefi_cpl3.rs`、`boot/os-kernel/src/proc/proc_lifecycle.rs` 和 `kernel/os-tcb/src/sched/process_lifecycle.rs`。入口分别为 `validate_region`、`stage_template_image` 的调用点、`init_boot_image_catalog` / `lookup_catalog_entry`、`MAX_PROCESS_SLOTS`。

| 边界 | 取样值 | 先于扩容的检查 |
|---|---|---|
| 物理编码 | v1，64 B 头，80 B 定长项，最多 4 页。`floor((4096 × pages − 64) / 80)` 得 50、101、152、204 | `active ≤ total_bytes ≤ reserved_bytes`，不借用 BootInfo 页尾。单页第 51 项要 4144 B |
| 内核接受域 | 非零 `image_id`，`u64 seen` 排重且拒绝 ≥64。最多 63 个互异非零 ID，现有具名常量 1–8 | 字段合法、域授权、已注册角色与可创建性逐项验证。位图可表示的值不能自动获准 |
| 写者 | 分配 1 页，暂存数组 8 项。终端、可选桌面和 3 个可选守护镜像全成功时共 5 项，活动长度 464 B | `desktop_active` 控制首发会话，`desk_elf` 存在控制模板。三守护分支共用 LOGD 镜像和栈限额，角色限额分化须逐个配对 |
| 常驻实例 | TCB `MAX_PROCESS_SLOTS = 16`，含保留和占用槽 | 另算端点、页表、栈、代次、DMA 与退役待回收页。模板数不保证并发数 |

`KernelBootInfo` 保持 192 B，通过 `reserved3_tail` 和 `KERN_BOOT_FLAG_HAS_EXT_CATALOG` 交接。结构同尺寸仍须检查语义兼容。UEFI 写 `source_gen=1`、必需与可选位为零，CRC32C 覆盖 `[0,40)` 和 `[44,total_bytes)`。内核检查描述版本、标志、对齐、保留区、HHDM 上界、头字段和 CRC，再发布地址与计数。无有效外表时该查询返回 `None`。旧类型仍存在，不能据此宣称支持旧写者回退。要求证明发布后所有写别名消失，包括高半映射和 DMA，CRC 仅查错。

**差分验收**　同一份字节依次交给 ABI 解析、真实引导写者和内核导入。覆盖截断、尾部多余字节、页数不符、重复 ID、ID 0/63/64、未知必需位、跨代引用、物理重叠。ABI 逐项比较重复 ID，内核额外限定 64 位位图，记录拒绝发生层。分别改动字段后重算 CRC 与保留原 CRC，区分语义拒绝和完整性拒绝。失败不得发布半表或继承旧表。`find_entry_in_bytes` 的调用者必须先完成整区校验。

## 3. 接管路径和待补证明

`ring1/os-sysd-bin/src/boot/boot_init.rs` 调 `try_cutover_logd_boot`。查 `storage/logd_cutover.rs`、`storage/trace_sink.rs`、`ring1/os-svc-procmgr/src/single_writer_cutover.rs` 与 `ring1/os-logd-bin/src/lib.rs`。对照 `kernel/os-abi/src/ipc/daemon_portal.rs` 的请求和应答。实例代 `dgen`、写者代、来源事件序和 RPC 序分别核验。

**通道约束**　`GDM1` 占 4 × 4096 B。页 0 为内核只读快照，页 1 请求、页 2 应答各有 128 B 帧，页 3 为负载区。对照 `user/os-user-rt/src/portal.rs` 双向访问、`boot/os-kernel/src/ipc/portal_bridge.rs` 的 16 客户端上界和 `PROC_LIFECYCLE_SUBOP_STEP_DAEMON = 8`。`arch/os-arch-x86_64/src/user_vspace.rs` 的 `DAEMON_MAP` 按守护进程 / sysd 顺序给出 RO/RO、RO/RW、RW/RO、RW/RW。映射选择使用 `priv_pages == 3`，改变布局时须同步核角色判定与私有页数量。请求和应答单向写，负载页双向可写。规定一个在途请求独占一段负载，校验前取得稳定副本或证明交接期间他方不可写，完成消费后才允许复用。超时先隔离旧请求，撤旧映射并确认失效后再清零回收。逐页核实际 PTE，测试错误角色、同槽换代、迟到应答及退槽后旧别名。`proof_single_writer_cutover_never_split_brains` 的证明对象为状态机，外部设备和映射仍需单独验证。

1. 创建独立实例，预检 1 → 2，PING。拒绝或超时须核验终止、退槽和页差。启动调用忽略布尔结果，必须从状态及真实写入结果确认服务可用。
2. 冻结最后本地序号，推进撤权与发布。`REVOKE_MASK_LOGD` 由调用者传入。要从能力表和通道分别取回旧代拒绝证据，记录生效代。撤权前可证明未提交时才允许取消，部分撤权后隔离并向前恢复。
3. 激活新代，旧代写应得 `InvalidGeneration`，新代写成功，查询摘要及尾记录计数后 `complete_publish`。应另核来源、序号、负载和重试去重，断电恢复单测持久层。`trace_sink` 选择本地写或转发，转发失败在 `forward_trace_v2_to_logd` 内计损，调用方未使用返回值。串口仍有事件时也要核实际接收、丢弃和背压。
4. **主线 `e8f4c1cb` 进展**：PR #81 (`5fc8d4cf`) 已实现 `STORAGED` 的 Ring 0 物理 `BLKDRV` 所有权移交（`DRV_GRANT_CMD_TRANSFER_OWNER` + unmap/TLB flush + `blk_owner_slot()` 路由）、RO 零写挂载、48 B 精准卸载路径与 QEMU Mode 9 双冷重启；PR #82 (`e8f4c1cb`) 已实现 `COMPD` 的 `DOMAIN_COMPOSITOR`-only `SurfaceCommitOp`、`SYSD` 独占 Layer 2 `TRUSTED_OVERLAY`、5 态 `FramePacer` 与 QEMU Mode 10 全栈 3-Daemon 验证。下一步（M3-B）将 `SYSD` 运行期业务命令与常规窗口帧提交彻底切至三守护并移除旧同址热路径。

## 4. 验证范围

隔离 `os/`，Rust 1.100.1，`x86_64-pc-windows-gnu`，独立 target。`cargo metadata --locked --offline --format-version 1` 为 40 成员。以下原锁宿主命令通过 10 项，依次覆盖 ABI 3、切换状态机 5、日志服务 2。

```sh
cargo test --offline --locked --release -j 2 \
  -p os-abi --test ext_catalog_and_daemon_portal_contracts \
  -p os-svc-procmgr --test single_writer_cutover_contracts \
  -p os-logd-bin --test daemon_contracts
```

同副本追加挂载表、存储目录接线及两种服务契约，共 7 项通过。两批合计 7 套 17 项。独立服务单测不能确认实际接管。

```sh
cargo test --offline --locked --release -j 2 \
  -p os-svc-storage --test mount_table_contracts \
  -p os-sysd-bin --test storage_catalog_wiring_contracts \
  -p os-storaged-bin -p os-compd-bin --test daemon_contracts
```

`os/scripts/run-qemu-console.sh` Mode 8 使用 SELFCHECK，复制桌面与三守护镜像，未带块驱动。脚本要求退出码 33、四个启动标记、无未处理陷入与救援事件、严格回放、R1 `ProcSpawn` 事件 `0xD006`、写者代 2、正数槽和计数。还须直接读导入条数及角色集合，并对缺失可选镜像做反例。事件本身没有完整目录。提交说明报告 QEMU 1–8、Kani 和生产构建通过。本次独立复核在包含 `.github` 工作流的提交归档执行 `just os-gates`，32 项边界门禁与 ast-grep 通过。复核后归档及测试副本的 1051 份输入摘要均未变。本次未复跑 QEMU、Kani、生产尺寸、实机或断电验收。
