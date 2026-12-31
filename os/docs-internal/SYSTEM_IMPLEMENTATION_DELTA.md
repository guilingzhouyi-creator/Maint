# 引导目录和服务接管的版本证据

**历史截面**　下文的主线、缺失项和三个服务均按原提交理解。五个独立服务镜像、主线与演进的接线差异、宿主实测见[后续版本复核](MODERN_SYSTEM_BASELINE.md)。

供修改启动器、内核、sysd 和独立服务前复核。本文只描述下列取样。先核目标提交，再查[模块建设顺序](SYSTEM_COMPONENT_ROADMAP.md)和[单写者契约](SERVICE_OWNERSHIP.md)。

## 主线 `218c6afc` 的运行证据

目标 `218c6afcca0fcb384e8ea3d7c702cba134bf8560`，`os` 树 `ce07a41182e06e35dbe4f7c8f4efd616aa1f2ff1`。按 `git archive 218c6afc -- os crates/core .cargo .github Cargo.toml Cargo.lock justfile` 隔离，原锁 `cargo metadata --offline --locked --format-version 1` 得 41 个工作区成员。以下路径相对 `os/crates`。新任务先按[交付计划](DELIVERY_PLAN.md)选验收对象。后文编号 1–4 保留 M1 开发取样及更早对照，尤其不可套用旧映射判据和启动角色数。

### 从入口追到实际使用者

| 所有者与定位 | 本次查到的行为 | 下一项必须单独证明 |
|---|---|---|
| `ring1/os-sysd-bin/src/boot/boot_init.rs` | 依次尝试 LOGD、STORAGED、COMPD。日志与合成返回值在此忽略。普通启动 `try_cutover_storaged_boot(false)` 成功才恢复运行态。自检的开发分支传 true，有额外探测 | 按模式列实际镜像、PID、槽代、写者代和健康请求。启动尝试不保证常驻成功，生产不得继承自检格式化权限 |
| `ring1/os-sysd-bin/src/storage/logd_cutover.rs` 与 `ring1/os-sysd-bin/src/boot/client_wake.rs` | 共用 `run_daemon_cutover_steps`，调用方提供撤权掩码。关键审计经 `LOGD_FLAG_AUDIT_CRITICAL` 发出，活动新写者要求回复 `r[1] ≥ 1`。刷写失败的告警调用丢弃返回值 | 分开记录原业务失败、日志接收和持久化。对要求强审计的动作，在不可逆点前核验策略和可用回执，不能用本地计数代替耐久序 |
| `ring1/os-sysd-bin/src/storage/storaged_cutover.rs`、`boot/os-kernel/src/drivers/driver_slots.rs` | 转交块端口后检查 QUERY 为零、旧 BIND 为 `u64::MAX`。运行期有 `drain_runtime_blk_op`、`persist_runtime_settings` 和恢复读取。`ring1/os-storaged-bin/src/rpc.rs` 处理日志与对象写 | 按[挂载模式与写入来源](STRICT_MOUNT_CONTRACTS.md)核不同标志的调用。另测排空期间拔盘、回执丢失、旧 DMA 完成、重启回读和新代唯一写入 |
| `ring1/os-sysd-bin/src/ui/compd_cutover.rs`、`boot/os-kernel/src/ipc/portal_bridge.rs` | 接管时上送图层、导出租约、提交、探测越权并移动指针。非治理域带可信标志返回 `u64::MAX`，可信模态活跃时非治理提交返回零 | 在 sysd 源内查 `COMPD_OP_COMMIT_FRAME` 和 `COMPD_OP_MOVE_CURSOR`，直接引用集中在接管文件。继续追真实窗口、普通帧、独立移动、可信抢占和撤回，不用启动探测推断稳态全量委派 |
| `ring1/os-compd-bin/src/rpc.rs`、`ring1/os-svc-compositor/src/frame_pacer.rs` | 默认 60 Hz，`set_refresh_hz` 接受 30–240 Hz。提交遇零或全一记录 Submitted 并返回 Busy，其他值一次记录 Submitted、FlushAcked、Presented、Released | 同次返回派生的计数无法独立证实设备扫描与页释放。核刷新请求来源、时钟单位、真实 vblank、旧帧失效与租约归还 |
| `drivers/os-drv-accel/src/gpu_sched.rs`、`drivers/os-gpudrv-bin/src/lib.rs` | 支持 64×64 光标 UPDATE/MOVE 编码。驱动环识别两个操作并推进 completed fence，只有 RESOURCE_FLUSH 增加帧数 | 追资源上传、设备队列、完成中断、屏上热点和软硬互斥。桌面仍有软件指针及整宽提交，见[局部恢复](DAMAGE_AND_HIT_TESTING.md) |
| `drivers/os-drv-input/src/xhci_hid.rs` | `HighHzPointerPoller` 接受 125–1000 Hz，期望间隔按整数微秒计算，支持移动合并与停用。生产 `src` 检索到定义和导出，未找到该类型的运行器构造 | 从端点协商到报告实际间隔、合并、按键保持及回显分别测量。不能据构造器名宣称千赫设备已生效 |
| `drivers/os-blkdrv-bin/src/lib.rs`、`arch/os-arch-x86_64/src/acpi/{tables,hhdm_walk}.rs` | 有 `NvmePciTransport::init` 分支。DMAR 解析表上界 8 个单元、32 个作用域，启动摘要仅 4 个 DRHD | 查实际绑定使用哪份结果，桥链、跨段、容量溢出与归属不确定须拒绝错误绑定。CPU 的 `shootdown_all_online_cpus` 不替代 IOTLB 失效 |
| `ring1/os-svc-storage/src/pool/extent_pool.rs` | `MultiExtentPool` 有 8 个固定代快照槽，提供创建、按快照读取与释放。重排测试覆盖 500 种种子 | 核服务暴露、重挂后旧标识拒绝、读者未退时回收和真实介质屏障。内存中的 pin 不承诺跨启动存在 |
| `ring1/os-svc-bus/src/effect_receipt.rs` | 三键与计划摘要、取消和对账已有状态机。检查非开发源树未发现该类型的业务构造调用 | 按[效果协议](PRODUCTION_API_CONTRACTS.md)寻找具体持久化所有者、查询和过期语义，先验证一个端到端操作 |

### 并行层级设计的兼容风险

`feat/os-m5a-z-tier-and-kernel-cliff` 以该提交为基点。取样时 `kernel/os-abi/src/display/compositor_abi.rs` 未提交草稿从三层 `CompositorLayerKind` 改为九层 `CompositorZTier`。旧值 2 表示可信审批，草稿值 2 为应用弹出层，可信审批及锁定救援为 7 和 8。该观察仅用于兼容设计。不得按整数大小或旧值推断权能。

切换前把生产者、解码者、映射、场景排序、输入、硬件平面和可信覆盖按同版整组审核。混版在解释枚举前拒绝，必要时整组重新装载。至少测旧发新收、新发旧收、未知层、普通应用声明系统层、模态期间晚到提交、硬件光标越过可信层、取消后焦点归属。不能独立回退某一端。下列验证没有编译该草稿。

### 本次独立复核

Windows GNU，Rust 1.100.1。归档根 `just os-gates` 通过 32 项及 ast-grep。进入归档 `os`，首次经 sccache 编译失败，仅在重跑进程清空 `RUSTC_WRAPPER`。原锁两组 233 + 61 项通过，默认忽略的单项另跑通过，共 16 个包、295 项。未把宿主运行耗时当成速度收益。

```sh
cargo test --offline --locked --release -j 3 -p os-svc-compositor -p os-svc-storage -p os-svc-procmgr -p os-desktop-bin -p os-gfx-raster -p os-console -p os-drv-block -p os-compd-bin -p os-storaged-bin -p os-logd-bin -p os-abi -p os-diff-tests -p os-drv-input --tests
cargo test --offline --locked --release -j 2 -p os-svc-bus -p os-sysd-bin -p os-drv-accel --tests
cargo test --offline --locked --release -p os-gfx-raster --test swar_pixel_contracts -- --ignored --exact bench_swar_vs_scalar_controlled_trials
```

另见[分块与编码实测](TEXTURE_REUSE.md)。本次没有运行 QEMU、Kani、Miri、裸机尺寸、实机或断电测试。拒绝仅凭提交标题、符号或自检通过签收生产部署。

## 1. 历史 M1 固定取样边界

| 取样 | 证据 | 能回答的问题 |
|---|---|---|
| 已提交 `076f1111`、`9f29d475`、`3372912b` | `git rev-parse 076f1111:os 9f29d475:os 3372912b:os` 均为 `d67df7e894dd8e767df08e0522ddbc9ba0c724cc` | `proc_lifecycle.rs` 仍导入内联表，容量 4。共享 core、根配方、锁及产物须独立核对 |
| 并行提交 `0ab5e3a66ef85c60c2d7017ded0bde58f91c207c` | `os` 树 `154c32a76d8f2c34241e864c138aa5d05d23e704`。以 `9f29d475` 加并行改动取得的隔离输入，已和此次提交归档逐文件核对，1051 项一致 | 以下 GEX2、专用通信页与 LOGD 接管路径属于该提交。取样时远端 main 为 `076f1111` |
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
4. `STORAGED` 另需映射及设备撤权、块队列排空、同步失败回报、拔盘后旧句柄拒绝和最后耐久序。`COMPD` 另需表面映射撤权、旧帧栅栏、可信层和焦点重建。两者均未在该取样证实完整接管。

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
