# GateOS 系统源码对照与故障验证

配合[任务索引](README.md)、[复用目录](REFERENCE_IMPLEMENTATIONS.md)、[执行域](RING_DOMAIN_CONTRACTS.md)和[交接规范](SUBSYSTEM_CONTRACTS.md)使用。节号对应交接规范 §2.1–2.8。本地路径以 `2d7d492c` 为样本。表内左列为外部证据，中列给出本地检查与改造方向，右列列出应构造的反例。链接到测试只表明适合在此检查或扩展，不代表用例已覆盖或已执行。

## 1. 引导、镜像和 ABI

| 源码机制 | 本地责任与取舍 | 故障及判据 |
|---|---|---|
| [EDK II CoreExitBootServices](https://github.com/tianocore/edk2/blob/ad79787acf3995160bfb2656b2dfccc1658b52cb/MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c#L774-L822)用最新内存图的键终结固件内存服务 | [UEFI 入口](../crates/boot/os-boot-uefi/src/main.rs)核对最后一次取图到成功交接之间的分配、输出和回调。失效时依平台契约重新取图，在受限重试期间只做允许的操作。移交成功后不得继续使用启动服务 | 模拟键失效和缓冲不足。只有最后一次成功交接能发布可用页，保留区和帧缓冲不得进入通用池。见[引导回归](../crates/boot/os-boot-uefi/tests/boot_uefi_contracts.rs) |
| [镜像选择](../crates/boot/os-boot-uefi/src/slot_select.rs)、[ELF 装载](../crates/boot/os-boot-uefi/src/elf64.rs)与[页表构造](../crates/boot/os-boot-uefi/src/page_table_builder.rs)分别检查 | EDK II 的服务退出只证明对应阶段。独立检查镜像范围、段权限、装载目标、交接版本、对齐和长度。[ABI](../crates/kernel/os-abi/src/lib.rs)保持可供不同消费者复用，解析器不依赖内核私有结构 | 截断头、越界段、非法权限或不兼容版本均在开始执行前失败。见[引导链](../crates/boot/os-boot-uefi/tests/boot_chain_contracts.rs)及[布局回归](../crates/kernel/os-abi/tests/abi_layout_contracts.rs) |

## 2. 调度、退出和监督

| 固定版本与机制 | 本地责任与取舍 | 故障及判据 |
|---|---|---|
| [Linux pick_eevdf](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/sched/fair.c#L1147-L1196)先看资格，再比较截止期 | [EevdfRunQueue](../crates/kernel/os-tcb/src/sched/eevdf.rs) 与[进程控制器](../crates/kernel/os-tcb/src/sched/process_controller.rs)先过滤未就绪、已撤销和预算不足者，再在本域比较候选。用有界槽扫描作独立参照，测量切换、缓存与最坏等待后再决定是否引入索引。应用自报优先级不能成为硬件授权 | 持续短任务与长任务混跑、救援唤醒、预算耗尽。核对等待上界与每轮访问槽数。见[调度回归](../crates/kernel/os-tcb/tests/scheduler_and_arena_contracts.rs) |
| [Linux 定时器取消](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/time/hrtimer.c#L1665-L1690)区分未活动、取消成功与回调正在执行 | [时间轮](../crates/kernel/os-tcb/src/sched/timer_wheel.rs)按对象代际和单调截止时间检查，运行中的回调退出后才回收引用。异步取消不得在中断路径等待持锁者 | 到期和取消落在同一刻、旧槽立即复用、时钟跨桶。终态只出现一次，迟到回调无权改新槽。见[时间轮](../crates/kernel/os-tcb/tests/scheduler_timer_wheel_contracts.rs) |
| [systemd 作业结束](https://github.com/systemd/systemd/blob/edac1094f1fda563ca173a78371957876b708c35/src/core/job.c#L1018-L1051)和[服务进入运行态](https://github.com/systemd/systemd/blob/edac1094f1fda563ca173a78371957876b708c35/src/core/service.c#L2951-L2984)分别处理作业结果与服务状态 | [协调器](../crates/ring1/os-svc-procmgr/src/reconcile.rs)分别核对申请、装载、就绪证明和可服务性。[救援](../crates/ring1/os-svc-rescue/src/lib.rs)限制重启预算，防止故障反复消耗启动资源。无需移植常驻管理器或脚本执行环境 | 子进程装载成功后立即退出，依赖不能提前发布就绪。连续失败收敛到可查询、可恢复的状态。见[协调事务](../crates/ring1/os-svc-procmgr/tests/reconcile_transaction_contracts.rs)和[救援](../crates/ring1/os-svc-rescue/tests/rescue_and_txn_contracts.rs) |

## 3. 可视进程、无头业务与配额

- **先核对装载。** [进程拓扑](PROCESS_TOPOLOGY.md)区分启动必需、所选会话必需、按设备装载和按业务申请。[sysd](../crates/ring1/os-sysd-bin/src/lib.rs)中的服务循环可共址。库名、线程名、作业条目、窗口数均不能直接计作独立进程或独立隔离域。
- **桌面与终端。** [App SDK 的激活重定向](https://github.com/microsoft/WindowsAppSDK-Samples/blob/a2ad205ac9a4a4e85892e0d3e95d833b4e279a34/Samples/AppLifecycle/Instancing/cpp/cpp-console-unpackaged/CppWinRtConsoleInstancing/main.cpp#L248-L279)展示实例路由。[会话入口](../crates/ring1/os-sysd-bin/src/boot/session_runtime.rs)要按主体、会话、实例代际核对窗口、邮箱与表面。全屏恢复按[生命周期](TERMINAL_LIFECYCLE.md)另验。桌面无需常驻终端，普通窗口退出不结束会话。
- **业务申请。** [激活表](../crates/ring1/os-svc-procmgr/src/session_activation.rs)和[排空路径](../crates/ring1/os-svc-procmgr/src/session_activation_drain.rs)按库能力核查。未找到真实申请、准入、镜像、就绪、撤销及回收链之前，不声明无头服务已上线。无头服务默认不取显示或输入资源。禁止直接把业务循环塞进 `sysd`。
- **容量反例。** 在[激活回归](../crates/ring1/os-svc-procmgr/tests/session_activation_contracts.rs)构造两个等待者、一个输出槽和仅余一份租约。记录第一次返回、等待者归属、已发租约和第二次领取结果。每个等待者必须可重取或收到明确终态，未交付的租约不能永久占额。目标见[服务激活](SERVICE_ACTIVATION.md)，不假定当前实现已满足。

## 4. 内存、页表与缓存失效

| 固定版本与机制 | 本地责任与取舍 | 故障及判据 |
|---|---|---|
| [Linux 分配慢路径](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/mm/page_alloc.c#L4865-L4916)区分回收、规整和重试条件 | [内存协调器](../crates/kernel/os-tcb/src/mm/coordinator.rs)先核对调用上下文、配额、保留页与回收预算。用[页账本](../crates/kernel/os-tcb/src/mm/page_ledger.rs)追踪中途失败。救援保底资源与普通申请分开，禁止引入无限重试 | 逐个注入中间页分配失败，验证父子地址空间、页表和页计数。见[按需分页](../crates/kernel/os-tcb/tests/demand_paging_contracts.rs)与[页池](../crates/kernel/os-tcb/tests/page_pool_and_memory_coordinator_contracts.rs) |
| [seL4 cteRevoke](https://github.com/seL4/seL4/blob/8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d/src/object/cnode.c#L528-L551)遍历派生能力，[Linux iommu_unmap](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/iommu/iommu.c#L2894-L2905)显式同步转换缓存 | [派生关系](../crates/kernel/os-tcb/src/cspace/cdt.rs)、[用户页表](../crates/arch/os-arch-x86_64/src/user_vspace.rs)与[DMA 防护](../crates/drivers/os-drv-core/src/dma_guard.rs)分别取证。撤销查找权后阻止新提交，等待借用结束、CPU 转换与设备转换失效得到确认后才复用物理页 | 任一核无确认、设备失联或旧代完成晚到，页保持隔离且有账可查。见[作业与固定页](../crates/kernel/os-tcb/tests/job_vma_lease_pin_contracts.rs)及[硬件租约](../crates/kernel/os-tcb/tests/affine_hardware_leases_contracts.rs) |

## 5. IPC、焦点、可信审批和显示

| 固定版本与机制 | 本地责任与取舍 | 故障及判据 |
|---|---|---|
| [seL4 cancelIPC](https://github.com/seL4/seL4/blob/8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d/src/object/endpoint.c#L328-L358)按阻塞状态移除等待者，[通知合并](https://github.com/seL4/seL4/blob/8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d/src/object/notification.c#L182-L189)只保留位集合 | [端点](../crates/kernel/os-tcb/src/ipc/endpoint.rs)和[通知](../crates/kernel/os-tcb/src/ipc/notification.rs)区分请求、回复和唤醒。位集合只提示重新查询。须计次的边沿走有序记录或带代际的绝对状态，取消请求不能直接视为远端取消完成 | 两次切换合并、超时后迟到回复、撤权与取消同时发生。验证旧请求不消费新回复。见[通道](../crates/kernel/os-tcb/tests/client_portal_contracts.rs)及[取消](../crates/ring2/os-console/tests/console_preview_approval_cancel_contracts.rs) |
| [FreeBSD kqueue_scan](https://github.com/freebsd/freebsd-src/blob/cf678cafceedbc4029c506edec5c6f793ea26655/sys/kern/kern_event.c#L2155-L2212)用标记限定本轮扫描 | [应用循环](../crates/user/os-user-rt/src/app_rt.rs)分键盘与指针队列。按轮设置公平预算，保留未消费事件并安排续调度。保护焦点转移、按键释放和退出，不能从分队列顺序推断跨设备时间 | 输入持续到达时，测每类最久未服务时间、丢弃原因和每轮成本。见[等待集](../crates/kernel/os-tcb/tests/waitset_and_driver_slots_contracts.rs)与[应用运行时](../crates/user/os-user-rt/tests/ring2_app_runtime_contracts.rs) |
| [SerenityOS 模态目标选择](https://github.com/SerenityOS/serenity/blob/091b027deb78b7944bb64656d0c5141f3c0b6fa2/Userland/Services/WindowServer/WindowManager.cpp#L1948-L1981)只提供窗口策略参照 | [可信焦点](../crates/ring1/os-svc-compositor/src/trusted_attention.rs)与[审批通道](../crates/ring1/os-svc-governance/src/approval_channel.rs)独立核验主体、对象代际、计划、到期和单次消费。桌面只呈现公开状态。视觉置顶不能授予输入或操作权限 | 在截止前、等于截止、截止后分别有键与无键，另测同刻重复输入。以[时间契约](RING_DOMAIN_CONTRACTS.md)检查结果。见[审批回归](../crates/ring1/os-svc-governance/tests/approval_and_watchdog_contracts.rs) |

显示损伤、可信层、末带、设备完成和丢弃见[图形源码对照](GUI_REFERENCE_IMPLEMENTATIONS.md)。空损伤或后端失败时单独检查计数与下一轮重绘，不能拿 `frames_committed` 证明已呈现。

## 6. 设备、驱动与 DMA

| 固定版本与机制 | 本地责任与取舍 | 故障及判据 |
|---|---|---|
| [Windows KMDF 中断样例](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/pcidrv/kmdf/HW/isrdpc.c#L68-L98)将中断处理与后续工作拆开 | [枚举与准入](../crates/ring1/os-svc-devmgr/src/orchestrator.rs)分开记录设备身份、驱动匹配和在线证明。Ring0 只做必要的确认、屏蔽和有界唤醒。[驱动循环](../crates/drivers/os-drv-core/src/host_engine.rs)排空后依触发类型重新使能。不能把 DPC 的权限和锁模型移入内核 | 共享中断、伪中断、持续触发与热拔交错。核对误确认、空转、重复唤醒和复位上限。见[编排](../crates/ring1/os-svc-devmgr/tests/devmgr_orchestrator_contracts.rs)与[驱动接口](../crates/drivers/os-drv-core/tests/driver_adapter_sdk_contracts.rs) |
| [Virtio 恢复回调与复查](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/virtio/virtio_ring.c#L3312-L3348)把即将休眠与队列进度相联系 | [块队列](../crates/drivers/os-drv-block/src/virtio_blk.rs)保留消费位置，准备通知后按传输规范执行所需屏障并复查。若完成已到达则继续处理。区分 CPU 可见性、设备写入和门铃顺序，不能以普通变量读写替代 | 在排空、使能与睡眠之间分别插入一次完成，测试索引回绕、重复描述符和复位。每个合法请求终结一次。见[块队列测试](../crates/drivers/os-drv-block/tests/virtio_blk_contracts.rs) |
| [Linux 解除映射与同步](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/iommu/iommu.c#L2894-L2905)与[显示完成等待](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/gpu/drm/drm_atomic_helper.c#L1950-L1973)分别回答转换与设备进度 | [IOMMU](../crates/arch/os-arch-x86_64/src/iommu)与[设备生命周期](../crates/ring1/os-svc-devmgr/src/orchestrator_lifecycle.rs)按设备、域、方向与代际记录授权。不从全局就绪推导逐设备保护。加速器、输入、显示和块设备分别声明复位范围与 DMA 条件 | 设备仍有在途写、复位影响同组设备、映射撤销失败时不得复用旧页。见[DMAR 与 ECAM](../crates/arch/os-arch-x86_64/tests/dmar_ecam_enumerator_contracts.rs)及[加速器租约](../crates/kernel/os-tcb/tests/accel_pasid_contracts.rs)。最终需真机证据 |

优化先测中断率、每次唤醒的有效完成数、每次传输的映射与拷贝字节、队列高水位和尾延迟。仅在硬件能力、隔离、顺序及错误路径均得到验证后启用批量提交或共享缓冲。挂起与唤醒复用停止准入、排空、失效确认、重新枚举和恢复准入顺序，禁止沿用未经复核的旧租约。

## 7. 块存储、配置与恢复

- [SQLite WAL 检查点](https://github.com/sqlite/sqlite/blob/7c44f5bb7db8c478ff9906866979bf62c89f4fb9/src/wal.c#L4423-L4477)区分检查点模式、繁忙处理和进度。只提取“读者仍引用的版本不能提前回收”这一验证问题。GateOS 的[超级块](../crates/ring1/os-svc-storage/src/pool/superblock.rs)与[恢复](../crates/ring1/os-svc-storage/src/pool/recovery.rs)按本地介质契约独立证明，避免引入 SQLite、宿主文件锁或检查点格式。
- 按数据写入、元数据写入、持久化屏障、公开新根、回收旧引用分别注入断电。恢复时检查代际、引用闭合和可见对象。只接受完整旧状态或完整新状态，无法证明完整性则停止写入并进入救援。重复恢复不能重复计费或释放。见[崩溃注入](../crates/ring1/os-svc-storage/tests/storage_crash_vopr_dst.rs)和[块后端](../crates/ring1/os-svc-storage/tests/block_backend_contracts.rs)。设备报告写完成和断电后可恢复要分开验证。
- [配置与扩展测试](../crates/ring1/os-sysd-bin/tests/extended_ops_and_settings_contracts.rs)检查非法版本、旧代覆盖、发布后消费失败及重启重读。生效值、已保存值与回退值分别记录。配置提供者主动裁剪公开字段，客户端仅被动同步。存储查询的分页和单位沿用[输出契约](CONSOLE_PROJECTION.md)，两者均不增加图形入口。

## 8. 遥测、SDK、人机协作和可选服务

| 场景 | 本地接口与借鉴范围 | 故障及判据 |
|---|---|---|
| 请求与回复 | [路由](../crates/ring1/os-svc-bus/src/route_table.rs)和[派发器](../crates/ring1/os-sysd-bin/src/dispatch/dispatcher.rs)核对主体、操作、版本、参数边界和请求关联。[接收端初始化样例](https://github.com/freebsd/freebsd-src/blob/cf678cafceedbc4029c506edec5c6f793ea26655/sys/kern/uipc_socket.c#L3303-L3329)提醒分别处理可选输出。失败时不得读取上次残留的状态或正文 | 将旧成功回表留在槽中，再让本次调用失败、过长或被取消。对照[类型表回归](../crates/ring1/os-sysd-bin/tests/typed_table_rpc_contracts.rs)和[系统调用](../crates/boot/os-kernel/tests/console_syscall_contracts.rs) |
| 人与受委托的 Agent | [桥接](../crates/ring2/os-mcp-bridge/src/lib.rs)与[传输](../crates/ring2/os-wire-proto/src/transport.rs)保持终端外可用。以[回执账本](../crates/ring1/os-svc-bus/src/receipt_ledger.rs)核对执行结果。模型输出、预览与通知均不能代替授权或已提交证明 | 重放过期预览、修改对象代际、提交后丢回复。先按授权查询原结果，未知时禁止盲重试。见[无 PTY 边界](../crates/ring2/os-mcp-bridge/tests/zero_pty_boundary_e2e.rs)及[协议测试](../crates/ring2/os-wire-proto/tests/wire_proto_contracts.rs) |
| 快照与通知 | [来源追踪](../crates/ring1/os-sysd-bin/src/boot/state_init.rs)逐来源判定有效性。[App SDK 挂接回调](https://github.com/microsoft/WindowsAppSDK-Samples/blob/a2ad205ac9a4a4e85892e0d3e95d833b4e279a34/Samples/Notifications/App/CppUnpackagedAppNotifications/CppUnpackagedAppNotifications/Notifications/NotificationManager.cpp#L30-L58)用于分析订阅竞态。先确定基线和订阅次序，按来源序列查缺口，撤订后拒绝旧代事件 | 快状态可读而进程表失败、序号跳变、订阅者退出。显示过期或不可用并重新查询，不得用历史值伪造实时状态。见[进程与救援](../crates/ring1/os-sysd-bin/tests/live_proc_storage_rescue_contracts.rs) |
| 可选音频和网络 | [PipeWire 缓冲领取](https://github.com/PipeWire/pipewire/blob/3181412573359289be7f18a160dc1e702095608a/src/pipewire/stream.c#L2555-L2574)同时检查输出条件，[FreeBSD 接收](https://github.com/freebsd/freebsd-src/blob/cf678cafceedbc4029c506edec5c6f793ea26655/sys/kern/uipc_socket.c#L3303-L3329)区分数据、标志及控制输出。两者只作为预留设计。先走[服务申请](SERVICE_ACTIVATION.md)与[驱动接口](../crates/drivers/os-drv-core/src/traits.rs)，单独定义媒体时钟、队列、背压和连接权限 | 无缓冲、欠载、慢消费者、半关闭和撤权。实时线程不得等待 GUI 或模型。未证明驱动、协议、预算、回收与目标测试之前，不添加默认进程或桌面指示器 |

## 9. 如何复查和更新

1. 从下表选择包。在目标提交核对镜像、启动调用、循环所有者、跨域字段与失败回收。凡只有库或宿主测试的能力，继续标为待接线，明确缺少的生产者或消费者。
2. 打开对应 GitHub 固定链接，向上看调用前置条件、向下看资源退出。用 `gh api "repos/<owner>/<repo>/contents/<path>?ref=<完整提交>"` 核验路径及对象。需要跨文件追踪时再在工作区外只读检出同一提交，不执行外部构建脚本。逐文件复查许可证和署名，优先使用公开契约和独立测试向量。
3. 补一条正常路径和一条可证伪的反例。记录调用前后对象、配额、在途请求、完成次数、回收依据与残留。先在 `os/` 运行 `cargo test --locked --release -p <包名> --test <测试文件名去掉扩展名>`，再从仓库根运行 `just os-gates`，按[工作区规则](../AGENTS.md)补目标镜像和硬件验证。包没有独立测试时从表中相邻消费者开始，保留覆盖缺口。
4. 若保留旧实现作参照，固定同一输入与配置，比较成功和失败的有效工作、最坏资源消耗、尾延迟及回退成本。外部项目的性能、形式化证明或样例输出均不能直接移植为本地结论。

## 10. 工作区包与职责

按[清单](../Cargo.toml)归类。包目录只说明代码归属，进程分配和启动条件回到[进程拓扑](PROCESS_TOPOLOGY.md)核实。

| 检查方向 | 包目录 | 识别边界 |
|---|---|---|
| 固件、硬件与内核 | [os-boot-uefi](../crates/boot/os-boot-uefi/src)、[os-arch-x86_64](../crates/arch/os-arch-x86_64/src)、[os-kernel](../crates/boot/os-kernel/src)、[os-tcb](../crates/kernel/os-tcb/src)、[os-abi](../crates/kernel/os-abi/src) | 依次检查交接、架构原语、装配、机制、共享契约 |
| 驱动接口与设备类 | [os-drv-core](../crates/drivers/os-drv-core/src)、[os-drv-platform](../crates/drivers/os-drv-platform/src)、[os-drv-block](../crates/drivers/os-drv-block/src)、[os-drv-display](../crates/drivers/os-drv-display/src)、[os-drv-input](../crates/drivers/os-drv-input/src)、[os-drv-accel](../crates/drivers/os-drv-accel/src) | 按设备类型复核准入、缓冲所有权和复位 |
| 驱动镜像 | [os-blkdrv-bin](../crates/drivers/os-blkdrv-bin/src)、[os-gpudrv-bin](../crates/drivers/os-gpudrv-bin/src)、[os-inputdrv-bin](../crates/drivers/os-inputdrv-bin/src) | 查实际启动、设备绑定与降级 |
| Ring1 控制根与服务 | [os-sysd-bin](../crates/ring1/os-sysd-bin/src)、[os-svc-bus](../crates/ring1/os-svc-bus/src)、[os-svc-procmgr](../crates/ring1/os-svc-procmgr/src)、[os-svc-devmgr](../crates/ring1/os-svc-devmgr/src)、[os-svc-governance](../crates/ring1/os-svc-governance/src)、[os-svc-rescue](../crates/ring1/os-svc-rescue/src)、[os-svc-storage](../crates/ring1/os-svc-storage/src)、[os-svc-compositor](../crates/ring1/os-svc-compositor/src) | 查注册、派发、监督和同域故障影响 |
| 独立服务镜像 | [os-logd-bin](../crates/ring1/os-logd-bin/src)、[os-storaged-bin](../crates/ring1/os-storaged-bin/src)、[os-compd-bin](../crates/ring1/os-compd-bin/src)、[os-devmgrd-bin](../crates/ring1/os-devmgrd-bin/src)、[os-fontd-bin](../crates/ring1/os-fontd-bin/src) | 按模式验日志、存储、合成、设备与字体的生产入口、唯一写者和退出回收 |
| Ring2 桌面与终端 | [os-desktop-bin](../crates/ring2/os-desktop-bin/src)、[os-console-bin](../crates/ring2/os-console-bin/src)、[os-console](../crates/ring2/os-console/src)、[os-explorer-bin](../crates/ring2/os-explorer-bin/src) | 最后一包仅供辨识既有工程，当前 GUI 范围排除文件系统和设置 |
| SDK、运行时和协议 | [os-native-runtime](../crates/ring2/os-native-runtime/src)、[os-user-procmgr](../crates/ring2/os-user-procmgr/src)、[os-mcp-bridge](../crates/ring2/os-mcp-bridge/src)、[os-wire-proto](../crates/ring2/os-wire-proto/src)、[os-user-rt](../crates/user/os-user-rt/src)、[os-alloc](../crates/user/os-alloc/src)、[os-gfx-raster](../crates/user/os-gfx-raster/src) | 查调用边界、资源预算和对端验证 |
| 开发与验证 | [os-gates](../crates/dev/os-gates/src)、[os-idl-gen](../crates/dev/os-idl-gen/src)、[os-bench](../crates/dev/os-bench/src)、[os-formal-proofs](../crates/dev/os-formal-proofs/src)、[os-diff-tests](../crates/dev/os-diff-tests/src) | 门禁、生成、基准与证明分开取证 |
