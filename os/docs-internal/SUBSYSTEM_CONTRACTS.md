# GateOS 子系统交接、失效与回收规范

§2 的职责与失效边界配合[逐域源码对照](SYSTEM_REFERENCE_IMPLEMENTATIONS.md)实施。跨输入、合成与呈现的生产者和消费者见[图形链路](GUI_REFERENCE_IMPLEMENTATIONS.md)。测试链接指向复核位置，新增反例需另行验证。

`1209596a` 的[服务接管](SERVICE_OWNERSHIP.md)和[追踪恢复](TRACE_AND_RECOVERY.md)规定跨域写者、撤回与失联语义。每个域交付正常、拒绝、中断、重启四条可复查路径。装配与故障所有者见[组件边界](MODULE_BOUNDARIES.md)。对涉及卷的操作，按[严格挂载](STRICT_MOUNT_CONTRACTS.md)追到每个写端。对涉及设备的操作，按[硬件准入](HARDWARE_OPTIMIZATION.md)追到失效确认和页面归还。跨级失败由最后持有资源的一方确认回收，上游不得只清本地句柄。

历史样本 `2d7d492c` 见[六域契约](RING_DOMAIN_CONTRACTS.md)，补入时间源、审批边界、帧计数和显示恢复实验。面向用户的状态映射见[界面设计](GUI_DESIGN_SYSTEM.md)。对后续候选先核[生产优化计划](PRODUCTION_OPTIMIZATION_PLAN.md)的差异，再按[生产 API 契约](PRODUCTION_API_CONTRACTS.md)核对声明、效果与回执。

2026-12-25 · 抽样提交 `4030cc32` · [总体架构](SYSTEM_ARCHITECTURE.md) · [进程与事件循环](PROCESS_TOPOLOGY.md) · [成熟实现](REFERENCE_IMPLEMENTATIONS.md)

本次沿桌面激活、退出、审批、缺页、块设备和配置保存跟踪真实调用。**源码**表示存在调用路径，**库**表示仅确认可独立使用的逻辑，**实验**表示在宿主执行过指定反例。其余要求均为设计和验收条件。样本不推算系统完成率。开发特性、QEMU、生产镜像和目标硬件分列取证。

## 1. 每次跨域交接要回答的问题

按[交付计划](DELIVERY_PLAN.md)选定任务结果，再沿[目标版本](SYSTEM_IMPLEMENTATION_DELTA.md)分别追踪请求和返回。旧取样中缺少的实现应先查现有服务、设备入口和拒绝分支。

变更说明按下表填写，并链接到具体生产者和消费者。字段可以从现有受信状态导出，无需为这张表扩展线协议。

| 要回答的问题 | 最低记录要求 |
| --- | --- |
| 谁可提出，谁能决定 | 运行模式、实际调用域、通道绑定的主体与代际、受信清单、能力范围。明确哪个组件可以拒绝和撤权 |
| 谁持有资源 | 唯一写者，资源键和代际，借用方向，引用何时截止，哪个配额承担预留、在途和隔离资源 |
| 最坏能做多少 | 固定容量来源、每轮最多处理的条目及字节、最近单调时钟截止点、满时行为、控制路径保留量。等待不得持有可写共享页 |
| 何时对外可见 | 分开记录接受、绑定、可用、提交、完成通知和确认。标出哪个步骤可撤销，哪个步骤之后丢回复只能按原请求查账 |
| 怎样证明结束 | 停止新借用，核对在途与零引用，撤销映射及设备访问，检查失效与清零结果，最后释放。失败保留代际、责任方和复查条件 |
| 谁能看到什么 | 接收端、投影字段、敏感度、快照时刻、版本及过期行为。普通客户端只能见到本主体获准的数据和操作 |

资源从预留、绑定到发布，失败按逆序回退。撤权立即关闭新入口，既有请求分别完成、取消或记为结果未知。回收失败的资源转入隔离账，保持不可复用并计费。只有原所有者或明确接管者能重试。不可用的证据不得填成成功或零。退出、取消、恢复要有独立进展条件。

同一资源池、同一时刻、按互斥状态核对 `总量 = 可用 + 预留 + 使用中 + 排空中 + 隔离`。共享页计一份物理占用，映射与引用另计。一次发布必须能从消费端核实身份和结果。丢事件时重读权威表，通知位只用来唤醒。

## 2. 子系统边界与生产样本

### 2.1 引导、镜像和 ABI

- **源码**　[UEFI](../crates/boot/os-boot-uefi/src/uefi_cpl3.rs)按模式布置首个客户端，另尝试登记控制台与桌面模板。目录项、可运行槽、已绑定通道、可用应用四者分别统计。`console` 字段名不能判定实际角色。
- [装载器](../crates/boot/os-kernel/src/proc/proc_lifecycle.rs)与[分派器](../crates/boot/os-kernel/src/proc/context_switch.rs)分别校验目标与调用者。调用域已拒绝未知值，目标解析仍有 `UserApplication` 回退。要求先核对镜像与允许角色组合、段范围与权限、栈保护、页账和版本。失败不分配、不改变当前焦点。目录缺项时只禁用对应激活能力。
- 保持平台装配 `OSCFG1` 和[偏好设置](../crates/kernel/os-abi/src/process/system_settings.rs)的所有者分离。版本、长度、保留位、对齐和校验失败不得覆盖上一有效状态。偏好不能授予开发权限。生产镜像另验编译特性和实际入口，不能从主题、菜单或配置位推断权限。

### 2.2 调度、退出和监督

- **源码**　[sysd](../crates/ring1/os-sysd-bin/src/lib.rs)负责取上调、会话动作、审批步进和分派。[路由](../crates/ring1/os-sysd-bin/src/boot/state_init.rs)把退出主体写入 `last_exited_pid`，主循环排空后在退出或故障唤醒时取走一个值。审批活跃时主循环处理上调和退出后执行审批步骤并 `continue`，本轮不经过后续看门狗和 IDL 分支。须验证同轮两个退出都被逐代确认，且持续审批期间期限与其他请求仍有进展。`step_subsystem_loops` 有定义，抽查未见 Ring1 生产调用。看门狗计数不能证明每个监督步骤已执行。
- 按[循环分工](PROCESS_TOPOLOGY.md)保持一个上调消费者。每轮先受理撤权、退出和超时，按预算轮转服务、设备完成及普通请求。某类额度用尽保留游标和待处理标志。无焦点、审批未决和上调持续到达时仍应检查截止点。等待前登记并复读事件序号，防止检查与睡眠之间漏唤醒。
- **源码**　[回收入口](../crates/boot/os-kernel/src/proc/proc_lifecycle.rs)先释放临时资源，reap 分支清页账并刷新 sysd，再调用[槽拆除](../crates/kernel/os-tcb/src/sched/process_lifecycle.rs)，忽略其 `Option`。后者仅在存在待确认退出时核对退出代际。要求在第一项副作用前锁定匹配的槽、PID、域、代际及终止状态，校验与转入排空由同一所有者完成。释放页数和确认退出分别返回，重复确认无额外副作用。

### 2.3 可视进程、无头业务与配额

- **源码**　[桌面](../crates/ring2/os-desktop-bin/src/lib.rs)申请 → [会话入口](../crates/ring1/os-sysd-bin/src/providers/session_provider.rs)检查名额 → [会话执行](../crates/ring1/os-sysd-bin/src/boot/session_runtime.rs)装载、绑定、登记并发布布局。窗口关闭恢复桌面。桌面退出级联窗口并尝试转系统全屏终端。启动、终止、回收和回退都有丢弃返回值的分支，不能从会话计数推断内核已完成。交互验收见[终端生命周期](TERMINAL_LIFECYCLE.md)。
- **库与实验**　[会话服务表](../crates/ring1/os-svc-procmgr/src/session_activation.rs)已有有界状态机，双等待者在短输出和租约不足时无法逐项对账。先按[服务契约第 4.3 节](SERVICE_ACTIVATION.md)做原子交付，再接无头提供者。无头分支复用页账、通道和退出机制，默认不装配输入页、表面、桌面邮箱或焦点，不因启动改变当前前台。
- [KernelJobQuotaTree](../crates/kernel/os-tcb/src/sched/job_tree.rs)限制物理资源，Ring1 负责服务预算。控制根和恢复路径的保留量先扣除。客户端、业务、硬件宿主和隔离资源分账。新增容量时同步核对槽掩码、页账、等待集、通道与表面上限，不用一个数组长度代表全系统容量。

### 2.4 内存、页表与缓存失效

- **源码**　[缺页与退映射](../crates/boot/os-kernel/src/mm/demand_paging.rs)在部分失败及退出分支忽略 `unmap_4k_page` 返回值并继续归还帧。[物理页域](../crates/boot/os-kernel/src/mm/mem_domain.rs)在同一锁内先归还池并计数，再调用 `zero_frame` 且忽略结果。锁覆盖此段，不能据此断言已有并发重用。缺口是清零结果与可复用状态没有共同确认。
- 以 [ProcessPageLedger](../crates/kernel/os-tcb/src/mm/page_ledger.rs) 和缺页登记为依据，明确每帧唯一清理者。建映射前预留账位，失败时逐项撤销。撤销时停止访问，区分已无映射、映射不符和撤销失败。核对目标帧及全部别名，完成相关 CPU 的 TLB 失效和必要的设备失效，清零成功才计入可用。跨核等待移出持锁临界区，隔离账保持有效。
- 明确页表根、地址空间标识及代际的关系。单核本地刷新、PCID 复用与跨核失效分别测试。能力缺失时选已验证的保守刷新路径。未收到所需确认时不得把帧分给另一域。

### 2.5 IPC、焦点、可信审批和显示

- **源码**　[唤醒处理](../crates/ring1/os-sysd-bin/src/boot/client_wake.rs)捕获发起方，[审批](../crates/ring1/os-sysd-bin/src/ui/approval_modal.rs)处理决定，[回包与露出通知](../crates/ring1/os-sysd-bin/src/ui/pending_modal.rs)打开次槽视图失败时存在 `unwrap_or(primary_portal)`。主槽合法选择和次槽不可用必须是两个不同分支。按 PID、槽代际、通道代际和请求号核对目标，次槽不可用时停投并保留原效果的查询依据，不向其他客户端写任何回复或脏区。
- 审批结果、许可消费、领域提交和回执送达分别记录。拒绝也可能已被处理，`approval_applied` 不能代表效果成功。超时与决定争用唯一终态。关闭叠层时恢复仍有效的焦点租约，只为仍可见的表面补发露出。旧焦点的按键和旧帧不重放。
- 合成器控制布局和租约，提交端检查表面代次、边界、步幅和可见区。切换直绘、遮挡、缩放或设备复位时先停旧提交，再等消费者释放缓冲。帧已提交、已显示、缓冲可复用分别取证。无可信输入或显示时拒绝需要本地人工批准的效果。

### 2.6 设备、驱动与 DMA

- **源码**　[发现](../crates/boot/os-kernel/src/boot/boot_discovery.rs)发布设备信息，[sysd 初始化](../crates/ring1/os-sysd-bin/src/boot/state_init.rs)读取。清单存在、驱动绑定、IRQ 实际送达和 DMA 隔离分别出具证据。设备枚举不得自动打开写通路。
- [块驱动](../crates/drivers/os-blkdrv-bin/src/lib.rs)与 [VirtIO 队列](../crates/drivers/os-drv-block/src/virtio_blk.rs)按授权代次和请求序列对账。中断只确认来源、记录进度并唤醒。队列完成、超时和复位由单一所有者决定最终状态，旧完成不得释放新描述符。轮询模式另计 CPU 占用和服务间隔。
- **源码**　[VT-d 撤销](../crates/boot/os-kernel/src/drivers/vtd_blk.rs)忽略停总线主控与两次 IOVA 解映射的返回值后调用 `free_dma_frames`。要求阻止新提交，按设备协议停机并确认在途已排空或受控复位，撤除 CPU 及设备映射，确认相关失效，最后归还帧。不能确证时保留故障域、页和设备标识，禁重绑，升级给监督者。禁止以不受控直通作为降级。

### 2.7 块存储、配置与恢复

- **源码**　[块后端](../crates/ring1/os-svc-storage/src/media/block_backend.rs)可返回 `OwnerMismatch`。[传输适配](../crates/ring1/os-sysd-bin/src/storage/blk_transport.rs)把恢复错误变成 `None`，仍可登记设备并返回空报告。随后写入若 `gen_epoch() == 0` 会尝试 `format_fresh`。这是条件路径，未在真实介质上执行。
- 将附着、识别归属、恢复完整性和允许写入分开。区分空白、异池、损坏、暂时读失败、已恢复。只有已验证的恢复结果可开放常规写。初始化须由独立的显式授权绑定设备身份和代次，重新核实目标。配置保存不得触发隐式初始化。重试读失败不修改任何扇区。
- [设置提交](../crates/ring1/os-sysd-bin/src/providers/ops_ext_mut.rs)先更新内存，后续唤醒处理在保存前清脏，成功才发 `StoragePersisted`。建议按 epoch 记录内存生效、待保存、持久化成功或失败。旧写完成不能清除较新修改，失败保留可重试状态并限速。分别验证刷新能力、数据与日志顺序、提交记录、冷启动回读和损坏回退。

### 2.8 遥测、SDK 和人机协作

- **源码**　[遥测投影](../crates/ring1/os-sysd-bin/src/providers/telemetry_views.rs)对样本清零页数和渲染累计回收页数取较大值。单次释放以账本和确认结果为准。分别输出来源、单位、采样窗口、累计或增量、重置代次及数据新鲜度。快照不一致时有界重读，再返回过期或未知。
- 人、SDK 与 Agent 共用已授权操作目录和类型化结果。提案可预览，执行重验主体、目标版本、用途、预算和许可。按目标保留结果，提交后丢回复先查回执。人工接管应立即阻止新派发，已提交效果另行核验。无终端时不依赖屏幕解析、模拟输入或常驻模型。见[命令投影](CONSOLE_PROJECTION.md)和[无 PTY 测试](../crates/ring2/os-mcp-bridge/tests/zero_pty_boundary_e2e.rs)。

## 3. 复用顺序和优化准入

先核[通用端口](../crates/kernel/os-abi/src/ports/mod.rs)、[驱动端口](../crates/drivers/os-drv-core/src/traits.rs)、[服务端口](../crates/ring1/os-svc-bus/src/service_port.rs)。各层复用现有机制，适配器只翻译身份、生命周期和错误。跨域只传验证过的值与受限引用。端口缺语义时先补契约和消费者测试，避免给每个驱动重写队列、锁或调度器。

先保留逐项标量实现作为对照。位图只筛候选，稀疏索引只缩小扫描范围，批量分发只合并等价只读工作。每个目标独立授权、取消、计费和记录终态。算术或几何近似只用于布局、代价估计与预测，不能决定授权、页边界、资源账或耐久性。详见[算法融合](ATG_INTEGRATION.md)与[分发设计](FANOUT_ARCHITECTURE.md)。比较同输入、同特性、同缓存状态下的有用工作量、最坏轮次、p99、峰值页数及失败结果，未测不切默认路径。

## 4. 后续 Agent 的故障验收顺序

下表链接为扩展测试的位置，不表示现有测试已经覆盖新反例。先在隔离夹具复现，再修最小责任层。每项同时检查拒绝结果、其他主体状态、资源差额和重试结果。

| 优先级与边界 | 注入点 | 通过条件与测试入口 |
| --- | --- | --- |
| P0 介质保护 | 内存盘异池、坏双头、读超时后尝试保存设置 | 对原介质写入次数为零，内容逐字节不变。显式初始化另测。[块后端](../crates/ring1/os-svc-storage/tests/block_backend_contracts.rs)、[崩溃恢复](../crates/ring1/os-svc-storage/tests/storage_crash_vopr_dst.rs) |
| P0 进程归属 | 同槽换代后送旧 reap，同轮退出两个客户端，再重复通知 | 新代页账、焦点和通道不变，两份退出各确认一次。[退槽](../crates/kernel/os-tcb/tests/process_slot_l0_teardown_contracts.rs)及[系统调用](../crates/boot/os-kernel/tests/kernel_syscall_contracts.rs) |
| P0 跨域回收 | 分别令解映射、清零、停机、IOTLB 确认失败 | 失败页不可分配且仍可追溯，恢复后只归还一次。[硬件租约](../crates/kernel/os-tcb/tests/affine_hardware_leases_contracts.rs)外还需内核适配器故障注入和硬件证据 |
| P0 审批回包 | 次槽审批后解除映射、切焦、退出和复用，交错提交与拒绝 | 主槽回复和邮箱哨兵不变，失效实例零投递，原效果至多一次。[审批与上调](../crates/ring1/os-sysd-bin/tests/nonblocking_modal_and_upcall_contracts.rs)、[多客户端](../crates/kernel/os-tcb/tests/multi_client_isolation_contracts.rs) |
| P1 服务交付 | 短输出、租约满、取消、拆除失败、重连 | 无不可领取租约、无人负责的句柄或无终态等待者。[服务反例](SERVICE_ACTIVATION.md) |
| P1 监督与交互 | 审批悬置、零前台、持续上调、第三窗口、全屏回退失败 | 日志能关联每次实际步进、剩余积压和最长未服务间隔，监督继续，失败可见。[等待集](../crates/kernel/os-tcb/tests/waitset_and_driver_slots_contracts.rs)、[桌面](../crates/ring2/os-desktop-bin/tests/desktop_shell_contracts.rs) |
| P2 发布与恢复 | 设置两代交错，逐写中断，重启后比对回执与投影 | 只公开已证实状态，未决效果可查询或明确未知。[遥测](../crates/ring1/os-sysd-bin/tests/zero_mock_telemetry_contracts.rs)并结合存储恢复测试 |

每次交付附提交、构建特性、启动模式、设备能力、测试命令和实际结果。QEMU 检查真实进程切换、页权限、激活至可编辑提示符和重启。目标机另证跨核失效、DMA 隔离、IRQ、复位及断电耐久。缺少相应环境时标为未运行，保留已验证的收窄模式。
