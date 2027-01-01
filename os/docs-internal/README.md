# GateOS 工程文档索引

先读[工作区规则](../AGENTS.md)。当前实现从目标提交的[工作区清单](../Cargo.toml)、镜像装载、生产者、消费者和测试取证。设计要求以[系统架构](SYSTEM_ARCHITECTURE.md)、[子系统交接](SUBSYSTEM_CONTRACTS.md)与相应专题为准。实现与要求冲突时记录偏差和反例，不能用阶段报告替任一方作证。

## 生产交付入口

先看[主线与演进的能力差异和交付顺序](MODERN_SYSTEM_BASELINE.md)，再从[产品任务](DELIVERY_PLAN.md)选一条端到端路径。主线取样 `9e5e973f`，候选 `24329760` 单独验证。相对链接随检出变化，跨版本用 `git grep -n <符号> <提交> -- os/crates`。`218c6afc` 的[三服务接线](SYSTEM_IMPLEMENTATION_DELTA.md)及更早测量仅对各自版本有效。

- [渲染管线与组件契约](RENDER_COMPONENT_PIPELINE.md)覆盖从输入、字形、纹理到设备可见和辅助技术的共同验收。
- [UTF-8、ABI、分配和数据访问](NATIVE_DATA_PLANE.md)规定复用边界与大批量读取的成本核算。
- [新增上游和 Argus 源码对照](MODERN_SOURCE_INDEX.md)联查[新增机器清单](modern-upstream-index.json)和[原有清单](upstream-index.json)。

| 先回答的问题 | 规范入口 | 必交证据 |
|---|---|---|
| 如何跨域传递名称和文本 | [字段语义与校验](STRING_CONTRACTS.md)、[字符串池和选型](STRING_STORAGE.md) | 编码、容量、身份、快照寿命、同名碰撞及回收 |
| 目录能否完整重挂 | [目录名恢复实测](CATALOG_NAME_RECOVERY.md) | 原名与 ID 往返、同父唯一性、多区段容量、恢复失败保留旧代 |
| 壁纸、图标与字形怎么复用 | [纹理折叠与无损压缩](TEXTURE_REUSE.md) | 原向对照、逆变换、展开峰值与失败回退 |
| 哪些像素必须重画，点击属于谁 | [局部绘制与精确命中](DAMAGE_AND_HIT_TESTING.md) | 同代布局、按目标恢复、边界反例、输入撤销和设备确认 |
| 目标版本已接通哪些路径 | [引导目录与守护进程增量](SYSTEM_IMPLEMENTATION_DELTA.md) | 交接字节、装载集合、撤权回读及测试范围 |
| 下一批该建设什么 | [系统组件建设与复用顺序](SYSTEM_COMPONENT_ROADMAP.md) | 本地所有者、依赖顺序、故障条件和性能对照 |
| 哪些实现可直接对照 | [上游源码索引](UPSTREAM_SOURCE_INDEX.md)与[机器清单](upstream-index.json) | 固定提交、文件对象、许可线索、候选接入位置 |
| 谁启动、谁执行、谁能写 | [工作区与组件边界](MODULE_BOUNDARIES.md) | 编译依赖、真实进程和授权三份清单，失败后资源差 |
| 卷何时能读写、何时可拔 | [严格挂载与撤销](STRICT_MOUNT_CONTRACTS.md) | 命名空间回读、拒绝写入、最后写序、移除及恢复 |
| 哪些硬件与优化可以启用 | [硬件准入和算法选择](HARDWARE_OPTIMIZATION.md) | 逐设备能力、隔离及复位证明，基线和候选同负载测量 |

先按[版本、阻断项和优化计划](PRODUCTION_OPTIMIZATION_PLAN.md)定位目标提交，再选一条完整任务。服务所有者用[生产 API 与 Agent 契约](PRODUCTION_API_CONTRACTS.md)定义声明、版本、授权、交付和恢复。桌面及输入所有者用[桌面任务与可访问性验收](DESKTOP_UX_STANDARD.md)核对可见状态、动作和失败返回点。旧版问题是否适用于目标版本须单独复核。

### 引导、裸机 crate 与镜像扩展

| 任务 | 从这里开始 | 核查结果 |
| --- | --- | --- |
| 选择模块、包、成品或进程边界 | [裸机职责与依赖](BAREMETAL_DOMAINS.md) | 唯一所有者、启动前置条件、失败隔离和回滚单位 |
| 改固件入口、启动模式或早期内存 | [UEFI 到内核接管](BOOT_HANDOFF.md) | 真实介质、最后地图、不可逆点和帧归还时机 |
| 增加 ELF、段类型或目录项 | [镜像与版本兼容](ELF_IMAGE_CONTRACTS.md) | 静态安装、模板表达能力、旧读者拒绝与物理别名 |
| 改创建、终止或退槽 | [实例与回收](SPAWN_AND_RECLAIM.md) | 实例代、服务根和子根、在途访问与失败后的资源差 |
| 评估上限、拆包或多实例 | [镜像与运行预算](IMAGE_BUDGETS.md) | 两档成品、装载页、临时峰值、连续区与双代成本 |
| 复核成熟系统的对应机制 | [Linux 与 FreeBSD 原始实现](BOOT_REFERENCE_IMPLEMENTATIONS.md) | 适用边界、未沿用语义与本地验收反例 |

### 拆分服务或排查跨进程失败

先查[装载、单写者与接管](SERVICE_OWNERSHIP.md)，再核[追踪与恢复](TRACE_AND_RECOVERY.md)。对窗口替换从[请求矩阵](TERMINAL_LIFECYCLE.md)开始。涉及跨页结果时同时核[原生目录](CONSOLE_PROJECTION.md)与[桥接视图](PRODUCTION_API_CONTRACTS.md)，两套游标语义不同。

## 按任务进入

| 要回答的问题 | 首读与交叉检查 | 本地复核起点 |
|---|---|---|
| 哪一域拥有对象，谁负责取消、撤权和释放 | [执行域与时间](RING_DOMAIN_CONTRACTS.md) → [进程拓扑](PROCESS_TOPOLOGY.md) → [服务激活](SERVICE_ACTIVATION.md) | [会话装载](../crates/ring1/os-sysd-bin/src/boot/session_runtime.rs)及[进程测试](../crates/ring1/os-svc-procmgr/tests/)。区分进程、同进程服务库、业务申请和未接线能力 |
| 如何选用成熟实现，避免自造接口 | [本地复用与选型](REFERENCE_IMPLEMENTATIONS.md) → [系统源码对照](SYSTEM_REFERENCE_IMPLEMENTATIONS.md) | 从[门禁](../crates/dev/os-gates/src/checks.rs)和相应消费者开始，先找已有接口与反例，再讨论扩展 |
| 桌面、窗口终端、全屏会话如何接力 | [生命周期](TERMINAL_LIFECYCLE.md) → [Ring2 实际接口](RING2_UI_CONTRACTS.md) | [桌面测试](../crates/ring2/os-desktop-bin/tests/desktop_shell_contracts.rs)及[会话模式测试](../crates/ring1/os-svc-procmgr/tests/session_mode_contracts.rs)。桌面可零终端运行 |
| 如何把桌面美术交给绘制者 | [艺术指导与场景评审](ART_DIRECTION.md) → [技术美术与程序化生成](TECHNICAL_ART_PIPELINE.md) → [资产依赖与回收](VISUAL_ASSET_POOL.md) | 区分当前图标和候选改稿。检查构图、光学档、菜单锚点、确定性、覆盖误差、重建与换代峰值 |
| 哪些像素应预制，谁持有和回收 | [背景、抗锯齿与重绘](DESKTOP_RASTER_PIPELINE.md) → [视觉资产池](VISUAL_ASSET_POOL.md) → [成熟实现与实测](RASTER_REFERENCE_IMPLEMENTATIONS.md) | 同像素对照、条带与瓦片接缝、峰值页、撤权和在途引用。用 `git grep -n draw_silk_wallpaper_band 3372912b -- os/crates` 定位目标实现 |
| 组件怎样绘制、响应、降级 | [设计系统](GUI_DESIGN_SYSTEM.md) → [组件行为](RING2_VISUAL_COMPONENTS.md) → [图形源码对照](GUI_REFERENCE_IMPLEMENTATIONS.md) | [应用循环](../crates/user/os-user-rt/src/app_rt.rs)及[合成回归](../crates/ring1/os-svc-compositor/tests/)。按组件定位现有字段，缺少证明时保留文本等价或降级 |
| 人和 Agent 怎样取得同一操作结果 | [命令解释器](CONSOLE_ARCHITECTURE.md) → [输出与诊断](CONSOLE_PROJECTION.md) | [派发](../crates/ring1/os-sysd-bin/src/dispatch/dispatcher.rs)、[终端](../crates/ring2/os-console-bin/src/lib.rs)、[桥接测试](../crates/ring2/os-mcp-bridge/tests/)。不用屏幕文字判断授权或提交 |

当前 S0/S1 只约束视觉范围。桌面按需申请独立终端，保留全屏会话路径。暂不引入标签页、文件系统或设置的图形入口、图标、预览与占位。命令、SDK 和配置被动同步仍按原契约处理。L0–L4 是终端生命周期验收，P0–P3 是命令结果验收，不能互相换算进度。

## 研究与优化

- [算法适用范围](ATG_INTEGRATION.md)、[扇出架构](FANOUT_ARCHITECTURE.md)、[放置模型](FANOUT_PLACEMENT.md)、[验证路线](FANOUT_ROADMAP.md)单独记录研究假设与实验。A0–A5 仅用于该路线。算法目标、宿主模拟、镜像接线和硬件性能各自提供证据。
- 开始优化前锁定输入、参考输出、机器、构建参数与失败预算。报告相同有效工作量下的端到端结果和退化路径，保留可切回的基线。

## 历史与更新

- [总架构旧 §14.1–14.13](archive/SYSTEM_HISTORY.md)保留历次里程碑、旧接口和测量口径。[v4 边界审计](RING0_BOUNDARY_AUDIT.md)保留原发布路径。两者仅用于追溯，不能用于恢复入口、依赖或旧阈值。
- 变更时同步更新负责该语义的一份专题与受影响链接。标明抽样提交、实际调用者、测试命令及未覆盖路径。旧结论失效时更正现行指引，仍有审计价值的原始记录移入归档并保留反向索引。避免给未复核的整篇文件统一换版本号。
