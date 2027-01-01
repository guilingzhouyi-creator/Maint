# GateOS 生产优化计划与版本证据

**使用顺序**　先确定目标提交和启动模式，再核下表，最后选择尚未通过的验收项。对照[域与执行边界](RING_DOMAIN_CONTRACTS.md)、[生产 API](PRODUCTION_API_CONTRACTS.md)、[桌面任务](DESKTOP_UX_STANDARD.md)。计划规定依赖顺序和交付证据，无新增运行时能力。S0/S1 的实现权限仍限 Ring2，跨层变更独立评审。

## 1. 按版本取证与交付

**主线与下一批交付**　先读 [`218c6afc` 取证](SYSTEM_IMPLEMENTATION_DELTA.md)与[工作包依赖](DELIVERY_PLAN.md)。已具备的守护进程、NVMe、快照和节拍机制先复核消费者。桌面先比较[整带和局部恢复](DAMAGE_AND_HIT_TESTING.md)，按[分块样本](TEXTURE_REUSE.md)挑选真实负载。从[组件建设表](SYSTEM_COMPONENT_ROADMAP.md)挑一条调用链，先补实际撤权、损失回读与回收证据，再决定是否引入[外部候选](UPSTREAM_SOURCE_INDEX.md)。复测时绑定当前构建、设备、输入与拒绝路径。

**历史 M1**　`0ab5e3a6` 相对 `9f29d475` 已将 OS 锁中三个共享 core 版本从 5.1.1 对齐到 5.3.1。本次以该提交原锁复核 7 套 17 项宿主契约。下方 `3372912b` 的历史锁问题和桌面测试结果单列。

**桌面光栅增量**　`3372912b` 的 `os` 树为 `d67df7e894dd8e767df08e0522ddbc9ba0c724cc`。先复现[条带成本和曲线量化](RASTER_REFERENCE_IMPLEMENTATIONS.md)，再验证[局部恢复和覆盖率](DESKTOP_RASTER_PIPELINE.md)，最后按[资产池](VISUAL_ASSET_POOL.md)准入热点。分别测无缓存、边界表、热点块和完整底图。不得从宿主复制耗时推导整机帧率。跨域共享、外部资产和设备驻留另行评审。

该提交原归档的 `cargo test --locked --offline --release` 在解析期失败。隔离副本执行 `cargo metadata --offline --format-version 1`，只更新 OS 锁中 `maint-data-core`、`maint-governance-core`、`maint-primitives` 的版本 5.1.1 → 5.3.0。以该副本复测 `os-desktop-bin` 和 `os-gfx-raster` 六套宿主契约，22 项通过，默认忽略的 `bench_swar_vs_scalar_controlled_trials` 用 `--test swar_pixel_contracts -- --ignored` 单独运行通过。该项覆盖像素运算，壁纸成本另按等量条带对照。修正原提交依赖一致性并复跑前，不能将隔离结果视为原锁通过。

**历史全系统测量**　采用 `1209596a46611c337d748b5d28fb8c82ca4f32c5`。`git rev-parse 1209596a:os d2a32daa:os` 同为 `7fbe33c653ac723f9bc0ccca4de54cd7c0b6281f`。根配方和 CI 按前者复核。与 `cc2bc61c` 相比，OS 树变更 141 个文件。文档底稿位于 `2d7d492c` 工作树，按目标提交解释新增路径。

收尾复核 `f554eac2` 的 `os` 树仍为 `7fbe33c653ac723f9bc0ccca4de54cd7c0b6281f`，根配方和工作流与 `1209596a` 相同。共享 `crates/core/maint-primitives` 已变化。下列构建、测试与尺寸归属 `1209596a`。评估 `f554eac2` 时须按各档实际依赖图检查传递输入并重新生成交付证据，不能凭子树相同继承构建结果。

| 优先处理的风险 | 当前证据 | 交付前还须通过 |
|---|---|---|
| 误报写入、退槽或服务切换成功 | [卸载](STRICT_MOUNT_CONTRACTS.md)后刷写结果未传播。[窗口替换](TERMINAL_LIFECYCLE.md)已处理登记失败，撤销结果仍未核实。独立服务可编译 | 注入设备拒绝、退槽失败及进程中断。核所有权、效果与资源差。未证明旧写者失效前禁止[切换](SERVICE_OWNERSHIP.md) |
| 枚举漏项或越过可见范围 | [存储分页](CONSOLE_PROJECTION.md)按总行数推进出现三组漏项。[工具列表](PRODUCTION_API_CONTRACTS.md)单次普通视图和同域删项通过，保留工具另加 | 消除游标歧义，再验换代、撤权与混合版本。不得用部分目录驱动批量删除 |
| 错误动作或错误因果 | [面板过滤](RING2_UI_CONTRACTS.md)两种上下文通过。[进程图表](RING2_VISUAL_COMPONENTS.md)使用代次 0。[追踪](TRACE_AND_RECOVERY.md)序号截为 20 位 | 先核同 PID 换代、布局失效、跨启动同号、失联恢复和首帧。无有效身份时保持只读 |
| 启动交接丢项、模板无法表达 | [最后地图](BOOT_HANDOFF.md)输出 64 项，[目录](ELF_IMAGE_CONTRACTS.md)余 48 B，按类只存一组段 | 先验原始地图容量和完整性，再验整项模板提交与旧读者拒绝。禁止只放大数组 |
| 创建成功却不能交互或安全退槽 | [创建路径](SPAWN_AND_RECLAIM.md)忽略部分桥接和置焦结果，回收与翻译失效顺序待证 | 先验证代次、双根归属和拒绝后资源差，再用[连续页和峰值](IMAGE_BUDGETS.md)判断能否扩容 |
| 提高性能 | 目录查询改用显式查询枚举，条形缩放有有界溢出路径。EFI 文件等于预算上限 | 先锁定输出与错误语义，再独立对比成本、代码体积和设备端尾延迟。缺等价实测不宣称提速 |

### 1.1 隔离复验 `1209596a`

Windows x64，Rust 1.100.1。`git archive` 解出目标提交的 `os`、`crates/core`、根清单、锁文件、配方和工作流，Cargo 离线执行。宿主、探针、默认镜像与生产镜像使用不同的构建目录。

- **宿主契约 PASS**。在 `os/` 合并下文 §1.2 的两批普通 `cargo test` 参数以及本节命令的包和测试名，去重，统一使用 `--locked --offline --release --no-fail-fast`。48 个目标名，三个守护进程共享一个测试名，三个驱动共享另一个，共运行 52 套，134 项通过、0 失败、1 忽略。按 §1.2 的 `--ignored --exact` 单独执行 SWAR 微基准通过。没有运行全部工作区测试。
- **额外探针单列**。同域游标、两种命令面板上下文和五组 Rust 编码与 Python 解码交叉检查 PASS。按返回行数续页的整页等价断言 FAIL，页长 1、2、3 且包含自身时各缺一条。独立对照仅首屏按需包含自身，偏移只累计子项，稳定目录 10 组 ID 同序 PASS。未验证并发变更或生产调用方是否采用该策略。探针不并入仓库测试计数。具体输入和观测见上表各专题。
- **镜像构建 PASS**。从根执行 `just os-build-prod`，并在独立目录执行 `os-bench` 的 12 条构建指令，包括带 `code-model=kernel` 和静态重定位参数的 `cargo rustc`。实际产物分别为 8 和 12 个。解析两个目录的 ELF64 小端程序头，逐文件未见同时 W、X 的 PT_LOAD，`.data` 缺省或为零。EFI 另核 PE 签名、应用子系统。逐文件未超对应 `maxBytes`，EFI 为 30,720 B，余量 0。未运行基准差异门禁，未证实引导、部署或持续负载。
- **源码门禁 PASS**。本地 `2d7d492c` 与归档 `1209596a` 各执行 `just os-gates`，分别通过 31 项边界检查和随后的结构扫描。本地旧树保留 450 行规则。`1209596a` 的 `os-gates/src/density.rs` 对受管文件检查有效 SLOC ≤600、物理行 ≤900。物理行 ≥120 时有效行占比 ≤96%，有效行 ≥40 时平均列数 ≤80、按扫描器计入的超过 120 列长行占比 ≤5%。扫描器还检查单行超过两个计入的分号，字符串、注释、括号等按扫描器规则判定。禁止以压行、补空行或调高限额代替按职责拆分。

```sh
cargo test --locked --offline --release --no-fail-fast -p os-compd-bin -p os-storaged-bin -p os-logd-bin -p os-blkdrv-bin -p os-gpudrv-bin -p os-inputdrv-bin -p os-gates -p os-abi -p os-svc-procmgr -p os-sysd-bin -p os-console -p os-gfx-raster -p os-mcp-bridge --test daemon_contracts --test driver_host_port_contracts --test density_gate_contracts --test session_mux_and_trace_contracts --test console_launch_mux_contracts --test console_replace_and_trace_contracts --test chart_truth_and_kv_layout_contracts --test catalog_parity_and_pagination_contracts --test wcag_contrast_and_widgets_contracts
```

按文档逐条复跑，上述命令 13 套 24 项通过。下节两条普通测试命令在同一提交分别为 19 套 55 项通过、20 套 55 项通过且 1 项忽略。三批测试名和结果与合并运行一致。下节 `--ignored --exact` 命令单跑 SWAR 微基准，1 项通过。若包或目标已迁移，先由 `cargo metadata --locked --offline --format-version 1 --no-deps` 核对目标所属包，禁止静默移除测试。

本次另跑引导、页表与进程契约 8 套 21 项 PASS，独立列账，未与上面历史运行数累加。对两档 18 个 ELF 用实际 `os-boot-uefi` 库检查完整文件与 63 B 截断输入，另用独立程序头解析和 GNU `readelf` 复核页数。范围和复验步骤见[镜像预算](IMAGE_BUDGETS.md)。

### 1.2 历史对照 `cc2bc61c`

本地文档以 `2d7d492c` 为底。远端跟踪主线取样 `07f840fbb9a12ae3edb7d8b07b4ee6d53a4ae4e5`，其直接子提交为 `terminal_gui_design_plan` 的 `cc2bc61c9bcef241be81728a7bd36809dbfbffcc`。`git diff --name-only 0a479b7d 07f840fb -- os` 仅列两份证明源与一份终端测试，早期候选的生产改动已经出现在该主线样本。以下判断限定于子提交。版本变化后按[三张清单](MODULE_BOUNDARIES.md)重新核实。

| 路径 | `cc2bc61c` 的新证据 | 下一道验收 |
|---|---|---|
| 原生请求 | SDK 在超长时返回 `InvalidLength`，系统调用返回 `u64::MAX` 时报告 `InternalCorruption`。桌面使用 `try_call_ring1_idl` 与 `finish_dispatch_outcome`，仍有单个 `pending_click_action` | 错代回复、快速连击、失焦重入和迟到通知。传输失败不许重用旧结果 |
| 目录 | `view_epoch` 纳入排序后的域、工具全名、描述和输入 schema。已有同域删除测试，独立旧探针亦观察到游标失效 | 核单次快照、序列化失败和权限变化。现有结果不外推到所有提供者 |
| 存储 | 零子项预算生效，限额 1 不再超行。保持请求参数，仅递增子项偏移会漏首个子项，见[分页记录](CONSOLE_PROJECTION.md) | 保留整页等价断言。按[严格挂载](STRICT_MOUNT_CONTRACTS.md)补逐写授权、介质身份、排空与 flush 失败测试 |
| 服务 | 窗口创建和退槽已接入激活表的快捷路径，非桌面窗口登记返回值被忽略 | 令激活表先满，核进程、租约、表面与计数一致，验证撤销失败。完整通用申请另验 |
| 配置 | 请求回执变为 `settings live (persist queued)`。`client_wake` 捕获目标代，按后端结果执行 `mark_persisted` 或 `mark_persist_failed`，`provenance` 区分临时、策略锁定和持久 | 失败后的再申请、旧代回包、通知丢失和重启回读。写入排队不得当作落盘 |
| 交互与显示 | 审批改为先验截止点，节拍、提交和刷帧分计。`Ctrl+K`、错误状态绘制和整数行混色都有调用点 | [视觉验收](RING2_UI_CONTRACTS.md)核产品过滤、异常回执、像素与实际设备呈现。禁止打开文件和设置 GUI |

**历史隔离回归 `cc2bc61c`**　固定子提交，Rust 1.100.1，`git archive` 解出 `os`、`crates/core` 和根清单及锁文件。在独立 OS 工作区运行下列 19 套测试，共 51 项通过。额外探针的结论单列，不能把失败抵消。没有在此取样中给出生产镜像、物理机、性能或耐久认证。

```sh
cargo test --locked --offline --release -p os-svc-storage -p os-sysd-bin -p os-svc-procmgr -p os-svc-bus -p os-mcp-bridge -p os-user-rt -p os-desktop-bin -p os-console -p os-drv-block -p os-arch-x86_64 -p os-svc-devmgr -p os-svc-compositor --test mount_table_contracts --test storage_crash_vopr_dst --test storage_pool_contracts --test storage_service_contracts --test storage_catalog_wiring_contracts --test live_proc_storage_rescue_contracts --test projection_p1_p2_contracts --test session_activation_contracts --test dynamic_registry_and_pipeline_contracts --test core_idl_route_wiring_contracts --test bridge_contracts --test ring2_app_runtime_contracts --test desktop_shell_contracts --test appearance_help_and_ui_components_contracts --test appearance_and_governance_api_contracts --test pci_ecam_contracts --test virtio_blk_contracts --test unified_hw_enumerator_contracts --test frame_pacer_and_gpu_contracts --no-fail-fast
```

第二批补查 20 套，55 项通过，默认忽略的 1 项 SWAR 微基准按下列第二条命令单跑通过。两批默认合计 39 套、106 项通过、0 项失败、1 项忽略。微基准仅覆盖宿主行操作，不推断端到端帧率、目标平台或整机加速。

```sh
cargo test --locked --offline --release --no-fail-fast -p os-abi -p os-tcb -p os-arch-x86_64 -p os-gfx-raster -p os-svc-procmgr -p os-svc-governance -p os-drv-core -p os-svc-compositor -p os-sysd-bin -p os-console --test affine_hardware_leases_contracts --test demand_paging_contracts --test job_vma_lease_pin_contracts --test dmar_ecam_enumerator_contracts --test smp_boot_contracts --test user_vspace_sysd_pt_isolation_contracts --test swar_pixel_contracts --test session_mode_contracts --test approval_and_watchdog_contracts --test async_approval_and_notify_contracts --test client_watchdog_contracts --test driver_adapter_sdk_contracts --test trusted_color_and_approval_contracts --test modal_ttl_mem_monitor_and_profile_contracts --test nonblocking_modal_and_upcall_contracts --test console_preview_approval_cancel_contracts --test cursor_damage_scrollback_band_contracts --test display_scrollbar_and_lease_contracts --test session_exit_and_idl_visibility_contracts --test appearance_and_settings_contracts
cargo test --locked --offline --release -p os-gfx-raster --test swar_pixel_contracts bench_swar_vs_scalar_controlled_trials -- --ignored --exact --nocapture
```

**仅限 `cc2bc61c` 的独立探针**　[桥接同域变更](PRODUCTION_API_CONTRACTS.md) PASS。[目录整页与逐页等价](CONSOLE_PROJECTION.md) FAIL。[面板可见性](RING2_UI_CONTRACTS.md) FAIL。先为后两项保留失败断言，分别核对旧客户端续页规则和显式命令与 GUI 推荐的边界。任何一项都不能由仓库测试通过数抵消。

### 1.3 更早对照，限于以下两个提交

主线样本 `2d7d492c`，并行候选 `0a479b7d989ea86860648a7e5bcbe62002fb3e67`。以下为早期合入前记录，不能用于判定子提交的阻断状态。以下链接定位主线相邻实现。候选专有符号用 `git show 0a479b7d:os/crates/ring1/os-sysd-bin/src/config/authority.rs` 或 `git grep -n <符号> 0a479b7d -- os/crates` 查证。合入、变基或修改配置后逐行复测，不能把不同工作树的源码、测试与产物拼成一份发布证明。

| 对照项 | 主线与候选的差异 | 仍需证明或修正 |
|---|---|---|
| 目录与预览 | [目录容量](../crates/kernel/os-abi/src/constants/idl.rs)中 `CONSOLE_CATALOG_CAP` 从 64 到 72，`CATALOG_PARAM_POOL_CAP` 从 160 到 180。候选[派发器](../crates/ring1/os-sysd-bin/src/dispatch/dispatcher.rs)仅按 IPC 预览位解码，再构造 IDL 预览位。IPC 取消与 IDL 预览仍各自使用位 2 | 目录槽、参数池和注册表分别验满。不要按位透传两种协议。对取消、预览、两者同时置位、未知位和重放验证无意外写入。跨版共享页须核尺寸与布局 |
| IPC 和桌面 | 两版 [SDK](../crates/user/os-user-rt/src/idl_client.rs)仍取参数长度与 256 的较小值，忽略 `sys_idl_channel_call` 返回。[桌面](../crates/ring2/os-desktop-bin/src/lib.rs)仍有单个待派发点击和 `approval_applied` 后重绘路径 | 验证超长拒绝、重用回复槽、聚焦重入和快速连击。无可验证回执不可显示实例已可用 |
| 激活与轮次 | 候选 `sysd` 持 `SessionActivationTable<4, 8, 4>`，[会话提供者](../crates/ring1/os-sysd-bin/src/providers/session_provider.rs)调用 `active_counts`。`mark_ready` 预检输出和租约。退出队列替代单个 PID，模态期间可进入 watchdog 分支 | 已证明库容量回归，抽查未见 `sysd` 完整调用 `request_activation`、`mark_ready`。仍要测等待者断连、队列溢出、PID 复用、迟到上调和模态期间普通请求进展 |
| 外观配置 | 候选 `SysdConfigAuthority` 分管平台与设置，启动主题先播种，持久设置水合可覆盖。`settings.appearance`、`settings.ux` 有[注册入口](../crates/ring1/os-svc-bus/src/core_services_platform.rs)。[变更处理](../crates/ring1/os-sysd-bin/src/providers/ops_ext_mut.rs)含行高 25‰ 步进校验。`commit_mutation` 更新设置代次和待写位 | 请求持久化时处理器可先构造 `settings saved`。随后[唤醒处理](../crates/ring1/os-sysd-bin/src/boot/client_wake.rs)取走待写位，调用 [persist_system_settings](../crates/ring1/os-sysd-bin/src/storage/blk_transport.rs)，成功才尝试发布 `StoragePersisted`。写失败和通知丢失必须可对账。不能把先构造的消息当作耐久承诺 |
| 终端与像素 | 候选[窗口入口](../crates/ring2/os-console-bin/src/lib.rs)调用 `set_windowed` 和 `apply_appearance_snapshot`。`apply_bottom_bar_reservation` 按窗口 0 行、全屏可见行数 ≥6、4–5、<4 分配 2、1、0 行。`appearance_bind` 调整调色板、边距、光标宽度、字节格式和滚动条状态 | `FrameBandContext` 增加外观字及元数据，两处 `backdrop_pixels` 均为 `None`。须从有效值到实际像素、滚动锚点和命中逐项核。不能仅凭 `show_console_bottom_bar`、材质字段或光标选项断言场景可用 |
| 控件与演示边界 | 候选 `parse_help_query` 和 `format_help_params` 已有调用点。抽查 `render_palette_to_grid`、`build_error_card` 只见定义与再导出。桥与线协议两包对比仅一处端到端测试变化 | 对每个组件核实际调度、数据来源、允许动作、文本等价、失败状态、释放。库导出或编译出镜像都不足以开启菜单与隐式入口 |

### 1.4 历史回归与产物抽查

- **宿主回归 PASS**　从 `git archive 0a479b7d` 隔离展开，用 Rust 1.100.1、锁定依赖、release 离线运行 `appearance_and_settings_contracts`、`appearance_and_governance_api_contracts`、`extended_ops_and_settings_contracts`、`appearance_help_and_ui_components_contracts`、`desktop_shell_contracts`、`tokens_rounded_input_contracts`、`dynamic_registry_and_pipeline_contracts`、`session_activation_contracts`，共 24 项。仅证明这些用例。
- **独立反例 FAIL**　[分页预算](CONSOLE_PROJECTION.md)在两版均复现，含自身且限一行却返回两行。[工具目录续页](PRODUCTION_API_CONTRACTS.md)在主线复现，同域列表变动后旧游标遗漏未删除项。两项保留独立回归，后续版本按本节开头的复测结果判定。
- **产物抽查**　并行工作树按[基线清单](../benches/baseline.json)逐个检查文件前缀和长度，8 个 ELF 与 1 个 UEFI 文件均未超过各自 `maxBytes`。UEFI 为 30,720 / 30,720 B，内核 45,480 / 47,104 B，sysd 135,520 / 139,264 B，终端 110,944 / 114,688 B，桌面 24,928 / 28,672 B。UEFI 文件已到上限。现存文件无本次独立的源码绑定证明。提交说明中的构建、基准与 QEMU 结果均需同版重验，不能由尺寸推断 `.data`、分配、可启动性或帧率。

## 2. 交付顺序与回退

每项交付包含真实生产者、受信校验、消费者、拒绝与中断路径、资源释放、观测和可回退版本。阶段只表示依赖关系。不得用 MVP、Mock、Demo、写死的计数或假回执通过验收。测试可以控制输入、注入故障、使用独立参考结果。生产侧缺能力时明确拒绝或用已验证的等价路径，禁止回退到存在已知越权、越限或数据损坏风险的实现。

桌面交付先以[四个场景](ART_DIRECTION.md)固定视觉、输入和降级结果，再用[技术美术生产规范](TECHNICAL_ART_PIPELINE.md)复建每档资源。先核参考像素，再分别测几何复用、遮罩复用和像素缓存。艺术改稿与缓存优化分开比较。变更形体的结果必须先获视觉评审，同一母版的缓存开关不得改变输出。缺页、同键取消、锁定与重新授权依[资产池](VISUAL_ASSET_POOL.md)检查分区、峰值和回收。

| 顺序与先决条件 | 所有者与交付物 | 必测失败路径及阻断条件 | 回退边界 |
|---|---|---|---|
| 先固定版本与证据 | 引导、构建和各域共同记录源码树、工具链、目标、特性、镜像摘要、启动模式、设备与测量口径。按[门禁](../AGENTS.md)逐个核限额 | 缺镜像、旧缓存、特性不符、基线放宽或来源无法复核时禁止发布。先分离宿主、裸机、设备证据 | 保留上一组已验证且相互兼容的镜像与配置，不能只回滚共享页一端 |
| 修复传输与预算 | `os-abi`、`os-user-rt`、`os-sysd-bin`、`os-svc-storage` 明确长度、预览转换、回复归属和续页预算。客户端先校验后发布 | 容量减一、恰满、加一，单条不可容纳，错代回复，取消并发，预览无写，包含自身的后续第一页。越限、静默截断或跳项即阻断 | 禁用不安全组合，旧版只保留能证明完整性的路径。不得裁行掩盖服务错误 |
| 保证控制与回收进展 | Ring0、进程管理、sysd、驱动按[进程分级](PROCESS_TOPOLOGY.md)与[服务申请](SERVICE_ACTIVATION.md)落实独立预算、退出确认与先隔离后复用 | 模态期间多实例同时退出、激活等待者超额、设备重置、撤权与完成竞态。追踪全部句柄、映射、配额和终态，任何无主资源均阻断 | 停新申请并排空。无法证明释放则隔离该实例或设备域，保留撤权与救援能力 |
| 验证挂载与设备 | [卷与命名空间](STRICT_MOUNT_CONTRACTS.md)及[硬件授权](HARDWARE_OPTIMIZATION.md)分别证明逐写鉴权、冻结、在途排空和可安全复用 | 换盘、同名、会话撤销、介质只读、刷写失败、设备复位后旧完成。任一未知写误报耐久即阻断 | 冻结相关写者和设备，保留最后确认序，只读重验 |
| 发布目录和配置 | 传输与回收通过后，`os-svc-bus` 和 sysd 以同代路由发布目录。配置所有者区分生效、待写、落盘与启动恢复。按声明派生各端投影 | 参数池先满、升级切换中断、同域变化、旧客户端、两代写回交错、无介质、掉电和回读损坏。错误不能借状态文案消失 | 保留有效代并撤回失效路由。回滚需新代次和可读取的格式，恢复前关闭未知效果的重试 |
| 打通 SDK 与 Agent | 依赖可验证目录、审批和回执。`os-wire-proto`、`os-mcp-bridge`、原生 SDK 逐项核可见性、类型、预览、幂等与恢复。原生通道可独立运行 | 同域变更后重复续取、同号异参、在途撤权、失联后重连、慢订阅、DAG 局部失败。无结构化证据时禁止自动提交 | 按操作撤销映射，保持人工路径。终态只能由合法所有者继续对账，不能丢弃未知写入 |
| 完成桌面和终端 | 依赖有效视口与输入权。壳、终端、栅格库和合成器按[桌面任务](DESKTOP_UX_STANDARD.md)交付身份、输入、视觉、无障碍和设备完成证据。此项与桥接可独立验证 | 无终端启动、窗口和全屏互不污染、缩放中拖动、滚动中追加、输入法切焦、末带失败、设备复位、禁入项反向扫描。误触、失焦提交、不可达出口和信息泄露阻断 | 保留实色、纯文本和键盘路径。按能力撤回增强表现，禁止退回伪造就绪或丢失用户草稿的实现 |
| 最后优化成本 | 前述语义固定后由实际热点所有者消除重复发现、排序、编码、排版、重绘或忙等。每次只改变一个可比较因素 | 权限、结果、工作量、尾延迟或恢复退化即拒绝。无法重现收益时保留原路径 | 删除候选优化或退到同语义参考实现，不放宽预算、门禁和权限 |

## 3. 如何判断优化值得合入

| 工作负载 | 基线与比较方法 | 同时报告的成本 |
|---|---|---|
| 目录发现与单条查询 | 从现有桥每页汇总、排序开始，记录冷启动、同域重复访问、整页遍历与订阅变化。候选只在测得重复工作后评估分代索引、字段裁剪和按需详情 | 每次任务往返数、编解码字节、扫描项数、临时与常驻字节、失效重建时间、p50/p95/p99 延迟和拒绝率 |
| 交互与合成 | 同一输出、字库、内容、主题和事件流，分别测静止、输入、长表滚动、拖窗、遮挡与恢复。对照整帧正确路径检查像素、命中与语义 | 脏像素、复制字节、提交带数、每阶段微秒、最慢帧、错过期限次数、静止唤醒次数。设备完成缺失时只报已测区间 |
| 授权、启动和持久化 | 分开测冷装载、已有服务续租、共享者撤权、存储成功与故障恢复。对齐有效操作数、输入数据、挂载状态和缓存 | 请求至就绪、取消至释放、提交至回执、重启至恢复耗时及单位，峰值租约、队列高水位、写入字节、重复效果和未决数量 |
| 裸机镜像与资源 | 固定工具链、链接、目标与特性。逐镜像核文件长度、段、驻留页、栈峰值与分配路径。代码缩小后重新核页边界与热路径 | 分开列文件 B、`.text`、`.rodata`、`.data`、`.bss`、实际映射页和剩余预算。不能把文件缩小直接换算成节省驻留页 |

测量前登记目标、基线、允许回归、样本量依据、预热、重复批次和失败归类。优先沿用已有基线，缺指标先采集原实现分布，再按设备约束确定门槛。相同机器交替运行前后版本，报告绝对值、离散程度、相对变化和转移的成本。不同时间域不直接相减，样本不足不报高分位，噪声内变化标为无结论。未经测量不宣称提速。

## 4. 复核入口

从仓库根核对 `git rev-parse HEAD`、`git status --short`、`git worktree list` 和[实际配方](../../justfile)。以下命令按 `2d7d492c` 的测试目标编写，在独立 OS 工作区运行。其他提交先核对测试清单。变更运行时代码时继续按[工作区规则](../AGENTS.md)和 [CI](../../.github/workflows/os-baremetal-ci.yml)补齐目标检查。

```sh
cargo test --locked --release -p os-svc-bus -p os-svc-procmgr -p os-sysd-bin --test dynamic_registry_and_pipeline_contracts --test session_activation_contracts --test core_idl_route_wiring_contracts --test projection_p1_p2_contracts
cargo test --locked --release -p os-console -p os-desktop-bin -p os-user-rt --test projection_p0_contracts --test desktop_shell_contracts --test ring2_app_runtime_contracts
cargo test --locked --release -p os-wire-proto -p os-mcp-bridge --tests
```

仓库根运行 `just os-gates`。涉及共享合同、镜像或性能时补 `just os-check`、`just os-build-prod`、`just os-bench origin/main`，核对比较基线实际指向的提交。按目标环境在隔离镜像执行 `just os-ci` 或 `just os-ci-parallel 2`（由纯 Rust `os-obs` 驱动全部 21 项模式），另验证零终端登录、窗口启动与退出、真实输入、设备恢复和耐久回读。检查脚本覆盖的模式，不把控制台回归外推为整个桌面通过。
