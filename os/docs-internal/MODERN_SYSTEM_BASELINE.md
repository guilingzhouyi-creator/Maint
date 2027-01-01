# GateOS 现有能力、缺口与交付顺序

首要交付是冷启动后可用的桌面、可信操作、可恢复的存储和受控的后台负载。每新增一层先回答谁使用、谁准入、谁提交、谁回收、失败时用户还能做什么。先补既有调用链。仅当需要独立权力、隔离驻留成本或单独重启，才评审新镜像。

## 1. 固定取样与可复核差异

| 取样 | 可证实的范围 | 不能外推 |
|---|---|---|
| `origin/main` 取样 `9e5e973ffaf2b3d14b8b8c0ad035ce9f61bfda3e` | 与检出 `9e6500c0` 提交的 `os` 树同为 `e388a858`，43 个成员。[包清单](SYSTEM_REFERENCE_IMPLEMENTATIONS.md)与[构建配方](../../justfile)分别查 | 旧[三服务快照](SYSTEM_IMPLEMENTATION_DELTA.md)和旧门禁数只说明对应提交 |
| 演进 M15-A `243297602c907d078b5476fe3b8fa89fd0a2450b` | `os` 树 `73434d19`，44 成员。新增 `os-svc-time`，由 sysd 持有时间状态 | 未纳入并行未提交内容。不能将候选当作已合入、实机可用或多一个独立进程 |
| 演进 M15-B `3f141f53` | 44 成员；落地 4 域分层 HSM、GUI 独占外设门控、`HighHzPointerPoller` 生产实例化、虚拟鼠标 `-30%` 尺寸/空闲隐藏与 7 层 `ConfigDagResolver`；20-Mode QEMU CI 与实机 GUI 通过 | `OutputDamageTracker::plan_damage`、`nvme_async`、强制 RW 挂载、持久回执及新 `GOS1` 遥测在后续提交落地 |
| 演进 M16–M19 `259a320c` | 45 成员（新增纯 Rust `os-obs`）；落地原生 `GOS1` 二进制遥测、自适应双缓冲与 `SlotDamagePlanner`、NVMe 异步路径与严格 RW 挂载、OS/终端解耦升级与 `GRV1` 持久回执、`LOGD` 审计门控、SMP 离线核回收、SNTPv4 单次校时边界与 `os-obs bench-ab`；`os-gates` 34/34、`os-bench` 128/128、Miri/Kani 与 21-Mode QEMU CI 19/19 通过 | 仍限于模拟与宿主验证；真实硬件网卡/存储控制器实测及后续图形能力留待后续阶段 |
| 演进 M20–M24（当前分支） | 45 成员；落地 Epoch-3（14-ELF 上限 +30% 且配套 `[ELF_CARRYING_DENSITY] >= 68%` 与 `0 B .data`）、全屏现代化控制台 5 层滚动根治 + 滚轮直通/隐藏 Tier 6 光标 + Mode 22、CPL3 6 核 AVX2 + `FONTD` 96 KiB RO+NX 共享图集 + `TextRef`、5 域分层 HSM（新增 `SESS_TRUSTED_WD_BANNER` 与 Domain 5 `PowerTopologyHsm`）+ 对称驱动 SQ/CQ 环 + 32 进程槽、`WheelGlideQ16` / `SeparatedLayoutCache` / `SingleSourceScene` + 真双 IOVA 乒乓零全屏拷贝 + `AssetPoolLifecycleFsm`、2 MiB PDE / ACPI SLIT / `PcidPool::ZERO` / VT-d 5 步撤权 FSM / 3 级内存降载 + `os-obs` 列存位图 RLE；完成 29 个受控 crate 共 607→0 模块高内聚收敛（`LEGACY_MICRO_FILE_BUDGET = 0`，`in_band = 251`）、循环模块棘轮收紧（46→32）与 Gate #35 `OS_NO_SCATTERED_MAGIC` | 物理裸机 UEFI 实机签收（M25-C）仍需真实硬件测试机外带完成 |

用 `git rev-parse <rev>:os` 判断同树。用 `git diff 9e5e973f 24329760 -- os/crates` 检两端，用 `git grep -n <符号> <rev> -- os/crates` 区分定义、构造、生产调用和测试。相对链接只定位当前检出。工作区变化后重新数制品及消费者。

[裸机预算](IMAGE_BUDGETS.md)对应 **13 个 ELF 加 1 个 EFI**。拆开是内核、sysd、LOGD/STORAGED/COMPD/DEVMGRD/FONTD、BLKDRV/INPUTDRV/GPUDRV、desktop/console/explorer 和 UEFI。每个制品分别验链接、目录条目、装载、注册、实际写权、重启后旧权失效。32 个进程槽（M21 起由 16 扩至 `MAX_PROCESS_SLOTS = 32`）需按模式核峰值，不能从制品数推算余量。新窗口实例、守护重启重叠和救援都要占用实际预算。

## 2. 先对齐调用链

| 路径 | 固定证据 | 合入或启用前的下一项证据 |
|---|---|---|
| 启动、焦点与恢复 | `452285fb` 起核 `EnterDesktop`、`sys_proc_set_focus` 和输出路径。`159742d3` 查 IRQ、SMP 与失效广播 | 暖重入、无前台空闲、跨核唤醒、输入队列积压、丢中断、旧地址空间退出。每项记录目标实例和完成时刻 |
| 时钟、审批和治理 | `24329760` 的 `os-sysd-bin/src/boot/state_init.rs` 构造 `TimeAuthorityState`。`9e5e973f` 已调整[按键截止判断](RING_DOMAIN_CONTRACTS.md) | 测 RTC 无效、校时回拨、睡眠恢复、过期按键和撤权。日历供展示与审计，期限用可验证的单调时间，可信输入与结果回执分别取证 |
| 文本和目录 | 两版都有 [TextRef](../crates/kernel/os-abi/src/codec/text_ref.rs) 与 [GCJ2](CATALOG_NAME_RECOVERY.md)。本次在候选 `os-abi` 外未检出生产源码直接引用 `TextRef` 或 `FixedStringPool` | 先选只读查询，跟踪请求、解析、授权、别名冻结和撤销。现有有界复制保留为对照 |
| 存储与驱动 | `90aa6c6b` 后逐条查媒体、目录、挂载与提交。`24329760` 的 RW 卸载已将刷盘前移。`c035a9fa` 增加 NVMe 异步能力 | 对 `nvme_async.rs` 的 `submit_async_io` 只检出生产定义。追到 BLKDRV 实际调用、队列完成、超时回收和断电重挂，参见[严格挂载](STRICT_MOUNT_CONTRACTS.md) |
| 显示和字形 | M15-A 已有局部池、分实例字形表与内核四矩形。COMPD 的 `damage_tracker` 查到字段及 `ZERO`，未查到生产 `plan_damage` 调用 | 先给每个目标记录其实际内容代，再补迟到完成和全量回退。详见[渲染和组件](RENDER_COMPONENT_PIPELINE.md) |
| 内存与热路径 | 从 `9e324abe` 检查数据布局、环索引和向量后端。M15-A 的伙伴、页缓存、slab 与 CPL3 分配器按域定位 | 逐入口证明实际后端、跨核释放、压力时页守恒和 SIMD 上下文保存。见[数据访问](NATIVE_DATA_PLANE.md) |

### 本轮观察与复验方法

Windows GNU、Rust 1.100.1。`just os-gates` 在主线同树检出和 M15-A 归档各报告 32 项通过，并执行 ast-grep。前者运行时 Cargo 更新了三个共享包的锁版本，校对后还原。该次结果不证明主线原锁可直接构建。演进版使用固定归档和原锁，未在并行工作树执行构建。

以下两次定向宿主测试在 `24329760` 的 `os/` 执行，共 36 个套件，123 项通过，0 失败，3 个受控微基准按默认设置忽略。重复的 `daemon_contracts` 对应不同包。另见[目录三项原始样例](CATALOG_NAME_RECOVERY.md)与[字符串池独立观测](NATIVE_DATA_PLANE.md)。目录五项在关闭默认特性时复跑，不累计为新用例。

```sh
cargo test --locked --release --offline -j 4 -p os-abi -p os-alloc -p os-tcb -p os-gfx-raster -p os-svc-compositor -p os-svc-bus -p os-drv-block -p os-svc-storage -p os-sysd-bin -p os-console --test abi_layout_contracts --test abi_validation_contracts --test string_and_path_contracts --test utf8_crc_raster_contracts --test os_alloc_contracts --test page_pool_and_memory_coordinator_contracts --test zero_alloc_trap --test aa_font_contracts --test aa_wallpaper_and_asset_pool_contracts --test layout_wallpaper_icons_contracts --test output_damage_tracker_contracts --test fanout_multicast_contracts --test nvme_contracts --test catalog_name_roundtrip_contracts --test gpt_catalog_extent_vopr --test storage_pool_contracts --test zero_alloc_cow_contracts --test storage_catalog_wiring_contracts --test cursor_damage_scrollback_band_contracts
cargo test --locked --release --offline -j 4 -p os-gfx-raster -p os-svc-compositor -p os-desktop-bin -p os-arch-x86_64 -p os-compd-bin -p os-storaged-bin -p os-fontd-bin -p os-devmgrd-bin -p os-svc-storage --test tokens_rounded_input_contracts --test wcag_contrast_and_widgets_contracts --test swar_pixel_contracts --test frame_pacer_and_gpu_contracts --test hw_cursor_and_high_hz_contracts --test z_tier_gradient_and_hit_test_contracts --test partition_expose_and_gc_contracts --test loop_dirty_hw_cursor_contracts --test desktop_shell_contracts --test fb_blit_band_contracts --test simd_pixel_cell_contracts --test daemon_contracts --test s3_fifo_and_exact_recovery_contracts --test query_service_contracts
```

未运行整机、真实断电、Kani、Miri 或性能对照。此结果不能替代启动模式验收或发版门禁。

## 3. 系统能力建设表

下表给出建议责任边界与缺证时的默认行为。先在已有库或隔离夹具验证，新增服务需另过[激活与退出](SERVICE_ACTIVATION.md)。实现参考按[第一批](UPSTREAM_SOURCE_INDEX.md)与[第二批](MODERN_SOURCE_INDEX.md)复核。

| 顺序与责任 | 可复用部分和需要补足的消费者 | 失败与放行条件 |
|---|---|---|
| A 固件与内核 | UEFI/ACPI、ELF、物理页、页表和中断。对照 Linux、FreeBSD 保留区及 `object` 宿主解析 | 固件图变化重新取图，拒绝段重叠、越界、跨洞分配。失败可回救援，报告最后安全阶段 |
| A sysd 与进程管理 | 已有总线、进程、治理、监督。统一版本发现、主体、操作 ID、截止、取消和结果查询 | 先停准入再撤旧代，已提交回包丢失靠效果键查询。未知结果不得盲重放。审计拥塞保留救援通道 |
| A 设备与存储 | DEVMGRD 定绑定，驱动管设备队列，STORAGED 管逻辑提交。借 `vm-virtio` 验描述符、littlefs 对照掉电 | 拔出、失联、坏块或不支持版本保留只读诊断。复位与 DMA 排空后才复用帧 |
| A 桌面和控制台 | 保留 S0/S1 Ring2、零终端启动、按需独立终端。应用只提交受限表面，可信审批归系统 | 单窗口退出不影响其他实例。丢焦点清除捕获，合成失败可走救援。无文件、设置入口及占位 |
| B 字体、输入与辅助技术 | FONTD 负责字体资产，输入驱动报物理事件，客户端负责 IME 预编辑和语义树，合成器管焦点。分割、BiDi、塑形用成熟库差分 | 密码区不外发原文，撤焦取消组合。缺字、字号放大、键盘导航与读屏焦点同测 |
| B 资源压力与观测 | 内核计页，服务管理自身预算。LOGD 管记录，读者按需订阅。比照 Argus 历史、bottom 采集和 btop 图表 | 慢读者限额、标缺口、可续读。禁止日志自递归、同步扫盘阻塞输入或把诊断当授权 |
| B 多输出与功耗 | COMPD 管每输出代、节拍和可见性，驱动报告实际模式，时间服务记录恢复代 | 热拔插、缩放变化全量重建。无变化不轮询重画，唤醒重验时钟与设备代 |
| C 网络、USB、音频 | 先独立验证协议和描述符，用 `xhci` 对照 USB 主控，用 `smoltcp` 做网络包差分，音频格式和时钟适配单独审查。设备授权、协议解析、应用会话分属不同责任 | 不可信长度、断连、端点复位、队列饥饿与音频欠载有界。未验设备隔离不开放外部输入 |
| C 应用包、扩展、更新 | 复用目录恢复，对照 `wasmi` 的宿主导入和执行限额。声明式权限、成熟签名验证库和独立启动验证均须评审。包描述先验版本、资源、撤销和回退 | 未知发布者、权限增加、断电、配额耗尽时保留上一可启动版本。远程更新依赖可信时间与网络 |

每级先交一条最短真实路径及一条失败路径。记录制品字节与页、启动峰值、常驻和退场差额、队列水位、输入至可见 p99、数据正确性与救援结果。无同输入基线、设备完成或恢复证据时维持原路径。禁止以库测试或预算通过替代生产接线。
