# GateOS 上游源码索引与采用边界

本表保留第一批清单。与[第二批和 Argus](MODERN_SOURCE_INDEX.md)按本地问题交叉使用，两批共 58 个上游，83 个入口。第二批[机器清单](modern-upstream-index.json)使用独立字段和 `modern/` 缓存子目录。

[机器清单](upstream-index.json)锁定 36 个仓库的 61 个入口。27 个浅裸仓可离线追踪同提交的其他文件，另 9 个大型仓库仅保存 34 份定点文件。每行链接到固定提交，清单 `url` 直接到源行。用[系统建设表](SYSTEM_COMPONENT_ROADMAP.md)选择消费者，再查[本地优先目录](REFERENCE_IMPLEMENTATIONS.md)与[系统机制对照](SYSTEM_REFERENCE_IMPLEMENTATIONS.md)。

## 决策先于依赖

- **机制**只提取不变量、失败路径和测量方法。**教学**用于最短因果对照。两者不移植实现。**宿主**可先作为独立解析器、差分工具或离线资产工具。**隔离**须由域服务封装、逐项通过目标与许可审查。按入口计，机制 48、教学 2、宿主 7、隔离 4。清单不授予生产接入许可。
- 以 `commit` 和 Git `blob` 标识字节。`version` 来自该提交的子包 manifest，可能为预发布或尚未发布版本。`default_features` 只列该包声明的默认项，不包含特性统一后的传递闭包。`rust_version` 为空表示缺少声明。`license` 优先保留包原文，非 Cargo 项取文件标记或许可正文判断。`license_files` 给出复核路径。`review file notices` 仅标记需查源文件和发行条款，不能推定可复制。
- 在独立候选工作区保存精确来源、锁、SBOM、传递许可和特性树，检查构建脚本、宏、FFI、目标、MSRV、堆、浮点、栈、panic 和 `unsafe`。`cargo tree -e features --target x86_64-unknown-none` 只回答特性问题。UEFI 单独用 `x86_64-unknown-uefi`。另证目标构建、负向输入、产物增量、卸载和维护人。不可将试验依赖放入 ABI、TCB、总线或受限驱动来验证。

| 候选与接入位置 | 首轮复用范围 | 不能委托的判定与停止条件 |
|---|---|---|
| `object` 0.41.1、`vm-memory`、`virtio-queue`，宿主 | 交叉读 ELF 的偏移、权限、零填充和不连续内存，比较描述链和坏索引 | `object` 默认 read、compression，先限制解压与输出。`vm-memory` 许可用 OR，`virtio-queue` 用 AND。宿主后端接受不代表来宾可 DMA |
| `acpi` 7.0.0-pre2、uACPI，宿主 | 同一脱敏表集比较校验、长度、引用和未知表。默认 alloc 与 AML 单独计费 | 禁止在发现阶段执行任意 AML 或触碰硬件。架构端控制映射、I/O 区和超时。C 接口不穿透安全 Rust 边界 |
| `smoltcp` 0.14.0，网络服务 | 从关闭默认项开始，仅开获批介质、协议和 socket。用受限缓冲实现收发，按 `poll_at` 接入计时唤醒 | 默认含 std 与宿主设备。逐连接和全局限流、租约撤回、断链取消、远端身份由服务负责。无独立收发和可回收计时器时只作宿主对照 |
| `fatfs` 0.4.0，卷格式服务 | 先比较只读镜像枚举和损坏链。`ReadWriteSeek` 需要写接口，适配层必须拒绝写且核底层命令数 | 默认 chrono、std、alloc 等需裁剪。构造、析构、卸载的写回尝试也是测试对象。无法证明零写则不发布只读卷。littlefs 针对闪存，不能代替块设备耐久协议 |
| `pc-keyboard` 0.9.0，输入格式层 | 复核 PS/2 扫描码、前缀与布局。USB 报告单查格式 | 键盘状态不能决定焦点、安全组合键和可信输入，不能代替 xHCI 枚举、供电和取消 |
| `wasmi` 3.0.0，扩展进程 | 默认含 std、wat 和 memory64。先核受限模块解析、指令计量（fuel）、线性内存与栈上限 | fuel 不限制宿主调用耗时。导入表按能力生成，宿主调用须有独立截止期、取消和配额，退出后回收映射 |
| `ttf-parser`、`libm`，离线工具 | 核字形轮廓、度量和离线数值结果。字形选择、塑形和栅格各验一层 | 字体许可和资源上限另审。轮廓提取不涵盖复杂文本塑形。浮点和解析器不放进逐帧受限路径 |
| `virtio-drivers`、`xhci`、`volatile`、`x86_64`、`uefi` | 核 HAL 所有权、寄存器布局、失效确认及退出固件时序 | `Hal` 为 unsafe trait，开关 alloc 无法消除这条边。MMIO 可见性、DMA 缓存一致性与 CPU 内存序须分证。不可另建平台后门 |

## 离线查询与重建

从仓库根执行。缓存位于已忽略的 `target-gateos-upstream/`，可回收。查询前核对仓库、提交、文件和行号，避免跟随默认分支。以下示例只读本地缓存，选择同一调度问题的两个对照。

```powershell
$index = Get-Content os/docs-internal/upstream-index.json -Raw | ConvertFrom-Json
foreach ($e in $index.entries | Where-Object { $_.symbol -in 'scheduler','pick_eevdf' }) {
    $base = $e.repo.Replace('/','--')
    if ($e.kind -eq 'bare') {
        $lines = git -C "target-gateos-upstream/$base.git" show "$($e.commit):$($e.source)"
        if ($LASTEXITCODE) { throw 'missing Git object' }
    } else {
        $lines = Get-Content -LiteralPath "target-gateos-upstream/sources/$base/$($e.commit)/$($e.source)"
    }
    if (-not $lines[$e.line - 1].Contains($e.symbol)) { throw 'source drift' }
    $e.url
    $lines | Select-Object -Skip ($e.line - 1) -First 12
}
```

恢复时逐条人工核对 `repo`、40 位提交和仓内相对路径，拒绝绝对路径、父目录、符号链接和已有目标冲突。仅对已批准的 GitHub 仓库，在全新缓存目录 `git init --bare <dir>`，`git -C <dir> fetch --depth=1 --no-tags https://github.com/<repo>.git <commit>`。核 `FETCH_HEAD` 与清单完全相同后以 `git -C <dir> update-ref refs/heads/reference <commit>` 保留对象。用 `git -C <dir> rev-parse <commit>:<source>` 对照 `blob`。不执行上游脚本。若上游不再提供该对象，记录缺失并保留锁定版本。

对 `kind=file` 取 GitHub Contents API 的 `repos/<repo>/contents/<source>?ref=<commit>`，核路径、大小、返回 `sha` 及解码后的 `git hash-object --no-filters <file>`。按原始字节存入上例位置，不做换行转换。文件样本不含完整依赖和许可树。更新时保留前一版本，独立复核接口、许可、反例和成本后再切换索引。Git 对象号仅供内容比对，发布来源信任另验。

## 本地浅裸仓

| 仓库与固定提交 | 用途 | 源文件与行 | 符号 | 许可线索 |
|---|---|---|---|---|
| [embassy-rs/embassy · 81c866f661](https://github.com/embassy-rs/embassy/commit/81c866f661da0733c8bd2dcdc169420f9256dc60) | 机制 · 同步通道背压 | `embassy-sync/src/channel.rs:824` | `Channel` | MIT OR Apache-2.0 |
| [FreeRTOS/FreeRTOS-Kernel · c47de1b5fa](https://github.com/FreeRTOS/FreeRTOS-Kernel/commit/c47de1b5fa835d94dca33d393ff0cd9a24fa4945) | 机制 · 优先级与队列 | `queue.c:949` | `xQueueGenericSend` | MIT |
| [gimli-rs/object · 410a041521](https://github.com/gimli-rs/object/commit/410a04152150e440df607982cd8bc0d815452423) | 宿主 · ELF交叉验证 | `src/read/elf/file.rs:68` | `parse` | Apache-2.0 OR MIT |
| [harfbuzz/ttf-parser · 0c7291223f](https://github.com/harfbuzz/ttf-parser/commit/0c7291223fe9e0bc2808f0255cb991066eedd796) | 宿主 · 字形轮廓与度量 | `src/lib.rs:2180` | `outline_glyph` | MIT OR Apache-2.0 |
| [littlefs-project/littlefs · 6cb4e86540](https://github.com/littlefs-project/littlefs/commit/6cb4e86540eca0d9ba62500a298385c9d863c8be) | 机制 · 闪存提交与恢复 | `lfs.c:2602` | `lfs_dir_commit` | BSD-3-Clause |
| [mit-pdos/xv6-public · eeb7b415db](https://github.com/mit-pdos/xv6-public/commit/eeb7b415dbcb12cc362d0783e41c3d1f44066b17) | 教学 · x86进程切换 | `proc.c:323` | `scheduler` | MIT |
| [mit-pdos/xv6-riscv · fa2ddcb7ca](https://github.com/mit-pdos/xv6-riscv/commit/fa2ddcb7ca87a77af579380a6eafd5aff163b44f) | 教学 · 日志空间预留 | `kernel/log.c:129` | `begin_op` | MIT |
| [rafalh/rust-fatfs · 38b3a7950b](https://github.com/rafalh/rust-fatfs/commit/38b3a7950bf0e765e34286d1dfe76c519ee347e2) | 隔离 · FAT卷读取 | `src/fs.rs:326` | `FileSystem` | MIT |
| [rcore-os/virtio-drivers · fe68dde06e](https://github.com/rcore-os/virtio-drivers/commit/fe68dde06e0131707d867f80c1a57f50a6dc80d3) | 机制 · DMA所有权 | `src/hal.rs:81` | `Hal` | MIT |
| [rust-embedded/embedded-hal · b6b72bdf5a](https://github.com/rust-embedded/embedded-hal/commit/b6b72bdf5a5ede9a35f7f8345096b0f0e4311d28) | 机制 · 总线事务 | `embedded-hal/src/spi.rs:349` | `SpiDevice` | MIT OR Apache-2.0 |
| [rust-embedded/heapless · 8cdaf3491a](https://github.com/rust-embedded/heapless/commit/8cdaf3491af648549bb09fee69e35d8d2932ae78) | 机制 · 固定容量队列 | `src/spsc.rs:133` | `Queue` | MIT OR Apache-2.0 |
| [rust-embedded-community/pc-keyboard · cdb1eada06](https://github.com/rust-embedded-community/pc-keyboard/commit/cdb1eada06fd5b4af0cbd15d5fb184fd30dd5766) | 隔离 · PS/2扫描码 | `src/lib.rs:323` | `PS2Keyboard` | MIT OR Apache-2.0 |
| [rust-lang/libm · 8f7436d260](https://github.com/rust-lang/libm/commit/8f7436d260f000f054042545bb6e4c0d99fe35b2) | 宿主 · 离线数值对照 | `libm/src/math/sqrt.rs:32` | `sqrt` | MIT |
| [rust-osdev/acpi · 8f187a917b](https://github.com/rust-osdev/acpi/commit/8f187a917b646f81b6d7504946a1f69fc620985a) | 宿主 · 固件表解析 | `src/lib.rs:76` | `AcpiTables` | MIT/Apache-2.0 |
| [rust-osdev/bootloader · 3813e250d8](https://github.com/rust-osdev/bootloader/commit/3813e250d8ea9c9648f3015b823bebf53f230a00) | 机制 · 引导内存图 | `api/src/info.rs:22` | `BootInfo` | MIT OR Apache-2.0 |
| [rust-osdev/linked-list-allocator · a1d90498ff](https://github.com/rust-osdev/linked-list-allocator/commit/a1d90498ff82872c5eb89edef77a08b25b4f14c4) | 机制 · 堆碎片比较 | `src/lib.rs:31` | `Heap` | Apache-2.0/MIT |
| [rust-osdev/uart_16550 · 139778358e](https://github.com/rust-osdev/uart_16550/commit/139778358e1264406d7a06a9feb50afb76fb2163) | 机制 · 早期串口 | `src/lib.rs:327` | `Uart16550` | MIT OR Apache-2.0 |
| [rust-osdev/uefi-rs · 36496e1eec](https://github.com/rust-osdev/uefi-rs/commit/36496e1eec54ea0c138c39d1f839c905d1f96740) | 机制 · 固件退出 | `uefi/src/boot.rs:1859` | `exit_boot_services` | MIT OR Apache-2.0 |
| [rust-osdev/volatile · 6e288f14bb](https://github.com/rust-osdev/volatile/commit/6e288f14bb9bad6331d0d5c7f3813bc6d0977457) | 机制 · MMIO访问 | `src/volatile_ptr/mod.rs:29` | `VolatilePtr` | MIT OR Apache-2.0 |
| [rust-osdev/x86_64 · b1e2ca5286](https://github.com/rust-osdev/x86_64/commit/b1e2ca5286d20f006787647843e7343d23a6c2f1) | 机制 · 页映射和失效 | `src/structures/paging/mapper/mod.rs:111` | `Mapper` | MIT/Apache-2.0 |
| [rust-osdev/xhci · f2254c86d5](https://github.com/rust-osdev/xhci/commit/f2254c86d5ba12754259bf0ae483c6c8dc821aad) | 机制 · USB主控 | `src/registers/mod.rs:19` | `Registers` | MIT OR Apache-2.0 |
| [rust-vmm/vm-memory · 4837300812](https://github.com/rust-vmm/vm-memory/commit/4837300812be77e9071b3cf0abeaa6c8390a6431) | 宿主 · 跨区内存访问 | `src/guest_memory.rs:815` | `GuestMemory` | Apache-2.0 OR BSD-3-Clause |
| [rust-vmm/vm-virtio · 87bf424736](https://github.com/rust-vmm/vm-virtio/commit/87bf424736548126983c278b0d49a7b061e38b12) | 宿主 · 虚拟队列解析 | `virtio-queue/src/queue.rs:81` | `Queue` | Apache-2.0 AND BSD-3-Clause |
| [seL4/seL4 · 8ba0f98b6f](https://github.com/seL4/seL4/commit/8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d) | 机制 · 能力撤销 | `src/object/cnode.c:528` | `cteRevoke` | GPL-2.0-only |
| [smoltcp-rs/smoltcp · 9061cfcd28](https://github.com/smoltcp-rs/smoltcp/commit/9061cfcd2806fba9c4e8352140ebc61fbe14ae24) | 隔离 · 网络轮询 | `src/iface/interface/mod.rs:480` | `poll` | 0BSD |
| [uACPI/uACPI · f685f42d5c](https://github.com/uACPI/uACPI/commit/f685f42d5ca6619514b99dac85e9b21cae868d09) | 宿主 · ACPI表与引用 | `source/tables.c:1139` | `uacpi_table_find_by_signature_at` | MIT |
| [wasmi-labs/wasmi · 8710b1bbce](https://github.com/wasmi-labs/wasmi/commit/8710b1bbce6ff43312b5caafc83afb4b42516e6e) | 隔离 · 应用资源限制 | `crates/wasmi/src/engine/config.rs:383` | `consume_fuel` | MIT/Apache-2.0 |

## 按提交取出的系统源码

| 仓库与固定提交 | 用途 | 源文件与行 | 符号 | 许可线索 |
|---|---|---|---|---|
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 调度资格与截止期 | `kernel/sched/fair.c:1147` | `pick_eevdf` | GPL-2.0 |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 定时器取消 | `kernel/time/hrtimer.c:1676` | `hrtimer_try_to_cancel` | GPL-2.0 |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 分配慢路径 | `mm/page_alloc.c:3443` | `rmqueue` | GPL-2.0-only |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 早期保留 | `mm/memblock.c:1024` | `__memblock_reserve` | GPL-2.0-or-later |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · ELF段装配 | `fs/binfmt_elf.c:836` | `load_elf_binary` | GPL-2.0-only |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 进程创建回滚 | `kernel/fork.c:2045` | `copy_process` | GPL-2.0-only |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · DMA失效 | `drivers/iommu/iommu.c:2894` | `iommu_unmap` | GPL-2.0-only |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 设备通知 | `drivers/virtio/virtio_ring.c:3200` | `virtqueue_kick_prepare` | GPL-2.0-or-later |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 队列派发 | `block/blk-mq.c:2166` | `blk_mq_dispatch_rq_list` | GPL-2.0 |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 控制器复位 | `drivers/nvme/host/pci.c:3651` | `nvme_reset_work` | GPL-2.0 |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 卸载与引用 | `fs/namespace.c:2042` | `do_umount` | GPL-2.0-only |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 挂载参数 | `fs/fs_context.c:113` | `vfs_parse_fs_param` | GPL-2.0-or-later |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 打开权限 | `fs/open.c:1267` | `build_open_flags` | GPL-2.0-only |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 收包预算 | `net/core/dev.c:7086` | `napi_complete_done` | GPL-2.0-or-later |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 运行期休眠 | `drivers/base/power/runtime.c:637` | `rpm_suspend` | GPL-2.0 |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 读者退出 | `kernel/rcu/tree.c:3499` | `synchronize_rcu` | GPL-2.0+ |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 显示提交 | `drivers/gpu/drm/drm_atomic_helper.c:2251` | `drm_atomic_helper_commit` | 查文件声明 |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 脏区迭代 | `drivers/gpu/drm/drm_damage_helper.c:272` | `drm_atomic_helper_damage_iter_next` | GPL-2.0 OR MIT |
| [torvalds/linux · a79543c10b](https://github.com/torvalds/linux/commit/a79543c10b2022bbe6bc557a4c2f945f3b959e9e) | 机制 · 输入事件 | `drivers/input/input.c:358` | `input_handle_event` | GPL-2.0-only |
| [freebsd/freebsd-src · cf678cafce](https://github.com/freebsd/freebsd-src/commit/cf678cafceedbc4029c506edec5c6f793ea26655) | 机制 · 就绪订阅 | `sys/kern/kern_event.c:1647` | `kqueue_register` | BSD-2-Clause |
| [freebsd/freebsd-src · cf678cafce](https://github.com/freebsd/freebsd-src/commit/cf678cafceedbc4029c506edec5c6f793ea26655) | 机制 · 套接字生命周期 | `sys/kern/uipc_socket.c:2114` | `soaccept` | BSD-3-Clause |
| [freebsd/freebsd-src · cf678cafce](https://github.com/freebsd/freebsd-src/commit/cf678cafceedbc4029c506edec5c6f793ea26655) | 机制 · 卸载失败 | `sys/kern/vfs_mount.c:2249` | `dounmount` | BSD-3-Clause |
| [freebsd/freebsd-src · cf678cafce](https://github.com/freebsd/freebsd-src/commit/cf678cafceedbc4029c506edec5c6f793ea26655) | 机制 · 块层转发 | `sys/geom/geom_io.c:495` | `g_io_request` | BSD-3-Clause |
| [freebsd/freebsd-src · cf678cafce](https://github.com/freebsd/freebsd-src/commit/cf678cafceedbc4029c506edec5c6f793ea26655) | 机制 · DMA同步 | `sys/x86/x86/busdma_bounce.c:839` | `bounce_bus_dmamap_sync` | BSD-2-Clause |
| [systemd/systemd · edac1094f1](https://github.com/systemd/systemd/commit/edac1094f1fda563ca173a78371957876b708c35) | 机制 · 服务依赖失败 | `src/core/job.c:1018` | `job_finish_and_invalidate` | LGPL-2.1-or-later |
| [systemd/systemd · edac1094f1](https://github.com/systemd/systemd/commit/edac1094f1fda563ca173a78371957876b708c35) | 机制 · 服务重启 | `src/core/service.c:3262` | `service_enter_restart` | LGPL-2.1-or-later |
| [microsoft/Windows-driver-samples · bc62075029](https://github.com/microsoft/Windows-driver-samples/commit/bc620750290b6bd463a8168ade5e54255ab9cac7) | 机制 · 取消竞态 | `general/cancel/sys/cancel.c:938` | `CsampCompleteCanceledIrp` | 查文件声明 |
| [microsoft/Windows-driver-samples · bc62075029](https://github.com/microsoft/Windows-driver-samples/commit/bc620750290b6bd463a8168ade5e54255ab9cac7) | 机制 · 中断延迟处理 | `general/pcidrv/kmdf/HW/isrdpc.c:94` | `NICEvtInterruptDpc` | 查文件声明 |
| [microsoft/Windows-driver-samples · bc62075029](https://github.com/microsoft/Windows-driver-samples/commit/bc620750290b6bd463a8168ade5e54255ab9cac7) | 机制 · 唤醒策略 | `general/pcidrv/kmdf/HW/nic_pm.c:1641` | `NICConfigureForWakeUp` | 查文件声明 |
| [reactos/reactos · c5611d1082](https://github.com/reactos/reactos/commit/c5611d1082c79152b50c086f1f8b0c0545725ac5) | 机制 · 窗口焦点 | `win32ss/user/ntuser/focus.c:1311` | `co_UserSetFocus` | 查文件声明 |
| [haiku/haiku · a4ffe697f9](https://github.com/haiku/haiku/commit/a4ffe697f9f4e1951624daafe99ed467644465e7) | 机制 · 窗口激活 | `src/servers/app/Desktop.cpp:1187` | `ActivateWindow` | 查文件声明 |
| [9fans/plan9port · 5eb5c9fab5](https://github.com/9fans/plan9port/commit/5eb5c9fab5b89313c0ccc53e0fe48bddeb9fd33e) | 机制 · 事件复用 | `src/libdraw/event.c:68` | `eread` | 查文件声明 |
| [sqlite/sqlite · 7c44f5bb7d](https://github.com/sqlite/sqlite/commit/7c44f5bb7db8c478ff9906866979bf62c89f4fb9) | 机制 · WAL回收 | `src/wal.c:2290` | `walCheckpoint` | 查文件声明 |
| [tianocore/edk2 · ad79787acf](https://github.com/tianocore/edk2/commit/ad79787acf3995160bfb2656b2dfccc1658b52cb) | 机制 · 退出固件 | `MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c:782` | `CoreExitBootServices` | BSD-2-Clause-Patent |
