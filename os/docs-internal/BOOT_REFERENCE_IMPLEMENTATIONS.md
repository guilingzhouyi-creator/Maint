# 引导与进程装载的成熟实现对照

取证固定到 Linux `a79543c10b2022bbe6bc557a4c2f945f3b959e9e` 和 FreeBSD `cf678cafceedbc4029c506edec5c6f793ea26655`。每个链接落到原仓库的机制入口。对照单位是责任、输入、所有权变化和失败后可观察结果。没有在相同硬件上测量上述系统的映像体积或延迟，不给出倍数结论。其他子系统见[参考目录](REFERENCE_IMPLEMENTATIONS.md)。

## 1. 三条独立路径

- Linux 固件 stub 处理固件契约，压缩内核入口处理早期解包和搬运，内核 `exec` 处理运行中进程映像。分别对应本地 EFI 交接、静态 ELF 安装、运行期模板使用的一部分职责。把其中任一路径当作通用加载器会混淆可用内存、可调用服务和错误恢复点。
- FreeBSD 的启动加载器和内核运行期分别检查映像。借鉴独立核验，保留 GateOS 的角色地址窗、不可变模板、隔离根、按域页预算与能力授权。
- 下表最后一列均为迁移后必须验证的条件。上游实现提供对照，不能代替目标提交的测试。

## 2. 固件、布局与内存归属

| 固定源码 | 借鉴机制与本地归属 | 取舍与等价验收 |
| --- | --- | --- |
| Linux [setup_data](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/Documentation/arch/x86/boot.rst#L800-L832) 与 [init_size](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/Documentation/arch/x86/boot.rst#L885-L904) | 引导协议区分可扩展数据与初始化所需内存窗口。交接 ABI 和预算分别归属 | 本地采用有界只读目录，避免无界链。旧读者遇必要扩展提前拒绝。小文件加大 BSS 也要触发内存预算检查 |
| Linux [efi_exit_boot_services](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/firmware/efi/libstub/efi-stub-helper.c#L405-L460) | 最后一版地图处理与退出配对。key 过期可复用已准备空间重新取图 | `uefi_fs` 区分可重试与永久失败。验证首次尝试后没有新分配，旧 key 的地图不能被发布。重试次数由本地契约限定 |
| Linux [parse_elf](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/arch/x86/boot/compressed/misc.c#L281-L330) 与 [extract_kernel](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/arch/x86/boot/compressed/misc.c#L407-L449) | 早期搬运按装载段、落点、对齐与输入输出存活期组织 | 本地直接装 ELF，禁止据此强加压缩或统一 2 MiB 对齐。若以后引入压缩，另核解压工作区、展开上限、源目标重叠和失败擦除 |
| Linux [PHDRS](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/arch/x86/kernel/vmlinux.lds.S#L124-L154)、[初始化段](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/arch/x86/kernel/vmlinux.lds.S#L223-L238)与 [BSS](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/arch/x86/kernel/vmlinux.lds.S#L363-L382) | 链接脚本表达权限和寿命，最终效果回到程序头与页表取证 | 仅当独占页、无跨阶段引用、无 AP 或回调仍执行时才考虑回收初始化页。禁止仅按节名释放 |
| Linux [memblock_reserve](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/mm/memblock.c#L878-L898) 与 [memblock_free_all](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/mm/memblock.c#L2461-L2480) | 早期可用区、显式保留和转交一般分配器分阶段完成 | `boot_discovery` 采用有界区间和显式归属。打乱顺序、重叠、保留洞、高地址与描述符超额后，分配器不能获得未证明可用的页 |
| Linux [rest_init](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/init/main.c#L743-L781)、[start_kernel](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/init/main.c#L951-L980) 与 [free_initmem 前的同步](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/init/main.c#L1628-L1638) | 区分引导、调度可用、异步初始化结束和权限收紧 | 以本地真实消费者确认替代固定等待。延迟 AP 或异步回调时保留旧资源，不能复制 Linux 的进程树和初始化顺序 |
| FreeBSD [loadimage](https://github.com/freebsd/freebsd-src/blob/cf678cafceedbc4029c506edec5c6f793ea26655/stand/common/load_elf.c#L526-L551) 与 [PT_LOAD 长度检查](https://github.com/freebsd/freebsd-src/blob/cf678cafceedbc4029c506edec5c6f793ea26655/stand/common/load_elf.c#L638-L650) | 启动加载器在实际复制前核文件和内存长度 | `elf64` 先完成整表校验。段末短读、`filesz > memsz`、目标窗不足均不能留下已发布部分映射 |

## 3. 运行装载、事务与归因

| 固定源码 | 借鉴机制与本地归属 | 取舍与等价验收 |
| --- | --- | --- |
| Linux [elf_load 与映射跨度](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/fs/binfmt_elf.c#L417-L513) 与 [load_elf_binary](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/fs/binfmt_elf.c#L836-L874) | 文件页、零尾、虚拟跨度和最大对齐分别处理 | 静态与模板路径对同一合法映像产生一致的可见字节与权限。无文件尾、全零段、稀疏窗分别验证。解释器和动态库不默认开放 |
| FreeBSD [enforce_limits](https://github.com/freebsd/freebsd-src/blob/cf678cafceedbc4029c506edec5c6f793ea26655/sys/kern/imgact_elf.c#L938-L980) | 运行期核分段取整、总量与可执行段限制 | 本地按权限、私有、共享、连续区和域分账。用相同文件长度、不同 BSS 或跨度的输入验证各自限制，不照搬 text/data 划分 |
| Linux [begin_new_exec](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/fs/exec.c#L1139-L1177) 与 [bprm_execve](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/fs/exec.c#L1855-L1885) | 标明旧执行环境无法恢复的边界 | 本地创建新实例，发布前可撤回，发布后走终止和收割。响应丢失先查询，不能把运行中的实例当作未创建 |
| Linux [copy_process](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/fork.c#L2084-L2115)、[逆序清理](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/fork.c#L2654-L2682) 与 [wake_up_new_task](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/fork.c#L2857-L2875) | 创建资源、补偿和可运行发布分别核验 | 保留子根与服务根双归属，逐分配点中断后邻居仍可访问。禁止默认复制父资源或导入隐式继承策略 |
| Linux [链接输入与 LTO](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/scripts/link-vmlinux.sh#L49-L72) 与 [最终一致性](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/scripts/link-vmlinux.sh#L392-L410) | 绑定最终链接步骤与可追溯中间产物 | 同源同档保留链接图和构建指纹，复查剥离后的实际交付文件。中间未剥离映像不能替代交付尺寸 |
| Linux [bloat-o-meter](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/scripts/bloat-o-meter#L37-L58) | 按符号增删与大小变化定位候选原因 | 在同配置可归因产物上分析后，回到实际文件、段、页和峰值复测。内联、合并、填充与剥离会使符号差和文件差不相等 |

## 4. 交付时逐条回填

先从[分域表](BAREMETAL_DOMAINS.md)选择所有者，再标出沿用的性质、明确未采用的语义、上下游版本与反例。分别提交[引导](BOOT_HANDOFF.md)最后地图证据、[镜像](ELF_IMAGE_CONTRACTS.md)装载页差、[创建](SPAWN_AND_RECLAIM.md)失败资源差、[预算](IMAGE_BUDGETS.md)各档成品。上游版本变动先确认链接处逻辑、依赖和许可，禁止凭函数名直接移植。
