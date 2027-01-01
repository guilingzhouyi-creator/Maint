# 新增 22 个上游入口与本地 Argus 对照

[机器清单](modern-upstream-index.json)记录完整提交、文件 blob、源行、根许可文件及就近包的许可证声明。空值表示未取到该字段。逐文件、字体数据、传递依赖、双许可选择与再分发条件仍须独立核准。与[既有 36 个来源](UPSTREAM_SOURCE_INDEX.md)合计 58 个上游、83 个定位入口，其中 49 个浅裸仓、9 个定点文件来源。Argus 另列。

**读表**　机制只提炼行为与失败条件。宿主供差分或基准。隔离表示可优先在有界用户态适配器评估，先验目标、依赖闭包、分配、错误路径、许可与镜像增量。所有条目仅供参考，均未据此编译、引入或批准部署。

| 子域 | 固定源码入口 | 位置 | 需验证的机制与限制 |
|---|---|---|---|
| 语义 | [AccessKit/accesskit · `struct TreeUpdate`](https://github.com/AccessKit/accesskit/blob/e3d1bcfb7e71853f182666d8bd9d8c4cdc0bad63/accesskit/src/lib.rs#L3212) | 宿主 | 节点增量与焦点分离，测父节点删除、焦点悬空和重复节点，拒绝未经授权暴露隐藏文本 |
| 读取 | [apache/arrow-rs · `struct RowSelection`](https://github.com/apache/arrow-rs/blob/c5bc9205e05531d83f5e5cbbeb8f3def61f2c1e7/parquet/src/arrow/arrow_reader/selection/mod.rs#L108) | 机制 | 连续选择段与掩码同义，交替命中时计段数与解码放大，不带入 Parquet 运行时 |
| 图表 | [aristocratos/btop · `Graph::`](https://github.com/aristocratos/btop/blob/90b0b43b2b830402937735be7bb6465abafa3a1a/src/btop_draw.cpp#L422) | 机制 | 按可见偏移选图元，测尖峰与断档，不照搬终端字符宽度，所选文件头注明 Apache-2.0 |
| 采集 | [ClementTsang/bottom · `fn eat_data(`](https://github.com/ClementTsang/bottom/blob/b13defe7b280f608ef88c23672aec07c82edf640/src/app/data/store.rs#L156) | 机制 | 采集时间、启用组件与过滤条件进入数据入口，冻结视图仍可采集，不照搬宿主锁 |
| 布局 | [DioxusLabs/taffy · `fn get`](https://github.com/DioxusLabs/taffy/blob/fd161b15b2602abdbc368b7ca489edc0b721898a/src/tree/cache.rs#L272) | 宿主 | 按输入和运行模式区分测量及最终布局，字体代改变须使本地缓存失效 |
| ABI | [google/zerocopy · `trait TryFromBytes`](https://github.com/google/zerocopy/blob/b72affffea969a161552c391c3c94067acf8d0a4/zerocopy/src/lib.rs#L1988) | 宿主 | 借鉴受检位表示，另审字节序、填充、冻结与权限，禁止裸转型 |
| 图集 | [grovesNL/glyphon · `fn try_allocate(`](https://github.com/grovesNL/glyphon/blob/8c1c2abdac42b08a4d835022809cd0be13d7fe06/src/text_atlas.rs#L72) | 机制 | 矩形分配失败检查最近使用记录，本帧和在途页禁止逐出，满时回退 |
| 塑形 | [harfbuzz/rustybuzz · `fn shape`](https://github.com/harfbuzz/rustybuzz/blob/9faca967408677f17bc15366dbdc3d2b683d1489/src/hb/shape.rs#L14) | 隔离 | 方向、脚本、语言和特性参与计划，缺字与双向簇须差分，不在内核解析外部字体 |
| 统计 | [HdrHistogram/HdrHistogram_rust · `fn record`](https://github.com/HdrHistogram/HdrHistogram_rust/blob/91a99b87df92afdcad1a94f3b8f91a9f0d2ff001/src/lib.rs#L850) | 宿主 | 记录失败显式计数，检验越界和饱和，禁止悄悄截断尾延迟 |
| 光栅 | [linebender/tiny-skia · `fn fill_path`](https://github.com/linebender/tiny-skia/blob/3f723f61b2553fef01a515086a013369c5e2661b/src/painter.rs#L125) | 宿主 | 用同一路径、填充规则、变换和掩码作像素差分，先统一颜色空间 |
| 场景 | [linebender/vello · `struct Scene`](https://github.com/linebender/vello/blob/b14c41d4efb5aa1127c8509366185559cbd08720/vello_gpu/src/scene.rs#L258) | 机制 | 拆分视口、绘制参数与条带，保留软件回退，拒绝 GPU 常驻前提 |
| 分配 | [microsoft/mimalloc · `_mi_page_free_collect`](https://github.com/microsoft/mimalloc/blob/2ee7ccfd8929cb22178d678b9855fdf1b10327b0/src/alloc/page.c#L454) | 机制 | 分开远程释放与页内空闲链，验跨核积压和所有者退出，拒绝移植宿主虚存接口 |
| 装箱 | [nical/etagere · `fn deallocate`](https://github.com/nical/etagere/blob/10672e1fff2f28f9ec524e5fa3332f1b46f4f1ed/src/bucketed.rs#L286) | 隔离 | 桶释放与货架清理分开计量，测可用总面积大却无法容纳目标矩形 |
| 长表 | [ocornut/imgui · `bool ImGuiListClipper::Step(`](https://github.com/ocornut/imgui/blob/34e18a4b854a19f7fe8bb4e1185d3e332ab0950f/imgui.cpp#L3686) | 机制 | 按可见范围步进，变行高、首行缺失和键盘越界滚动须回归 |
| 字形 | [pop-os/cosmic-text · `struct CacheKey {`](https://github.com/pop-os/cosmic-text/blob/f9a7e68750a19b0128723791143f7851954b8fa8/src/glyph_cache.rs#L19) | 宿主 | 字体、字形、字号位型、子像素桶入键，本地补字体代与栅格策略 |
| 压缩 | [PSeitz/lz4_flex · `fn decompress_into`](https://github.com/PSeitz/lz4_flex/blob/be80a3c6b33a810bd9f7e39dc8a854be11784878/src/block/decompress.rs#L383) | 隔离 | 调用者提供输出片，核实际返回长度和上限，截断或字典错代整块丢弃 |
| 物理页 | [rcore-os/buddy_system_allocator · `fn dealloc`](https://github.com/rcore-os/buddy_system_allocator/blob/da68b6d0bd74e539116898f21d44552417966afc/src/lib.rs#L183) | 宿主 | 以请求大小与对齐推出阶次，对照保留洞和错误阶归还，禁止直接使用裸指针释放 |
| 集合 | [RoaringBitmap/roaring-rs · `fn ensure_correct_store`](https://github.com/RoaringBitmap/roaring-rs/blob/34ad1de09e641ede923ffc16deb0a5cf975033fa/roaring/src/bitmap/container.rs#L232) | 宿主 | 数组和位图按基数转换，测阈值抖动与转换峰值，不固化上游常数 |
| 排版 | [servo/unicode-bidi · `fn visual_runs`](https://github.com/servo/unicode-bidi/blob/9a8c7b03be01def5cf7014b89d5af90f7382fdad/src/lib.rs#L669) | 隔离 | 逐段解析方向再按行取得视觉运行段，测跨行选择与逻辑原文复制 |
| 损伤 | [Smithay/smithay · `fn damage_output`](https://github.com/Smithay/smithay/blob/0bb29c0e6719d72b8f77dfdd95d79cf0b6e78497/src/backend/renderer/damage/mod.rs#L435) | 机制 | 按输出变换和缓冲年龄合并历史，零年龄或历史不足全绘 |
| 字素 | [unicode-rs/unicode-segmentation · `fn next_boundary`](https://github.com/unicode-rs/unicode-segmentation/blob/67ddffeb89e0582be8eed611bcea6661f78c23fb/src/grapheme.rs#L785) | 隔离 | 分片求下一边界，保留前文请求，测组合符、旗帜和跨块 ZWJ |
| 分配 | [yvt/rlsf · `fn allocate`](https://github.com/yvt/rlsf/blob/fb850f038f2bdf927ea1f3c75a6d23fbd3f62b64/crates/rlsf/src/tlsf.rs#L773) | 宿主 | 对齐开销受检加法后查询两级空闲表，验极端对齐和碎片，拒绝直接移植 unsafe 实现 |

## 从现有实现反查新参照

| 本地决策 | 既有清单入口 | 新入口及交回本地的检查 |
|---|---|---|
| [图层和字体](RENDER_COMPONENT_PIPELINE.md) | `ttf-parser` 拆字体表，Linux 显示与输入路径见[系统参照](SYSTEM_REFERENCE_IMPLEMENTATIONS.md) | 分割、BiDi、rustybuzz、cosmic-text、glyphon 分段差分。选字、光栅、装箱、可见和读屏各有独立结果 |
| [共享页与分配](NATIVE_DATA_PLANE.md) | `vm-memory` 区域、`vm-virtio` 描述符、`virtio-drivers` 交接、`linked-list-allocator` 对照、`heapless` 有界容器 | zerocopy 验表示，buddy 查阶，rlsf 查空闲表，mimalloc 查异地释放。用同一释放轨迹查泄漏和跨域残留 |
| [可恢复读取](NATIVE_DATA_PLANE.md) | littlefs 恢复、FAT 外部边界、[Linux 与 FreeBSD 启动](BOOT_REFERENCE_IMPLEMENTATIONS.md) | Arrow 选择、Roaring 容器、LZ4 输出上限与 Argus 分块合并评审。索引失效回到权威数据，压缩错误不造缺测值 |
| [交互及遥测](MODERN_SYSTEM_BASELINE.md) | seL4 权限、FreeRTOS 与 Embassy 唤醒、既有 UART 和键盘 | bottom 与 btop 验采集和显示分频，ImGui 验长列表，AccessKit 验增量语义，HdrHistogram 比较长尾。输入与授权保留本地来源校验 |

## Argus 的四条独立线索

在已有 Argus 仓库用 `git show 39b9ab15d88474203ed2442c5b91c5293504d6df:<路径>` 查证。根 LICENSE 为 GNU AGPL v3 文本。vendor 条款逐件核对。只比较行为，不搬代码、平台后端或内存限额。

| 仓内路径与符号 | 读到的条件 | GateOS 的独立复验 |
|---|---|---|
| `vendor/gpui_renderer_d3d11/src/frame_damage.rs` 的 `Frames::stale`、`drew`、`deferred`、`presented` | 按缓冲保留代回溯损伤，历史上限为缓冲数两倍。画过仍保留未呈现集合，历史断档全画 | 双缓冲 A/B 交替，B 忙时 A 又变，下一次与完整光栅逐像素比较。显示完成按本地后端契约判定 |
| `vendor/gpui_renderer_d3d11/src/atlas_upload.rs` 的 `stage_large_tile`、`retire_staging` | 大块上传暂存按可见性及是否仍有大图回收 | 可见转隐藏时校验设备在途所有权，完成前不回收页，独立量暂存峰值 |
| `crates/argus-core/src/history/index/decoded_sys.rs` 的 `CachedDecodedSys::try_new`、`Drop` 与同目录 `cache.rs` | 检查加法并原子预留，最后持有者释放后扣回。V5 解码列上限 16，进程解码额度 6 MiB 计入索引预算 24 MiB | 逐出仍有读者时不得返还存活字节。独立设总额与租户子额，拒绝分配时继续分片读取 |
| `crates/argus-core/src/history/minute_v6/sys_block.rs` 的 `decode_v6_sys_block` | 先验封装 CRC，按分钟掩码与通道数限制解压，按有效位读分钟，检查覆盖段数 | 保留缺口和部分覆盖，另验乘加溢出、跨块截断、投影缺列与取消。V5 缓存限制不能套到 V6 格式 |

## 社区疑问如何变成测试

- [Arrow #5523](https://github.com/apache/arrow-rs/issues/5523) 经 GitHub API 核对。长连续段易跳读，细粒度过滤会增加段开销。固定版源码已有 `Selectors` 和 `Mask`。用相同命中数的连续、随机和交替分布比较转换与解码字节，不从议题关闭状态推断收益。
- 以下论坛只取得搜索摘要，原帖细节未核实，不作为规范依据。[Rust mmap 讨论](https://users.rust-lang.org/t/how-unsafe-is-mmap/19448)提示检查映射期间原地改写和替换文件两条路径。对照 `vm-memory` 与本地 `TextRef`，写别名未冻结时退回复制。
- [SDL 呈现与擦除](https://discourse.libsdl.org/t/how-to-undraw-unrender/54508)引出交换后缓存内容是否仍在。对照 Smithay 的 `age` 条件与 Argus，未知年龄清空目标后完整重建，指针不得留影。
- [OSDev 保留区](https://forum.osdev.org/viewtopic.php?t=44274)与[位图自举](https://forum.osdev.org/viewtopic.php?t=33909)引出跨洞合并问题。将启动保留区、ACPI 与设备洞插在伙伴中点，逐页归还后仍不得发出保留页。

## 离线核验与换版

从工作区根目录按机器清单的 `repo` 把 `/` 换成 `--`。在 `target-gateos-upstream/modern/<owner>--<repo>.git` 运行 `git fsck --connectivity-only --no-dangling`、`git rev-parse <commit>:<source>` 和 `git show <commit>:<source>`，逐项核对 `blob`、一基 `line`、`symbol` 及 `license_files`。仓库丢失时在独立空目录 `git init --bare`，从清单对应的公开 GitHub 仓库 `git fetch --depth=1 --no-tags <url> <commit>`，以提交对象寻址。不可得就标为缺证，禁止改用新 HEAD 冒充。切版同时比较调用者、负例、条款和包特性，不执行上游构建脚本。缓存不入产品树。
