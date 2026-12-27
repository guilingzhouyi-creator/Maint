# 背景复用的成熟实现与测量记录

将[重绘规范](DESKTOP_RASTER_PIPELINE.md)和[资产池](VISUAL_ASSET_POOL.md)分别落实到真实生产者、消费者和回收路径。以下引用只支持对应机制。公开应用接口无法证明 Windows 桌面管理器的私有实现。借鉴算法不授予复制图像、字体和代码的许可。

## 1. 观察上游的决策点

| 固定版本证据 | 上游处理 | 在 GateOS 验证的取舍 |
|---|---|---|
| GNOME Mutter 的[纯色、平铺和输出缓存](https://github.com/GNOME/mutter/blob/82ab7d4a669065d4602375ad45b97333198218d2/src/compositor/meta-background.c#L682-L751)、[更新结束](https://github.com/GNOME/mutter/blob/82ab7d4a669065d4602375ad45b97333198218d2/src/compositor/meta-background.c#L830-L843) | 纯色可直接返回，满足条件的壁纸可重复采样，复杂情况按显示器脏标记构建纹理 | 纯色、行填充、局部像素和整面分级。输出换代只失效相关对象。不能假设裸机有离屏纹理预算 |
| Mutter 的[裁剪空间](https://github.com/GNOME/mutter/blob/82ab7d4a669065d4602375ad45b97333198218d2/src/compositor/meta-background-content.c#L708-L753) | 区分场景与对象坐标，再选择相交区 | 用旋转、非整数缩放和跨带光标验证变换。裁剪不能改变图案原点 |
| Windows 11 [Mica](https://github.com/MicrosoftDocs/windows-dev-docs/blob/b71781ecae073a85f8ed9bc032f6f23e9433e5c6/hub/apps/design/style/mica.md#L11-L13) | 长驻窗口使用不透明材质，构建视觉时对壁纸采样一次，随主题和壁纸变化 | 只从获准母版派生色调。换主题重建，失焦简化，锁定立即撤销。无需实时抓取背后窗口 |
| Direct2D [位图图集](https://github.com/MicrosoftDocs/win32/blob/bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583/desktop-src/Direct2D/improving-direct2d-performance.md#L95-L107)、[彩色底图与图元遮罩](https://github.com/MicrosoftDocs/win32/blob/bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583/desktop-src/Direct2D/improving-direct2d-performance.md#L134-L190) | 整体静止时可复用彩色位图，局部稳定时可缓存几何覆盖，多个小对象合并存储 | 同图标不同颜色复用遮罩。比对滤波边界与独立贴图，记录分配浪费和碎片 |
| DXGI [增量呈现](https://github.com/MicrosoftDocs/win32/blob/bc82a65f74ef2c4f2f44a3d7db5f7cfebfdc3583/desktop-src/direct3ddxgi/dxgi-1-2-presentation-improvements.md#L56-L78) | 提交区内每个像素必须有效，轮换缓冲要处理历史重叠 | 用交替覆盖、移动、回退和丢帧检查旧像素。暂存带不持有可靠历史 |
| Windows Terminal [字形查找与行界](https://github.com/microsoft/terminal/blob/105bb39c99541ebe0e3a52ba4e8815b6d2bac2b9/src/renderer/atlas/BackendD3D.cpp#L1160-L1187)、[图集重建](https://github.com/microsoft/terminal/blob/105bb39c99541ebe0e3a52ba4e8815b6d2bac2b9/src/renderer/atlas/BackendD3D.cpp#L752-L847) | 查找缺失时绘制，按字形实际范围扩展行损伤，独立管理图集大小 | 覆盖重音、下伸、跨行外溢、换字体及扩容时仍有旧引用。无需把 D3D 引入软光栅库 |
| Skia [字形缓存清退](https://github.com/google/skia/blob/26927bacbb64eeaa051923d8a912b8d9073d4d54/src/core/SkStrikeCache.cpp#L212-L248) | 合并数量和字节压力，从低优先级尾部查找可删除项，尊重固定引用 | 分开限制小项数量和大项字节，验证全固定时可快速拒绝。上游批量清退比例不直接当系统预算 |

## 2. 同一条带的宿主对照

`3372912bf8dcbdb3a0c07f78ba019a4eb5d173e6`，Rust 1.100.1，`x86_64-pc-windows-gnu`。隔离 Cargo 包 `--release` 直接依赖目标版本的 `os-abi` 和 `os-gfx-raster`。本机同一进程单线程，未固定 CPU 和系统负载。问题限定为已有正确底图时，向同一暂存区写出相同 122,880 像素需要多少时间。

- `SlateDark`、Wide、BGRX8888、紧密步幅、全尺寸画布。先调用 `draw_silk_wallpaper_band` 一次生成全帧参照，首次调用分别约 7.29 和 27.88 ms，仅各一次，未含分配。以 `copy_from_slice` 从该面取同一全宽条带，与同一函数直接画条带比较。每批 128 次，固定 y 热复用，预热一批后交替顺序测九批，`black_box` 消费输入输出，每批后逐像素核验。
- 表中为批均值的中位数及最小至最大，单位 µs/带。每带 480 KiB。复制额外读取同量源数据，完整源面额外占用约 7.91 或 31.64 MiB。热区结果不能预测冷缺页、整屏漫游或实际内存总线流量。

| 输出与带高 | 起始 y | 直接绘制 | 复制已生成像素 |
|---|---:|---:|---:|
| 1920×1080 × 64 行 | 0 | 6.39 [6.33, 6.63] | 18.59 [18.18, 19.07] |
| 同上 | 512 | 552.55 [548.00, 567.20] | 18.27 [17.94, 19.77] |
| 同上 | 960 | 548.82 [547.95, 554.90] | 18.12 [17.91, 18.35] |
| 3840×2160 × 32 行 | 0 | 6.47 [6.35, 6.61] | 18.57 [18.10, 19.11] |
| 同上 | 1056 | 550.44 [544.21, 574.48] | 18.24 [18.04, 18.86] |
| 同上 | 2112 | 506.04 [504.59, 530.65] | 18.13 [18.03, 19.40] |

**含义**　纯渐变行重算成本仅为复制的约三分之一，复杂区域重算耗时约为复制的 28–30 倍。对每类资产单独比较 `生成 + 管理 + 命中次数 × 恢复` 和同等可见工作的重算成本。未测列边界表、局部瓦片、冷缓存及其他图层。没有提交、扫描和裸机帧率结论。

## 3. 正确性与后续复测

- 宿主逐像素检查覆盖 640×479、641×481、1920×1080、3840×2160，步幅多 11 像素，BGRX/RGBX、正常/低色/高对比/锁定、16/32/64 行共 96 组。全帧、分带重绘和逐行复制一致，末带和行尾哨兵通过。仅证明复现同一输出，不能证明该输出足够平滑。
- 在上述两种宽屏正常模式中取横向 `[1/2, 3/4)`，逐列查高度 `[1/2, 0.62)` 内相邻行最大单通道差所在的行。两种分辨率都只出现 23 个不同行号，最大差的列间范围均为 165–185 个 8 位色阶。这是亮弧位置量化的诊断，不作为目标图的硬编码断言。
- 改造时从连续母版独立高精度积分，检查增加采样密度后的收敛，再比较候选的边缘覆盖误差、最坏位置、绝对色差和相邻瓦片接缝。覆盖 100/125/150/200% 缩放、奇数尺寸、非零原点、所有边角与分带相位。相同算法整帧与分块必须逐像素一致。对细线、文字和交叉弧另做物理显示检查。
- 复测空闲、移动指针、反复开合菜单、两个终端交替遮挡、全屏暴露、换代与压力回收。分别报告首次可见、单事件 p95/p99、重算/恢复/提交像素、驻留峰值、失败重试和回收差。帧级收益须附同目标前后对照，按[工作区规则](../AGENTS.md)复核预算。
