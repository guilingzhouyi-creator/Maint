# GateOS 成熟实现参考目录与禁止重造清单

**目的**　防止模型或新贡献者从零重写已经成熟的算法、容器、协议和驱动接口。本文是 `os/` 工作区的设计门禁和交接索引。

**强制原则**　先复用本地 SSOT，再参考成熟外部实现，最后才讨论新实现。新实现必须证明复用路径不满足 GateOS 的明确约束，并保留与参考实现的差异、验证和迁移边界。

## 1. 模型执行规则

在写低阶算法、数据结构或接口前，必须按以下顺序执行。

1. **查本地实现**　搜索 `os-abi`、`os-tcb`、`os-arch-x86_64`、对应驱动 crate 和 Ring1 服务。先读模块骨架、公开 API、测试和门禁。
2. **查本地门禁**　查看 `os-gates`、`AGENTS.md`、依赖图、代码尺寸、分配、unsafe、协议版本和驱动层级要求。
3. **查成熟参考**　使用本文的同类实现列表和官方文档。优先看标准库、内核文档、成熟库源码和协议规范，避免只看博客或模型生成代码。
4. **做复用判定**　记录“直接复用、适配封装、仅参考、明确排除”四选一。不能用“想自己控制实现”作为排除理由。
5. **写设计差异**　说明数据布局、并发模型、生命周期、错误语义、上限、unsafe 范围和目标硬件差异。
6. **先写合同测试**　固定格式、边界、拒绝、取消、回收、重启和故障路径，再写实现。
7. **验证后才优化**　先保证参考语义等价，再测量 CPU、内存、分配、尾延迟、功耗代理和故障恢复成本。

如果没有完成第 1 至 5 步，不得新增通用容器、锁自由算法、序列化协议、驱动请求接口或 Ring0 ABI。

## 2. 本地 SSOT 优先级

下表中的本地实现是 GateOS 当前首选。新代码应直接使用其公开类型或通过小型适配层使用，不能复制内部代码到另一个 crate。

| 需求 | 首选本地实现 | 适用边界 | 禁止的重复实现 |
| --- | --- | --- | --- |
| 有界单所有者 FIFO | `os/crates/kernel/os-abi/src/fixed_ring.rs` `FixedRing<T, CAP>` | `Copy` 元素、编译期容量、2 的幂容量、无堆 | 在驱动中重新写 `% Q` 环、`VecDeque` 替代、手写 head/tail |
| 多生产者固定环 | `os-abi/src/mpsc_ring.rs` `MpscBatchRingV2` | 受限批量 IPC 和共享环 | 每个驱动自定义 MPSC 环或无界队列 |
| 共享内存 SPSC | `os-abi/src/shm_spsc.rs`、`shm_ring.rs` | 固定槽位、明确 owner、CRC 和背压 | 直接共享裸指针或自定义发布协议 |
| 64 槽占用与分配 | `SlotMask64`、`AtomicBitPool64`、`GenSlotPool64` | 槽位上限 64、代次句柄、O(1) 释放 | `Vec<bool>`、重复 bit scan、裸索引无代次 |
| 4096 位集合 | `BitSet4096` | 固定上限的页面、能力或对象集合 | 每个模块自定义 bitset |
| 缓存线隔离和 SeqLock | `CachePadded`、`SeqLockWords` | SMP 计数、只读快照和有界词集合 | 手写 padding、无证明的原子顺序 |
| 名称索引 | `NameBucketIndex128`、`fnv1a32_bucket_128` | 128 桶确定性索引和受限名称 | 各服务自定义 hash 表、把 hash 当安全身份 |
| CRC32C 与摘要 | `os-abi/src/codec.rs`、`crypto.rs`、架构硬件后端 | ABI 帧、摘要、固定格式验证 | 散落的 CRC、字符串 hash 代替摘要、重复 `ranges_overlap` |
| SHA-256 和恒时比较 | `os_abi::Sha256`、`ct_eq`、`domain_hash` | 绑定摘要、意图摘要和审计 | 自制哈希、普通比较处理秘密值 |
| 规范 UTF-8/ASCII | `os-abi/src/utf8.rs`、`ascii_fmt.rs` | ABI 和固定缓冲区文本 | 每个服务自写截断、边界或大小写逻辑 |
| 固定容量缓存/逐出 | Ring1 现有 `eviction`、`storage_views` 和项目登记的 LRU/逐出类型 | 有明确容量、版本和恢复语义 | 无界 HashMap、隐式全局缓存、静默丢弃 |
| 定时器 | `os-tcb/src/sched/timer_wheel.rs`、`KernelAsyncPort` | 有界定时器、取消代次和批量完成 | 每个服务自写时间轮或轮询 sleep |
| 异步请求/完成 | `os-abi::AsyncSqeV2/AsyncCqeV2`、`KernelAsyncPort` | Ring1/Ring2 到 Ring0 的批量事件 | 额外 syscall ABI、阻塞式自定义 RPC |
| 批量 IPC | `BatchSqeV2`、`BatchCqeV2`、`BatchPumpV2` | 固定缓冲描述、操作上限和完成回执 | 每个服务自定义批量格式 |
| 能力槽位和代次 | `os-tcb/src/cspace`、`GenHandle`、`lease`、`cap_obj` | 不可伪造能力、撤销、租期和范围 | 全局整数 ID、路径、裸指针、模型生成权限 |
| 状态机 | `os-abi/src/state_machine.rs`、各 FSM SSOT | 显式状态、单向转移和终态 | 分散布尔值、字符串状态、隐式回退 |
| 操作/计划契约 | `operation_abi`、`native_bus`、`idl`、`bus_frame` | 版本化 Operation IR、预览、批准和回执 | 直接把自然语言或 JSON 转成 Ring0 调用 |
| 驱动请求和设备生命周期 | `driver_abi`、`driver_loop`、`device_abi`、对应 `os-drv-*` | 驱动域隔离、取消、复位和 DMA 许可 | 每个驱动重新定义请求状态机 |
| DMA/IOMMU 描述 | `dma_nvme`、`driver_grant`、`passthrough_abi`、架构 IOMMU 模块 | 页权限、设备域、IOTLB 失效和生命周期 | 物理地址直传、无 IOMMU 回退、整堆映射 |
| 依赖图 | Ring1 `dep_graph.rs` | 有界 DAG、阻塞者和确定性解析 | 各服务自写拓扑排序或递归遍历 |
| 审计和回执 | `audit`、`receipt_ledger`、`governance/receipt`、`audit_merkle` | 绑定摘要、阶段、主体和恢复证据 | 只打印日志、无幂等键、单一全局状态 |

### 2.1 直接复用的判定

“直接复用”包括导入现有类型、调用现有纯函数、使用现有 ABI，或在 Ring1 建立不改变语义的窄适配器。适配器必须保持原始错误码、容量、代次和撤销语义。

“复制一份再改名”不算复用。若现有模块缺少功能，应优先扩展原模块或登记一个明确的分层新模块，避免两个 SSOT 逐渐漂移。

## 3. 成熟外部实现参考

外部实现用于验证算法和接口设计的成熟模式。GateOS 不直接复制与其许可证、平台假设、unsafe 边界或内核模型不相容的代码。

| 主题 | 优先参考实现 | 从中借鉴 | GateOS 适配要求 |
| --- | --- | --- | --- |
| Rust 有界容器、原子和内存序 | Rust `core`/`alloc` 文档与源码，<https://doc.rust-lang.org/core/> | API 语义、Ordering、整数边界、Option/Result 约定 | Ring0 继续零堆和 safe Rust，不能为了模仿泛型实现引入分配或 unsafe |
| Rust 原子环和并发容器 | `crossbeam` bounded/channel 设计，<https://github.com/crossbeam-rs/crossbeam> | 生产者消费者协议、epoch/回收思路、测试方法 | GateOS 固定容量、无 GC、无阻塞热路径。复用思想前先对照本地 `MpscBatchRingV2` |
| Linux lock-free ring | Linux tracing ring buffer 文档，<https://docs.kernel.org/trace/ring-buffer-design.html> | head/tail、嵌套写入、提交和读取边界 | 只参考协议，不复制 Linux 的上下文假设。保留 GateOS 的固定槽位、能力和回执 |
| Linux io_uring | 内核文档，<https://docs.kernel.org/userspace-api/io_uring.html> | SQE/CQE、批量提交、取消和异步完成 | GateOS 使用已有 `AsyncSqeV2/AsyncCqeV2`，不能另造 syscall ABI。必须保留能力范围和审计 |
| eBPF verifier | Linux BPF 文档，<https://docs.kernel.org/bpf/verifier.html> | 有界执行、状态抽象、拒绝不安全程序 | GateOS 不把 verifier 当授权。操作仍需能力、预算、批准和对象绑定 |
| Linux device model / driver core | <https://docs.kernel.org/driver-api/driver-model/index.html> | 设备生命周期、绑定、热插拔和引用关系 | GateOS 使用隔离驱动域、固定状态机和明确复位，不把驱动放入 Ring0 |
| DMA API | <https://docs.kernel.org/core-api/dma-api-howto.html> | mapping ownership、同步、方向和回收 | 映射绑定设备域和请求代次，默认拒绝无 IOMMU 的物理 DMA |
| Linux XArray / IDR | <https://docs.kernel.org/core-api/xarray.html> | 代次索引、稀疏索引和回收思路 | GateOS 小容量场景优先 `GenSlotPool64`/`BitSet4096`，不能引入无界树或全局 ID |
| Linux RCU | <https://docs.kernel.org/RCU/whatisRCU.html> | 读多写少的版本和回收思想 | 只在能证明生命周期和固定回收上界时适配。不能用 RCU 掩盖撤权和 DMA 回收 |
| seL4 capability system | <https://sel4.systems/Info/Docs/> | capability、TCB 范围、证明假设和对象生命周期 | 对照 `os-tcb/cspace`，记录未覆盖硬件、启动、编译器和驱动假设 |
| QNX Neutrino IPC/微内核 | <https://www.qnx.com/developers/docs/> | 消息、脉冲、优先级、服务和驱动隔离 | GateOS 采用有界异步请求、取消和背压，禁止透明网络失败和无限同步等待 |
| Windows WDF | <https://learn.microsoft.com/windows-hardware/drivers/wdf/> | 设备栈、请求对象、队列、PnP、电源和取消回调 | 参考状态机和清理顺序，GateOS 仍保持驱动 `no_std`、零堆和 Ring1 隔离 |
| Windows IRP | <https://learn.microsoft.com/windows-hardware/drivers/kernel/i/o-request-packets> | 请求所有权、完成例程和取消语义 | 不复制可变 IRP 指针模型。使用版本化固定请求和单一完成者 |
| Plan 9 namespaces/9P | <https://9p.io/plan9/>、<https://9p.io/sys/doc/9.html> | per-process 资源视图、服务树和统一发现 | 执行仍使用类型化引用、能力、代次和错误状态，路径只用于发现和显示 |
| DPDK ring/mempool | <https://doc.dpdk.org/guides/prog_guide/ring_lib.html>、<https://doc.dpdk.org/guides/prog_guide/mempool_lib.html> | cache-aware ring、批处理、对象池和 NUMA 亲和性 | GateOS 复用性能测试方法，不照搬 hugepage、用户态设备直通和无安全域假设 |
| SPDK NVMe | <https://spdk.io/doc/nvme.html> | 用户态 NVMe 队列、批处理和轮询模型 | 先通过 IOMMU、驱动域、取消、复位和回执验证，不能把轮询当作恢复机制 |
| Tokio/async Rust | <https://tokio.rs/tokio/tutorial> | 任务取消、背压、结构化并发和测试方法 | Ring0 不引入 runtime。Ring1 适配时必须有固定预算、取消传播和无阻塞设备路径 |
| Cap'n Proto / FlatBuffers | <https://capnproto.org/>、<https://flatbuffers.dev/> | 零拷贝 schema、版本和访问边界 | GateOS 已有 `idl`、TLV、bus frame。除非 ABI 评估证明必要，不新增第三种 wire format |
| OpenTelemetry | <https://opentelemetry.io/docs/specs/otel/> | trace/span/context、聚合指标和语义约定 | 观测字段必须脱敏、有界且不改变执行。回执和安全审计使用本地契约 |
| Linux perf/PMU | <https://perf.wiki.kernel.org/> | 计数器、采样、基准隔离和事件解释 | 计数器只能做诊断或基准，不能直接授予能力或改变租户公平性 |

## 4. 算法和数据结构的选择门

### 4.1 允许直接使用的类别

- 本地已经存在且有测试、门禁和明确容量的类型。
- Rust `core` 中的整数、切片、数组、原子和 `Result` 语义。
- 已有 ABI 的版本化编解码器、CRC、SHA、TLV、固定环和能力描述。
- 经过证明或明确基准的标准算法，例如 CRC32C、SHA-256、位图、确定性哈希和有界时间轮。

### 4.2 必须先写设计记录的类别

- 新的锁自由或无锁容器。
- 新的内存回收方案、epoch/RCU、hazard pointer 或对象池。
- 新的 hash、树、索引、压缩、序列化或加密接口。
- 新的调度器、批量 IPC、异步协议、驱动请求或 DMA 描述。
- 新的张量、超图、Steiner、路径、分区或预测算法。
- 任何会改变 Ring0 ABI、能力范围、回执、预算、取消或恢复的接口。

设计记录至少包含：成熟参考、许可证和版本、现有本地实现、为何不能直接复用、数据布局、并发模型、线性化点、所有权、回收、溢出、失败和恢复、资源上限、unsafe 证据、代表性基准和迁移计划。

### 4.3 默认禁止

- 用 `Vec`、`HashMap`、`String` 或无界 channel 替代 Ring0 的固定容量结构。
- 在驱动中自写环形队列、DMA 映射、IRQ 状态机、取消协议或重复 CRC/范围判断。
- 以全局整数、路径、设备序号、模型输出或字符串替代能力和代次。
- 引入第二套与已有 `AsyncSqeV2/AsyncCqeV2`、`BatchSqeV2/BatchCqeV2`、`BusFrameHeaderV2` 平行的 ABI。
- 为了微优化复制算法实现却没有基准、等价测试或回退路径。
- 使用博客、单个代码片段、模型建议或未固定版本的“最佳实践”作为唯一依据。

## 5. 接口复用路线

### 5.1 新需求的最短路径

```text
需求
 -> 查本地 SSOT
 -> 复用现有类型/函数
 -> 窄适配器
 -> 合同测试
 -> 目标基准
 -> 只有缺口明确时扩展原 SSOT
 -> 需要全新抽象时提交设计记录
```

优先扩展以下已有接口，而不是新建平行版本。

| 新需求 | 先扩展 |
| --- | --- |
| 新异步事件 | `AsyncEventKind`、`AsyncSqeV2`、`AsyncCqeV2`、`KernelAsyncPort` |
| 新批量操作 | `BatchSqeV2`、`BatchCqeV2`、`BatchPumpV2` |
| 新设备类型 | `DeviceDescV2`、`DriverMatchRuleV2`、`DriverClassManagerPort`、对应隔离 driver host |
| 新 DMA 能力 | `DriverGrantBundleV2`、`IommuMapDescV2`、`DeviceAdmissionPort` |
| 新计划动作 | `OperationManifestV2`、`NativeOperationSpec`、`PLAN_LIFECYCLE_FSM` |
| 新资源或对象 | `TypedResourceRef`、`GlobalObjectRefV2`、`ObjectVersion`、能力槽位 |
| 新回执阶段 | `OperationReceiptLedger`、governance receipt 和现有状态机 |
| 新共享分发代价模型 | `FanoutCostModel`、`VerifiedPlan` 和统一规划验证器 |
| 新缓存/逐出策略 | 现有 Ring1 cache/eviction 模块和固定容量测试 |
| 新观测字段 | 现有 telemetry/audit/diagnostic frame，先确认隐私和预算 |

### 5.2 适配器的四项不变量

每个适配器必须保持：

1. **范围不扩大**　不增加能力、对象、目标、DMA 区域或预算。
2. **版本不倒退**　不把新请求降级成旧 ABI 后跳过新检查。
3. **错误不吞掉**　不把撤权、预算、身份、超时、未知回执折成成功或普通 `Skip`。
4. **回收不遗漏**　取消、超时、关闭、复位和重启都走同一清理和对账路径。

## 6. 参考实现使用记录模板

新增算法、容器、协议或驱动接口时，在设计文档中加入下面的表格。

| 项目 | 内容 |
| --- | --- |
| 问题边界 | 需要解决的具体问题和最大容量 |
| 本地 SSOT | 文件、符号、测试和门禁 |
| 外部参考 | 项目、版本/提交、官方文档、许可证 |
| 复用判定 | 直接复用 / 适配封装 / 仅参考 / 明确排除 |
| 排除原因 | 具体技术原因，不能写“需要自研” |
| 所有权 | 谁创建、借用、发布、取消、回收 |
| 并发 | 生产者/消费者、线性化点、内存序、锁序 |
| 失败 | 溢出、满、撤权、超时、复位、重启和未知状态 |
| 资源 | 栈、堆、队列、DMA、CPU、尾延迟和上限 |
| 安全 | 能力、版本、IOMMU、W^X、审计和隐私 |
| 验证 | 合同、故障注入、模型/标量等价、基准和回退 |
| 迁移 | 如何接入现有 SSOT，如何避免平行实现 |

## 7. 模型检索提示

下一位模型开始工作时，应先执行以下检索并阅读结果，不要直接生成容器或接口。

```text
搜索本地符号：
FixedRing, MpscBatchRingV2, LocalSpscProducer, SlotMask64,
GenSlotPool64, BitSet4096, CachePadded, SeqLockWords,
NameBucketIndex128, Crc32cHasher, Sha256, AsyncSqeV2, AsyncCqeV2,
BatchSqeV2, BatchCqeV2, KernelAsyncPort, CapSpace, GenHandle,
DriverDomainLoop, IommuMapDescV2, DriverGrantBundleV2,
OperationManifestV2, NativeOperationSpec, PLAN_LIFECYCLE_FSM,
FanoutCostModel, VerifiedPlan

阅读入口：
ос/AGENTS.md
os/docs-internal/REFERENCE_IMPLEMENTATIONS.md
os/docs-internal/SYSTEM_ARCHITECTURE.md
os/docs-internal/ATG_INTEGRATION.md
```

检索结果必须与当前工作树和测试一致。历史记忆只能作为参考索引，不能替代当前源码、门禁和运行结果。

## 8. 交接和回忆规则

项目记忆应记录以下内容。

- 采用了哪个本地 SSOT 和外部参考实现。
- 为什么直接复用、适配或排除。
- 新增了哪些不变量、上限、错误语义和回退。
- 哪些基准和故障测试已经通过，哪些仍未运行。
- 哪个设计记录或算法标识能让下一位模型找到完整上下文。

不要把一次临时错误、未经验证的性能猜测、秘密、完整载荷或临时能力写进长期记忆。若本地实现后来变更，记录应标注过期并指向新 SSOT。

## 9. 当前 GateOS 交接重点

1. 共享分发继续使用 `FanoutCostModel` 设计路线，先扩展现有 v1，不新建第二套 HPWL 或路径计费。
2. Ring0 继续使用 `os-abi` 的 ABI、固定环、位图、CRC/SHA、能力、DMA 和异步事件。任何新低阶结构先证明本地类型不适用。
3. 驱动继续使用 `os-drv-*` 的 host loop、class manager、grant、device admission 和现有测试。禁止在驱动 crate 中创建平行 Ring、DMA 或请求状态机。
4. AI 只能生成候选计划、参考实现摘要和测试建议。系统验证器仍是唯一的执行准入点。
5. 性能优化必须提交基线、交替实验和尾延迟证据。通过预算门禁不等于证明新算法有效。
