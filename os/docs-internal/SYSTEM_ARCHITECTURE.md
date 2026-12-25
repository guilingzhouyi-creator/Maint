# GateOS 系统级架构补充

**状态**　设计基线与实施约束。本文补充 Ring0、Ring1、Ring2、驱动、硬件、现代交互和 AI 协同的整体架构。文中“必须”表示架构验收要求。它不代表所有接口已经实现。

**适用范围**　`os/` 原生系统工作区。宿主 Maint 依旧遵循自己的边界和发布规则。

**核心原则**　人决定目标和授权，AI 处理规划、不确定性和解释，系统维护事实、仲裁执行、记录证据并提供恢复路径。

**实施入口**　2026-12-25 按 `4030cc32` 抽查。先读[子系统契约与故障验收](SUBSYSTEM_CONTRACTS.md)，再按第 11 节进入各领域。第 14 节及以后分波次保留当时的实现记录和测量值。跨版本冲突时，以目标提交的入口、消费者和回收路径重新取证，历史测试计数不累计为本次覆盖率。

## 1. 设计结论

GateOS 采用以下组合。

1. 以能力、版本和显式授权为安全根，而不是以路径字符串、全局 ID、进程名称或模型判断为安全根。
2. 以小型无堆 Ring0 机制层承载地址空间、调度原语、IPC、异步事件、IOMMU 和硬件中断。策略、协议解析、设备策略、文件系统和 AI 适配位于更高层。
3. 以有界消息和共享内存描述大数据。短消息走固定环，长数据走受 IOMMU 保护的只读或读写映射，避免把设备缓冲区直接暴露给不可信主体。
4. 以“事实查询、计划预览、批准、提交、验证、恢复”作为人和 AI 共用的操作生命周期。自然语言只是输入形式，不能直接成为系统调用。
5. 以现代设备拓扑和硬件能力为可选加速条件。能力缺失时保留正确、可解释、可回退的路径，不以硬件优化改变权限或数据语义。
6. 以数据来源、代次、预算、回执和可观测证据作为交互的一部分。用户看到的是可理解的后果和风险，熟练用户使用相同类型契约获得批量和自动化能力。
7. 对任何硬件、驱动、预测模型和远端服务采用默认拒绝、有界资源、可撤销授权、明确失败和可对账恢复。

## 2. 老系统可借鉴的机制与需要避免的问题

老系统提供的是机制经验。GateOS 只迁移可验证的结构，避免复制当年的全局状态、隐式权限和不可恢复接口。

| 来源机制 | 可借鉴的部分 | 历史风险 | GateOS 落点与防护 |
| --- | --- | --- | --- |
| Unix 文件描述符、管道和组合工具 | 小而清晰的对象句柄、可组合的流、文本和脚本友好性 | 全局路径语义、隐式继承、字符串命令注入、错误和状态混杂 | 使用类型化对象引用和受限查询视图。保留管道式组合，但每个动作生成 `Operation IR`，不可把原始文本传入 Ring0 |
| Plan 9 命名空间、9P 和 per-process view | 每个主体可拥有自己的资源视图，资源以服务树暴露，远端与本地使用同一接口 | “一切文件”会丢失类型、事务、权限细节，网络失败容易伪装成本地失败 | 提供类型化资源树和服务接口。路径只用于发现和显示，执行使用稳定对象引用、代次和能力。远端状态必须显式显示来源和不确定性 |
| Mach 端口、能力和 copy-on-write 大块传递 | 端点能力、端点本地命名空间、端口集合、按页共享大数据 | 端口权利生命周期复杂，消息队列和优先级反转容易产生死锁，COW 语义需要清晰回收 | 使用不可伪造的能力、固定大小消息头、租期、撤销代次、背压和有界队列。大对象只通过有权限的页映射传递 |
| QNX 同步消息、优先级继承、脉冲和微内核服务 | 请求-接收-回复的清晰生命周期，硬件事件与服务消息分离，驱动在隔离服务中运行 | 同步等待可能形成循环依赖，优先级继承可能扩大调度影响，分布式透明性会掩盖网络失败 | 采用有界异步请求和显式取消。只在证明无循环、预算明确的路径使用同步回复。远端调用保留远端标签、期限和重试状态 |
| seL4 能力模型与形式化证明 | 把授权能力作为不可伪造对象，按 TCB 范围定义证明目标 | 证明假设可能被忽略，硬件、引导、编译器和驱动仍在信任边界外 | 对每项证明记录假设、范围和未覆盖层。保持 `os-abi`、`os-tcb` 小而无堆，驱动和架构端口单独审计，不把“通过 lint”当成证明 |
| Windows NT 对象管理、I/O 管理器、驱动栈和 WDF | 设备栈、请求对象、取消例程、PnP/电源回调、框架化队列和用户态驱动 | 原始请求包和内核驱动共享状态易出现竞态、死锁、UAF、取消路径遗漏 | 采用版本化 `IoRequest`、固定状态机、取消令牌、所有权转移和单一完成者。原始硬件操作限制在架构端口和最小驱动框架 |
| Unix 早期全局管理员和 setuid 传统 | 说明集中式管理操作的可用性需求 | 权限过大、审计不足、撤权不及时、工具链注入 | 使用可委托的最小能力、一次性批准上限、撤权代次、预算和操作回执。管理员身份不能替代本次授权 |
| 传统 monolithic kernel | 紧密数据结构和低调用开销 | 驱动缺陷扩大到整个内核，故障恢复困难，发布耦合 | 只把必要机制放入 Ring0。设备策略、协议栈、文件系统和 AI 适配保持在隔离服务。性能不足通过共享页、批处理和硬件队列解决 |

### 2.1 不能复制的历史模式

- 不以“所有东西都是字符串”作为内核接口。
- 不让驱动、应用或模型共享一个可变全局状态表。
- 不用全局路径或全局进程 ID 代替能力和版本。
- 不把同步阻塞当作默认并发模型。
- 不把网络透明当成故障透明。
- 不允许拥有管理员身份的服务自动扩大调用方权限。
- 不允许一次成功执行覆盖撤销、审计、回执和清理失败。
- 不用硬件型号推断语义。硬件只是提供能力，策略决定是否采用。

## 3. 分层和信任边界

```mermaid
flowchart TD
    H[人类与交互界面] --> A[AI 协同层]
    A --> O[Operation IR 与计划审查]
    H --> O
    O --> R2[Ring2 SDK、控制台、应用]
    R2 --> R1[Ring1 服务、驱动宿主、对象和策略]
    R1 --> B[有界 IPC、共享页、固定环]
    B --> R0[Ring0 TCB 机制]
    R0 --> AP[架构端口与硬件适配]
    AP --> DEV[设备、IOMMU、MMIO、IRQ、DMA]
    R1 --> E[审计、回执、观测、恢复]
    A --> E
```

### 3.1 Ring0

`os-abi` 和 `os-tcb` 保持以下约束。

- `no_std`、零堆、零 panic、`forbid(unsafe_code)`、整数边界明确。
- 只处理能力、地址空间、线程、调度、IPC、异步事件、固定环、IOMMU 和中断原语。
- 不解析自然语言、JSON、设备专有协议、文件系统路径和业务操作枚举。
- 不保存未界定生命周期的调用方指针或设备缓冲区。
- 任何等待、队列、定时器和中断路径都有最大工作量和最大内存。

### 3.2 架构端口

`os-arch-x86_64` 是受审计的硬件边界，集中存放必要的 `unsafe`、CPUID、MSR、页表、APIC、IOMMU、MMIO、缓存和时间源操作。每个操作必须有具体的 `SAFETY` 证据，说明地址来源、对齐、长度、别名、生命周期、权限和排序。

架构端口暴露能力结果，不暴露任意寄存器写入。设备驱动只能通过已验证的端口接口使用硬件。故障路径需要完成中断屏蔽、队列停止、DMA 解绑、IOTLB 失效、资源回收和设备复位。

### 3.3 Ring1

Ring1 拥有对象、服务、驱动策略、策略解释、设备发现、存储、网络和回执。它重新验证 Ring2 传入的请求，不信任 Ring2 的能力声明、对象字符串、坐标、负载长度或模型建议。

Ring1 服务使用强类型请求和固定容量结构。长数据通过受控共享页传输。每个外部效果必须绑定主体、操作、对象版本、预算、批准范围、幂等键和回执。

按启动模式确定必需职责。首版建议 `sysd` 作为唯一必驻控制根，监督、撤权、治理和目录各有状态所有者，共用一次等待。目前多个服务库与控制根共址，共享故障范围。持久卷、图形和设备按实际硬依赖增加提供者。可能阻塞的 I/O 和不可信解析须离开监督路径，独立运行前必须验证隔离和回收。

### 3.4 Ring2

Ring2 负责交互、SDK、应用和托管 AI 桥接。它可以提供人类友好的路径、表单、搜索、自然语言和可视化，但不能把界面状态作为权限来源。所有入口最终转化为同一份 `Operation IR` 和同一套服务端检查。

图形模式由 Ring1 监督会话，Ring2 桌面独立常驻，允许零个窗口终端。桌面和控制台各自调用 `run_ring2_app_loop`。已有菜单申请、动态装载、独立通道和按角色退出路径。系统全屏控制台另有直启和恢复职责。普通窗口退出只回收对应实例，显式注销才清理会话。首帧、并发退出和撤权后的资源归还须分别验证。详见[进程生命周期](TERMINAL_LIFECYCLE.md)。

业务服务默认在独立 `UserApplication` 实例中按需运行。系统根据受信登记选择提供者，应用仅获限定操作的租约。共享、委托与后台存活分别授权。会话、桌面、终端、服务以及已提交效果分别回收或对账。

## 4. 现代人的操作与交互习惯

### 4.1 同一操作契约，多种入口

按需终端提供命令行。桌面和独立应用可以提供快捷操作、表单或资源树。SDK 与 AI 助手可以直接提交有界请求。各入口对同一领域操作生成同语义请求，分别校验实际主体和授权。下述呈现要求按客户端能力适配，终端通过提示符、顺序输出和查询实现。

```text
意图 -> 事实查询 -> 计划草案 -> 影响预览 -> 用户批准 -> 执行 -> 回执 -> 结果与恢复
```

界面默认显示以下信息。

- 将改变什么对象，当前版本和来源是什么。
- 目标范围、预计时间、资源预算和可能的副作用。
- 哪些条件已确认，哪些仍未知，哪些来自用户输入。
- 失败会停在哪里，是否可撤销，如何对账或恢复。
- 是否需要高风险批准，以及批准的有效期和范围。

熟练用户可以批量确认和复用计划。批量确认不能扩大对象集合、时间范围或权限上限。多候选时界面必须要求选择或显示选择规则，不能静默选择首项。

### 4.2 对话式与非对话式并存

AI 对话适合澄清目标、比较方案、解释风险和生成预览。命令面板和表单适合重复、无歧义、可键盘操作的任务。两者共享操作契约和回执。

离线、无模型或模型不可用时，系统仍应能完成发现、查询、拒绝、预览、审批、救援和回滚。AI 不是系统控制面的单点依赖。

### 4.3 人类接管和可逆性

用户可以随时暂停等待中的计划。暂停后系统报告当前状态、已完成副作用、未完成目标和可恢复操作。接管不会将隐藏的模型状态直接暴露为系统权限，也不会让界面绕过服务端检查。

高风险操作采用一次性批准和明确提交点。审批页面必须展示规范化后的实际参数，不显示只在模型上下文中存在的隐含参数。

## 5. AI 协同人交互式范式

### 5.1 角色分工

| 角色 | 可以做什么 | 明确不能做什么 |
| --- | --- | --- |
| 人 | 设定目标、范围、授权、风险偏好、批准和停止 | 不能要求系统忽略硬性安全不变量 |
| AI | 查询事实、生成候选计划、解释差异、发现未知、提出澄清问题 | 不能自授予能力、伪造事实、直接构造 Ring0 调用或隐藏不确定性 |
| 系统 | 验证契约、仲裁能力、执行、记录回执、恢复和拒绝 | 不能把模型置信度当作授权或事实 |
| 驱动 | 使用被授予的设备域和队列，报告硬件事实 | 不能改变对象权限、越过 IOMMU 或吞掉取消 |

### 5.2 AI 操作协议

AI 只使用受限工具和有界 `Operation IR`。每个操作包含以下字段。

```text
operation_id
subject_id
intent_summary
input_references
normalized_arguments
expected_effects
protected_objects
approval_requirement
resource_budget
time_limit
retry_policy
minimum_evidence
recovery_plan
```

执行前分六层检查。

1. **语法**　字段、长度、枚举和版本正确。
2. **语义**　对象、版本、目标和参数匹配。
3. **能力**　主体拥有所需能力，能力代次仍有效。
4. **策略**　策略和批准范围允许该效果。
5. **资源**　CPU、内存、DMA、队列、存储和时间预算足够。
6. **执行**　提交前复核，发送后以回执和观测确认。

模型返回的每个事实必须带来源、代次和新鲜度。无法证明的内容标为未知。系统允许模型把不确定性转化为问题、跳过优化或请求人类确认，但不允许把未知转化为成功。

### 5.3 协同上下文和记忆

AI 记忆只保存已批准的项目事实、设计决策、验证结果和未决缺口。秘密、原始载荷、临时能力、端点身份和未经确认的推断不进入长期记忆。

上下文引用使用稳定的文档、符号、提交或回执范围。AI 续作前重新检查文件和系统状态，不把历史摘要视为当前事实。用户的纠正形成带来源的决策记录，过期记录必须显式标记。

### 5.4 多 Agent 的边界

多个模型可以并行做只读检索、测试分析和候选方案比较。只有一个明确的执行协调者能提出计划，系统服务仍是最终仲裁者。并行 Agent 不能共享可变授权状态，不能互相授予能力，不能绕过人类批准。

## 6. 驱动架构

### 6.1 驱动层次

```mermaid
flowchart LR
    U[应用或Ring2] --> S[Ring1设备服务]
    S --> F[设备框架与策略]
    F --> D[隔离驱动域]
    D --> A[架构端口]
    A --> I[IOMMU与中断重映射]
    I --> H[PCIe/USB/存储/网络设备]
```

| 层 | 责任 | 失败影响 |
| --- | --- | --- |
| 设备服务 | 命名、能力、租期、队列和可见状态 | 一个服务或设备域，不扩大到 TCB |
| 设备框架 | 请求状态机、取消、超时、PnP、电源和资源回收 | 单一设备域，保留可诊断回执 |
| 隔离驱动域 | 设备专有协议、固件命令、队列管理、错误恢复 | 设备域或驱动进程，不直接写任意物理内存 |
| 架构端口 | MMIO、IRQ、DMA 映射和复位原语 | 受审计硬件边界 |
| Ring0 | 页表、能力、调度、IPC、IOMMU 原语 | 最小 TCB，避免设备专有语义 |

### 6.2 请求状态机

每个驱动请求使用固定状态机。

```text
Created -> Validated -> Queued -> Prepared -> InFlight
InFlight -> Completed
InFlight -> CancelRequested -> Cancelled
InFlight -> TimedOut -> Quiescing -> Recovered
Any non-terminal state -> Failed -> Quiescing -> Recovered
```

必须只有一个完成者。取消和超时都需要处理设备已完成、设备未知和队列已重置三种情况。设备复位前必须停止新请求、屏蔽中断、等待或标记 DMA、撤销 IOMMU 映射并记录未决回执。

### 6.3 DMA 和 IOMMU

现有 `os-arch-x86_64` 已具备默认拒绝 DMA、4 KiB 对齐、读写权限、非执行映射、设备域和 IOTLB 失效的实现基础。系统级架构要求如下。

- 每个设备和驱动域有独立 IOMMU 域，设备未附着时不能 DMA。
- 共享缓冲区按最小范围映射，禁止把整个堆或整个地址空间映射给设备。
- DMA 映射必须绑定请求生命周期和所有权，完成、取消、超时和复位都要解绑。
- 设备写入的缓冲区默认不可执行。需要 CPU 读取时先完成同步和边界验证。
- ATS、PRI、PASID、SR-IOV、固定大页和设备直通只在硬件能力、隔离域、撤销和复位语义都被验证后启用。
- 任何 IOMMU 或中断重映射初始化失败都保持默认拒绝，不回退为物理地址 DMA。

### 6.4 中断、队列和背压

优先使用 MSI-X、硬件队列和批处理，把中断路由到拥有对应队列的 CPU 集合。中断处理只做确认、记账和唤醒，复杂协议运行在隔离服务。门铃合并和自适应轮询必须受延迟和 CPU 预算限制。

队列需要显式的生产者、消费者、所有者和容量。满队列返回可区分的背压状态。不得通过丢弃完成事件来缓解压力。设备重置时所有队列条目都必须进入回执账本的明确状态。

## 7. 硬件特性利用策略

### 7.1 能力矩阵

| 硬件特性 | 适合用途 | 约束 | 证据 |
| --- | --- | --- | --- |
| P/E/LP-E 核心与 HFI | 将低延迟、吞吐、后台任务分到合适核心 | 不以型号直接推断业务语义。受 HFI、温度、电源和调度状态影响 | CPUID、HFI、调度采样和交替基准 |
| SMT | 隐藏等待、提高吞吐 | 共享执行资源可能恶化尾延迟和隔离 | 同核、异核和 SMT 开关对照 |
| LLC 与 NUMA | 本地内存和队列放置，减少远程访问 | 不能从 LLC/NUMA 编号推断网络拓扑或授权关系 | SRAT/CPUID、内存访问基准和迁移成本 |
| PCID/TLB | 减少地址空间切换开销 | 失效和权限改变必须完整刷新 | 页表、ASID/PCID 失效测试 |
| 固定环和共享页 | 批量 IPC、设备队列、零拷贝边界 | 需要所有权、内存序和撤销语义 | 并发故障测试、无堆检查、缓存一致性测试 |
| SIMD/SHA/CRC | Ring1 数据校验、压缩和批量拷贝 | 不进入 `os-abi`/`os-tcb`，必须有标量回退 | 特性探测、结果等价、节能和尾延迟基准 |
| IOMMU、ACS、PASID | DMA 隔离、设备域和地址翻译 | 设备共享、固件和平台缺陷需保守回退 | DMAR/IVRS、IOTLB、设备域和故障注入 |
| MSI-X 和中断重映射 | 多队列设备低争用处理 | IRQ 亲和性和热插拔要可回收 | 中断计数、队列延迟、重置测试 |
| RDRAND/RDSEED 和可信时钟 | 随机数、租期、时间排序 | 失败时必须有策略，不把单一源当安全证明 | 熵健康、TSC/HPET 校准和回退测试 |
| 大页和预取 | 大块只读数据、减少 TLB 压力 | 碎片、写放大、共享和撤销成本 | 工作集对照，不改变正确性路径 |

### 7.2 调度与内存亲和性

系统先保证隔离、截止期和预算，再优化亲和性。每个服务可声明低延迟、吞吐、后台、实时或隔离组需求。声明必须经过策略检查，不能直接指定任意 CPU 或绕过公平性。

队列、共享页、驱动状态和工作线程优先放在同一 NUMA 节点。迁移前测量远程访问、缓存失效和功耗成本。热插拔、休眠、功耗限制和 HFI 变化都会增加硬件代次，旧规划和旧亲和性提示必须失效。

### 7.3 性能目标

性能优化采用总成本模型。

```text
总成本 = 规划 + IPC + 内存移动 + 驱动处理 + 设备等待
        + 中断/轮询 + 队列积压 + 回执/审计 + 恢复成本
```

任何优化至少报告 p50、p95、p99、最坏样本、CPU、内存、分配次数、功耗代理、队列深度和错误率。只显示平均吞吐不能作为验收。

## 8. 隔离、不变量和恢复

### 8.1 隔离不变量

1. **地址隔离**　Ring0、Ring1、驱动域和应用域不能通过未授权映射互读写。
2. **能力隔离**　能力不可伪造、可撤销、带代次和范围，权利不能由字符串或模型生成。
3. **设备隔离**　默认拒绝 DMA，设备域和中断域不能越界。
4. **时间隔离**　请求、队列、重试和回执都有期限和预算。
5. **故障隔离**　驱动、模型、远端服务和 UI 崩溃不改变已提交的权限和回执。
6. **版本隔离**　对象、协议、硬件拓扑和计划代次必须一致才能提交。
7. **观测隔离**　诊断和 AI 上下文不得读取超出授权范围的载荷和身份。
8. **恢复隔离**　未知结果不能被假定为失败或成功，必须通过对账闭合。

### 8.2 恢复顺序

所有外部效果采用以下顺序。

```text
停新请求 -> 保留当前状态 -> 屏蔽新硬件事件 -> 对账已见效果
-> 取消未提交资源 -> 解绑 DMA -> 复位设备或服务
-> 恢复账本 -> 重新准入未完成计划 -> 释放过期租期
```

恢复过程必须可以在没有 AI、没有网络、没有图形界面的情况下运行。AI 可以解释状态和提出恢复计划，但不能成为恢复路径的唯一实现。

## 9. 开发、验证和发布门禁

### 9.1 分层验证

| 层 | 证据 | 通过条件 |
| --- | --- | --- |
| 静态边界 | `os-gates`、AST、依赖图、unsafe 审计 | 无越界依赖、无未记录 unsafe、无生产测试标记 |
| 协议合同 | 编码、长度、版本、未知字段、错误路径 | 双端拒绝畸形和过期输入 |
| 单元和故障 | 单元、属性、DST、故障注入 | 取消、撤权、超时、队列满和重启语义闭合 |
| 裸机和虚拟硬件 | QEMU、目标机、IOMMU、设备复位 | 硬件能力缺失时安全回退 |
| 性能 | 固定工作集、交替运行、尾延迟和资源计量 | 优化收益覆盖自身成本，失败不恶化安全路径 |
| 人机交互 | 可发现性、预览、批准、接管、离线救援 | 用户能理解后果、来源、风险和恢复 |
| AI 协同 | 事实来源、计划差异、未知处理、拒绝和复核 | 模型错误只产生可见失败，不产生越权效果 |

### 9.2 硬件和驱动回归矩阵

每个驱动至少覆盖设备存在、设备缺失、能力降级、热插拔、DMA 超界、IOMMU 失效、MSI-X 降级、队列满、取消、超时、复位、固件错误、断电恢复和重启。测试结果同时记录硬件能力、拓扑代次、构建、微码、温度和电源状态。

### 9.3 交互验收

同一操作分别从人类表单、命令面板、SDK 和 AI 入口发起，必须生成等价的规范化计划。以下情况必须可见并可解释。

- 参数缺失、多个候选、数据过期、权限不足、预算不足和拓扑变化。
- 计划已经批准但提交前失效。
- 部分目标完成、目标状态未知和需要人工对账。
- AI 建议与系统事实冲突。
- 模型不可用、网络不可用或图形界面不可用。

## 10. 未来融合方向

### 10.1 可优先验证的方向

1. **不可变快照和只读对象分发**　最适合复用当前共享分发模型。先做 L1 影子观测，再验证真实分支复制。
2. **设备队列和批量 IPC 的硬件亲和性**　利用固定环、MSI-X、NUMA 和 LLC。必须证明取消、背压和复位语义。
3. **存储读取与校验流水线**　结合 DMA 受控映射、硬件 CRC/SHA 和只读页。先比较 CPU、缓存、DMA 和回执的总成本。
4. **AI 生成的只读诊断计划**　AI 先提出查询和差异解释，系统用相同 `Operation IR` 验证，默认无外部效果。
5. **设备健康和恢复助手**　仅允许读取证据、生成隔离的恢复预览，提交仍需明确批准和设备状态复核。

### 10.2 暂缓方向

- 跨隔离域共享可变数据。
- 逐端加密或按目标裁剪后的共享传输。
- 让模型直接调整 Ring0 调度、IOMMU 映射、固件或电源策略。
- 以预测延迟替代真实队列和硬件回执。
- 通过兼容层重新引入不可审计的全局管理员和任意 shell。
- 在没有目标级回执和恢复账本时启用多目标写入。

## 11. 与现有文档的关系

- [进程分级与循环](PROCESS_TOPOLOGY.md)定义各模式的最低就绪条件、执行位置、事件消费、容量与故障范围。
- [服务申请与回收](SERVICE_ACTIVATION.md)定义系统和业务装载分支、租约、共享、限额与撤销。
- [成熟实现参考](REFERENCE_IMPLEMENTATIONS.md)列出各机制的本地落点、迁移风险和反例。

- [Ring0 边界审计](RING0_BOUNDARY_AUDIT.md)定义 TCB、依赖和审核证据。
- [常驻桌面与按需终端](TERMINAL_LIFECYCLE.md)规定启动、隔离、输入、作业和回收的实施顺序。
- [终端操作契约](CONSOLE_ARCHITECTURE.md)定义 REPL、类型管道和服务调用。
- [命令输出与验收](CONSOLE_PROJECTION.md)从查询、空表、依赖和回执反推各层职责。
- [共享分发完整架构](FANOUT_ARCHITECTURE.md)定义快照、规划、分支复制、逐目标回执和未来代价模型。
- [共享分发路线图](FANOUT_ROADMAP.md)定义可交接的 A0–A5 实施阶段。
- [仓库工作区指南](../AGENTS.md)定义代码边界、构建和验证要求。

## 12. 现阶段交接

优先验证跨域副作用的先后顺序。先确保旧代请求、错槽回包、未知介质和未完成的硬件撤销不会改变其他主体的状态，再接通通用服务。每条新增路径写清谁保留失败现场、谁允许重试、谁能证明资源重新可用。具体反例见[子系统契约第 4 节](SUBSYSTEM_CONTRACTS.md)。

进程和服务工作按[进程分级第 5 节](PROCESS_TOPOLOGY.md)的四阶段推进，先验证最后一个前端退出后的系统进展。桌面与终端的 L0–L4 按[终端生命周期](TERMINAL_LIFECYCLE.md)接入各阶段。无头业务可在隔离和激活通过后单独验收。

以下顺序仅适用于设备与共享分发优化。

1. 在 Ring1 设备服务中找出权威拓扑、能力代次和驱动域所有者。没有权威来源就记录缺口，不用测试替身冒充生产事实。
2. 把驱动请求状态机和目标级回执扩展为固定容量、可对账的状态结构。先覆盖设备取消、复位和未知完成。
3. 以一个只读设备队列或不可变存储快照作为首个真实工作负载，保持 L0/L1 默认路径。
4. 分别测量硬件亲和性收益、共享分发收益、AI 协同成本和恢复成本。禁止把模型计数合并成单一性能数字。
5. 只有在真实目标机、IOMMU、设备复位、回执恢复和人类接管都通过后，才考虑 L2 受控启用。

## 13. 参考来源与证据范围

外部参考用于识别机制，仓库中的接口、测试和门禁才决定 GateOS 是否采用。

- Plan 9 资源与命名空间概览　<https://9p.io/plan9/>。
- seL4 官方项目与验证资料　<https://sel4.systems/>。
- QNX Neutrino 微内核资料　<https://www.qnx.com/products/neutrino-rtos/>。
- Microsoft Windows Driver Frameworks　<https://learn.microsoft.com/windows-hardware/drivers/wdf/>。
- Microsoft I/O request packets　<https://learn.microsoft.com/windows-hardware/drivers/kernel/i/o-request-packets>。
- Intel VT-d 资料入口　<https://www.intel.com/content/www/us/en/developer/articles/technical/intel-virtualization-technology-for-directed-io.html>。
- Mach 历史资料仅用于端口和消息能力机制对照，不作为 GateOS 实现依赖。

外部资料的描述可能覆盖不同版本和平台。任何设计判断必须由本地实现、目标硬件测试和项目门禁重新验证。

## 14. 非对称 4 KiB 共享内存域隔离与可插拔本地化配置包契约（M1–M4 已落地）

### 14.1 单前端共享页权限矩阵（历史配置）

下表保留旧版名称和尺寸供迁移对照。当前布局以[控制域定义](../crates/kernel/os-abi/src/process/fast_status.rs)、[遥测](../crates/kernel/os-abi/src/process/runtime_telemetry.rs)、[消息](../crates/kernel/os-abi/src/ipc/console_shm.rs)、[目录](../crates/kernel/os-abi/src/idl/catalog_view.rs)及实际映射为准。单前端审计不覆盖并存客户端。桌面与终端不得互读输入或回包，也不得共用可写游标、请求槽、心跳和暂存页。

`ConsoleShmPortalV2` 顶部 64 KiB 控制窗口按 4 KiB 页对齐划分为 6 个硬件强制内存域（SSOT 定义于 `os-abi/src/fast_status.rs::CONSOLE_SHM_CONTROL_DOMAINS`，由 `os-boot-uefi` 在启动期建页并逐页审计 `PML4 #1`/`PML4 #2`，`os-user-rt` 通过 `Ring1PortalView` / `Ring2PortalView` 在编译期镜像同一非对称权限）：

| 内存域 | 页范围 | Ring 0 (HHDM) | Ring 1 (`CR3 #1`) | Ring 2 (`CR3 #2`) | 承载对象 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Domain A | Page 0 (`0x0000..0x1000`) | RW+NX | **RO+NX** | **RO+NX** | `ConsoleShmPortalHeaderV2`、`KernelFastStatusV2`（64 B 无锁 Seqlock）、`ConsoleLiveTelemetryV2` |
| Domain B | Page 1 (`0x1000..0x2000`) | RW+NX | **RW+NX** | **UNMAPPED (`#PF`)** | `AuthenticatedPeer`、Ring 0 -> Ring 1 `UpcallRing` |
| Domain C1 | Page 2 (`0x2000..0x3000`) | RW+NX | **RO+NX** | **RO+NX** | `InputRing`（64 槽 `KeyEventV2`）与同页零额外 RAM `PointerRing`（32 槽 `PointerEventV2`，偏移 `0x2900`）生产者游标 |
| Domain C2 | Page 3 (`0x3000..0x4000`) | RW+NX | RW+NX | RW+NX | `InputRing` / `PointerRing` 消费者游标、`StreamRenderHeartbeatV2`、`ConsoleDirtyBatchV2` |
| Domain C3 | Page 4 (`0x4000..0x5000`) | RW+NX | **RO+NX** | **RW+NX** | `ConsoleIpcRequestV2`（Ring 2 -> Ring 1 请求） |
| Domain D | Pages 5..15 (`0x5000..0x10000`) | RW+NX | **RW+NX** | **RO+NX** | `ConsoleIpcReplyV2`、`ConsoleTypedTableReplyV2`（单 CRC32C 表格直传）、`CatalogProjectionView<32>`（含 512 B 只读值提示池 `hints_pool`）、8 KiB 只读 `LOCALE.PACK` 暂存槽 |
| Domain E | Pages 16+ (`0x10000..`) | RW+NX | RW+NX | RW+NX | L0 64 px 分带流式像素暂存区（`CONSOLE_PORTAL_FLAG_BAND_STAGING`，默认 `64 px` = 4 字符行 = `256 KiB` L2-Hot，较全屏 `3.00 MiB` 直省 `-2.75 MiB`；T2 审批卡按 2 个 64 px 带流式直绘） |

同步落地的 Ring 0 可复用物理帧域（`os-kernel/src/mem_domain.rs`）对动态 DMA/页表帧实行按域配额记账与 HHDM 释放前零化擦除（Zero-on-Free）；Ring 2 通过 `KERN_WAIT_FLAG_COMMIT_DIRTY` 将脏矩形提交与 `band_y_origin` 合并入 `UserWaitNotify` 单 Trap，空转 `CR3` 切换按 Domain B 未决上调或 64 次节流触发，并在 `flush_slot_mask` 激活时使用单上下文 `INVPCID`。

### 14.2 底座中性英文规范与安装器/引导器可选语言/字体包接口（设计契约 + 零堆只读解析器已落地）

- **底座零非英文硬编码**：GateOS 原生内核、IDL 动词、状态栏与帮助文本统一编译标准中性英文（`EnglishDefaultLocale`、`Ascii8x16FontAtlas`），不在基础镜像中内置任何中文硬编码、个人路径或全局 `root` 隐喻（提示符采用主体与会话能力路径 `human@s1  kern.ns://s1/workspace  T0..T2  ep:1`）。
- **未来安装器 / UEFI 引导联动路径（待安装器阶段接入）**：
  - 安装器按用户选择的区域设置向 ESP 写入可选只读配置包 `\EFI\OS\CONFIG\LOCALE.PACK` 与可选宽字符点阵包 `\EFI\OS\CONFIG\FONT.PACK`。
  - 启动阶段由 Ring 1（经 `LocalePackStagingPort` / `ShmLocaleStagingBuffer`）对配置包执行 Magic、版本、CRC32C、严格递增 ID、合法 UTF-8 及零 `ESC`/`C0`/Unicode Bidi 覆盖校验，通过后写入 Domain D 8 KiB 只读槽；Ring 2 经 `OverlayLocaleCatalog` 与 `FontAtlasPort` 零堆读取，任何缺包、损包或缺失键均自动回退至 `EnglishDefaultLocale` 与 `Ascii8x16FontAtlas`。

### 14.3 分带渲染管线、无损矩形合并、参数补全与多指针零绕过驱动治理（P1–P5 & V1–V6 已落地）

- **无损精确分带合并与细胞级 Diff（Bug R1/R2 根治）**：`TerminalGridSoA` 采用 `4 B/cell` `PackedCell(u32)` 与独立 `status_bar` 缓冲（滚动 `O(1)`，状态栏零搬移），`coalesce_dirty_rects_exact` 仅在无额外覆盖面积（相邻同 `y`/同 `h` 或相邻同 `x`/同 `w`）时合并脏矩形，彻底根绝跨行包围盒把临时分带缓冲内未光栅化旧像素 `blit` 进帧缓冲的幽灵字符缺陷；`paint_highlighted_input` 改为单趟着色写入，单次光标移动仅脏 `<= 2` 单元格；`display_packed_raster` 预编码 21 色 LUT 并以 `fill_blank_cell_clipped` 快路跳过空白格字形位图。
- **按需细滚动条、底部呼吸缓冲与压缩回卷**：`reserved_bottom_rows = 2` 固定保留 Row 44 16 px 呼吸缓冲带与 Row 45 顶部 1 px 分割线；`ScrollbackRing`（16 KiB 二次幂环形缓冲 + 256 行 RLE 描述符，零堆）支持键盘（`PageUp`/`PageDown`/`Shift+Up/Down`/`Ctrl+Home/End`）与 PS/2 IntelliMouse 硬件滚轮实时回卷；右侧 `4 px` 细滚动条通过 `ScrollbarDrawOp` 状态机按需显隐——回卷未溢出时恒隐藏（右侧零像素），溢出后显现，执行 `console.clear`/`Ctrl+L` 时精确擦除回背景色。
- **四态 Schema 驱动补全与零噪声交互**：Ring 2 `compute_schema_completion` 基于只读 `CatalogProjectionView<32>` 与 512 B `hints_pool` 实现四态补全（`Verb` / `FlagName` `[REQ]`/`[OPT]` / `FlagValue` `[VAL]` / `PipeStage` `[PIPE]`），列表选中替换保留整行前缀与光标；空行回车静默换行，缺值 `--flag` 给出精准错误提示（无泛型语法误报）。
- **零额外 RAM 双鼠标/滚轮输入与零绕过设备管理器**：Domain C1/C2 复用剩余空闲页空间承载 `PointerRing`（32 槽 `PointerEventV2`），`os-drv-input` 提供硬件无关 `PointerDevicePort` 适配 PS/2 IntelliMouse 4 字节协议、VirtIO-Input 与通用 USB HID，并由 `DualPointerArbitrator<4>` 支持 `MergedAggregate`（默认双鼠同滚并保留硬件 `device_uid` 溯源）与 `IndependentDual`（主/副双鼠标独立仲裁与单设备故障隔离）；Ring 0 `DriverAuthorityTable::register_driver_admitted` 强制仅 `KernelCore`/`GovernanceControl` 域准入且校验全总线 `device_uid` 独占，Ring 1 `DeviceManagerCore` 以 64 槽 `uid_lut` 与 `DriverMatchRuleSet` 提供 `O(1)` 声明式总线匹配与故障隔离重启（0 硬编码驱动名）。
- **极限低内存瘦身与栈帧原地直写**：Domain E 收敛至 `64 px`（`256 KiB` L2-Hot）、启动页表池收敛至 `48` 页、Ring 1/Ring 2 栈精准定容（`24`/`30` 页）并消除 `InteractiveConsole` 与 Ring 1 `LiveTelemetryQueryProvider` 的大栈临时副本（查询表原地直写 Domain D SHM），将全系统启动物理总占用压降至 `~1.01 MiB`（状态栏可比口径 `mem:0.53/207MiB`，较原始 `3.26 MiB` 下降 `-83.7%`）。

### 14.4 16:9 原生无缝视口、零唤醒滚动条、通用 Ring 2 运行时与合成器控制/数据面拆分（W1–W3 已落地）

- **16:9 原生宽屏与 0 px 无缝底栏（W1）**：`os-boot-uefi` 按 `1280×720 -> 1280×800 -> 1366×768 -> 1600×900 -> 1024×768` 优先选择真 16:9 GOP 模式（`156×43` 文本区 + `16 px` 呼吸缓冲带 + `22 px` 满宽无缝底栏 dock，底边 `y = fb_h - 1` 零黑缝）；`TerminalGridSoA` 以 `DirtyRowMask128([u64; 2])` 支持高达 `1920×1080`；运行时 `console.theme` 触发全屏边到边背景重绘并经 Domain C2 `StreamRenderHeartbeatV2::active_theme_preset` 原子同步至 `sys.status`；滚动条改为三态零空转唤醒模型（`Hidden` / `PinnedHistory` / `Transient { hide_at_tick }`），静止态零绘制、滚轮或按键回卷后自动显现并在回底 1.2s 后精确擦除归零；同时补齐 `SYSD.ELF` 默认工作区清单（`workspace` / `build-only` / `audit`）、结构化 Ring 1 错误回执（`ERR(<code>:<Name>): <hint>`）及 `run-qemu-console.sh gui` 实盘 VT-d + VirtIO-Blk 在线初始化（`disks_online = 1`）。
- **`.bss` 静态零拷槽与通用 Ring 2 应用 SDK（W2）**：`os-user-rt` 提供 `StaticBssSlot<T>`（`SHT_NOBITS` `.bss` 零磁盘/零栈拷贝，配合 `#[repr(u8)]` / `BssOption` 与全零常量构造，将 Ring 2 栈自 `30` 页压降至 `12` 页 `48 KiB`，净抵消 1280 px 分带缓冲增量后仍净省 `8 KiB` 物理内存），以及通用 `Ring2App` / `Ring2LoopHost` / `IdlCallSpec` / `invoke_ring1_idl` 客户端 SDK；`os-console-bin` 收敛为 `Ring2App` 的薄客户端，并由异构第二应用 `StatusMonitorApp` 契约测试验证零控制台耦合。
- **多 Ring 2 槽位、内核瘦身与合成器控制/数据面拆分（W3）**：移除裸机 `os-kernel/src/main.rs` 冗余 4-tick 演示主循环，使 `os-kernel` 二进制回落至 `47,384 B`（`<= 49,152 B`）；`os-kernel` 内核调度/路由切换至泛化多 Ring 2 槽位与焦点分发（`is_user_session_slot` / `focused_user_slot` / `resolve_resume_user_slot` / 逐槽 `slice_ticks`）；引入 `SurfaceLeaseV2` / `SurfaceLeaseTable<8>` 实现合成器控制面（Ring 1 `CompositorEngine::export_surface_leases` 仅在布局/弹窗/焦点变化时发布租约）与数据面（Ring 0 `SurfaceCommitOp` 硬件遮挡裁剪直刷 GOP，帧路径零 Ring 1 往返）分离。

### 14.5 深度 DOD、全链路编译期常量化与浅栈低哈希热路径改造（D1–D4 已落地）

- **零 `.data` 段净化、W^X 只读硬化与门户去单态化（D1）**：归零 `Cpl3ProcessTable` 静态初始值与四份链接脚本将 `.data.rel.ro`/`.got` 移入 `:rodata`（`PF_R`），实现全部 5 个裸机产物 `.data == 0 B`（`os-blkdrv-bin` 收敛为严格 2-PHDR 全只读镜像，`-4,096 B`）；裸机 CPL3 产物统一启用 `os-abi/compact-crc`；`os-user-rt/src/portal.rs` 重构为非泛型 `project()`（保持精确 `4/4` `unsafe`）并改为按需读取 `ConsoleLiveTelemetryV2`，消除轮询期冗余 CRC32C。
- **Ring 1 `.bss` 静态槽、10 页浅栈与零拷贝跨环管道（D2）**：`SYSD_STATE` 借 `Option<IdlOpContractV2>`（利用 `NativeOpKind` 零位 niche）与全零哨兵落入 `SHT_NOBITS` `.bss`，将 `KERN_RING1_SYSD_STACK_PAGES` 自 `24` 页（`96 KiB`）压降至 **`10` 页（`40 KiB`，净省 `56 KiB` RAM）**，并将 `dispatch` 冷回退路径与 `run_t2_approval_modal` 三阶段扁平化拆分；新增 `ConsoleIpcReplyV2::reset_header()`（`3,136 B -> 64 B`）、`Plan9TypedPipeline::execute_table_in_place`、`.bss` `completion_scratch`、流式 `jobs.list` 及 `Ring2LoopHost` `last_fast_status_seq` 早退（空转 tick 零 `LOCALE.PACK` 哈希）。
- **全工作区 `const fn` 密码学/描述符与渲染 DOD（D3）**：`os-abi::{crypto,codec,uri,idl}` 与 8 项核心 ABI `.seal()` 升级为纯安全 `const fn` 并引入零状态机单块 `sha256_one_block`（`<= 55 B`），预计算 27 项内置契约 `CORE_CONTRACT_SHA256S`（`864 B` `.rodata` + 编译期断言，消灭启动期 54 次运行时 SHA-256）、5 大驱动类匹配规则、`SemanticDepProfile::build` 与静态 T2 URI 摘要；错误码/IDL/本地化消息改用零重定位紧凑 `.rodata` 块；渲染侧落地 `ENCODED_CLIENT_PALETTES`（`504 B`）、`CONTRAST_OK_MASK`（`252 B`）、`glyph_8x16_ref`、滚动态循环外调色板/单次合并与单趟有界 FNV-1a 脏行哈希。
- **内核/合成器/TCB/驱动位图 SoA 与魔数 SSOT（D4）**：`LayerScene` 零增量塞入 3 枚 `u8` 掩码（`+0 B` 实现 `O(1)` 直刷与 L2 审批判定），`SurfaceLeaseTable` 增加 `active_mask` 零租约早退；`Cpl3ProcessSlot` 热（32 B）/冷（24 B `Cpl3BootMeta`）分离；`IommuDomain`、`DisplaySurfaceTable`、`ReplyTable`（消除 `ReplySlotState` 填充将 `ReplySlot` 压至 `24 B`，使 `KernelState64_32_16` 净降 `-96 B` 至 `18,624 B`）、`IoRequestTable` 全面位图/SoA 化；`KernelAsyncPort` 增加原地 CQE 写入与 `complete_by_slot_hint`；`INV_WEIGHT_MUL_LUT` 压缩至 `[u32; 40]`（`-160 B`）；补齐 `complete_with_lcp` `O(N)`、`IdlCellV2::display_width()`、`TerminalGridSoA::fill_span()` 与 `os-abi::constants` 魔数收口。实测 5 产物：`os-kernel = 45,480 B`（`-1,904 B`）、`os-sysd-bin = 90,536 B`（`-24,576 B` / `-21.3%`）、`os-console-bin = 106,920 B`（`-16,384 B` / `-13.3%`）、`os-blkdrv-bin = 16,808 B`（`-4,096 B` / `-19.6%`）、`os-boot-uefi.efi = 28,672 B`（`.data == 0 B`）。
- **后续分支队列（W4–W6）**：统一内核事件多路复用与无死循环等待、USB xHCI + VirtIO-Input 真实输入驱动与 Ring 1 多驱动弹性隔离、以及多 Ring 2 应用并发调度与动态页面按需映射将在 `main` 合入后的新分支继续推进。

### 14.6 全量 27 算子接线、零浮点字节换算、`os-gfx-raster` 解耦与 `SurfaceLeaseSyncSlotV2`（v9 Phase 1 / F1–F3 已落地）

- **全量 27 算子接线、诚实块池遥测与 `const fn` 深化（F1）**：`os-sysd-bin` 补齐 `idl.inspect`、`ns.mounts.stat`、`storage.cache.plan`、`storage.object.snapshot` 与 `DiskFormatT2Executor`（`storage.disk.format`），由 `route_registry.rs` 编译期断言锁定 27/27 路由完备性，并经 `project_registry_to_view_checked` 仅将在线域与已接线路由投影为在线目录；解锁 `os-svc-storage` 6 个零堆模块挂入 `SYSD.ELF` `.bss` `SysdStorageState`，`disk.list` / `storage.pool.inspect` / `storage.growth` 改为上报真实块池容量而非 RAM 页数；补齐 `storage.unmount --target` 目标卸载与 `blk0` 落盘刷写、RW 挂载独立 T2 审批、`Ctrl+P` 预览、本地管道过滤（`console.help`/`idl.list`）、Ring 2 `Ctrl+C` 远端取消与真实 `compositor.stats` 计数；收紧 `validate_wire_call` 拒收 `schema_fingerprint == 0`（`StalePolicyEpoch`），集中化 7 项密码域标签并将 13 项 ABI 封签/解析/徽章函数升级为 MSRV-1.89 `const fn`，扩展 `os-idl-gen` 支持 `emit-json-schema` 与 `emit-rust`。
- **零浮点 `os_abi::units`、`DualIec` 自适应双模显示与管道单位字面量（F2）**：新增 `os-abi/src/units.rs`（`#![no_std]`、`#![forbid(unsafe_code)]`、0 浮点、0 除法 `leading_zeros` IEC 阶梯，默认 `ByteFormatStyle::DualIec = 0` 兼容全零 `.bss`），同步升级 `ascii_fmt.rs` 为 `const fn`；底层 `IdlCellV2::Bytes(u64)` 严格保留 100% 原始精确字节精度，新增 `PipeStageOpKind::FormatUnits = 8`、`|> raw` 与 `|> human [--si|--iec|--dual|--dual-si]`、`|> where` 字节/时长字面量解析与 8 阶段管道补全；Ring 2 表格按列宽自适应渲染双色 `DualIec`（宽列 `207.1 MiB (217186304B)`，窄列 `207.1 MiB`，`< 1024 B` 原样 `512 B`），底栏采用紧凑 `format_bytes_iec_compact`。
- **`os-gfx-raster` 彻底解耦、Domain B 租约硬件裁剪与 `os-user-rt/ring1-broker` 权限收口（F3）**：新建零 `unsafe` 零堆 `os/crates/user/os-gfx-raster` 承接字形图集、调色板表、2-px LUT 光栅器与视口布局，净化 `os-abi` 与 `os-drv-display`（纯像素 `blit_pixel_rect`），并由 `os-gates` 机械禁止 `kernel`/`arch`/`boot`/`drivers`/`os-user-rt` 依赖 `os-gfx-raster`；在 Domain B Page 1 偏移 `KERN_CONSOLE_SHM_SURFACE_LEASES_OFF = 6,144`（`R0:RW, R1:RW, R2:UNMAPPED`）部署 256 B `SurfaceLeaseSyncSlotV2`，`SYSD.ELF` 在 L0 注册及 L2 T2 审批弹窗开合时发布租约（`DOMAIN_CONSOLE -> RING2_CONSOLE_CLIENT_PID = 2`）、`trusted_modal_active` 与 `watchdog_rerender_acked`，Ring 0 `console_bridge.rs` 在 `SurfaceCommitOp` 按 epoch 同步并在线执行硬件遮挡裁剪，彻底消除 Ring 0 读取 Ring 2 `StreamRenderHeartbeatV2`；`os-user-rt` 引入 `ring1-broker` feature（由 `os-gates` 机械锁定仅 `os-sysd-bin` 可启用，严格保持 `4/4` `unsafe` 预算），移除 `os-console-bin` 的 `sys_input_focus_bump` 豁免改用 `selftest::verify_ring2_escalation_denied`，提供 `sys`/`portal`/`idl`/`app`/`mem`/`selftest`/`broker` 标准化模块分类，并将 `Ring2App` 正交拆分为 `Ring2AppCore` + `Ring2RenderSurface` + `HeadlessApp`。
- **实测产物与后续阶段**：Phase 1（F1–F3）实测全部 5 裸机产物保持 `.data == 0 B`、严格 W^X 及预算红线内，34/34 锁死 ABI 结构体严格 `+0 B`。

### 14.7 磁盘/文件可视化存储底座、32/32 算子接线、解耦 `StorageExplorerApp` 与代码生成瘦身（v9 Phase 2 / S1–S2 已落地）

- **零增量存储可视化 ABI、GPT/MBR 探测、位图目录树与多区段 CoW 池（S1）**：
  - 新增 `os-abi/src/storage_fs_abi.rs`（`#![no_std]`、`#![forbid(unsafe_code)]`、0 堆、0 `.data`）：定义 `StorageDirEntryV2`（96 B）、`PartitionDescV2`（64 B）、`StorageWatchEventV2`（32 B）、`StorageDataWindowDescV2`（48 B）与 576 B 无锁多读者广播环 `StorageWatchRingV2`，零增量嵌入 Domain D Page 5 尾部空闲区间 `KERN_CONSOLE_SHM_STORAGE_WATCH_OFF = 23,680`（`R0:RW | R1:RW | R2:RO`，`+0 B` 物理内存）；同时将 `storage_epoch: u8` 零增量压入 `KernelFastStatusV2::flags_and_counts` 高 8 位（保持精确 `64 B`）。
  - 在 `os-svc-storage` 新增 5 个零堆模块：`gpt_probe.rs`（`const fn crc32_ieee` + UEFI GPT 头/分区表 IEEE CRC32 校验、Protective MBR `0xEE`、传统 MBR 与原始 S0 卷 `Raw` 降级）、`catalog_tree.rs`（`CatalogTreeIndex<CAP>` 位图索引目录树、中性默认层次 `/system`/`/volumes`/`/snapshots`、游标分页 `list_children_page`、无递归迭代子树统计 `size_tree_for` 与可逆隔离墓碑 `quarantine_delete`/`restore_quarantined`）、`extent_record.rs` + `extent_pool.rs`（`BlockBitmapAllocator<16>` + 352 B CRC32C 哈希链 `ExtentManifestRecordV3` + 4 KiB 分块流式多区段 `> 64 KiB` CoW 写入与 `S0SuperblockV2` 断电恢复）、`data_window.rs`（受能力位门控的 16–64 KiB `StorageDataWindow`），并扩展 `ActiveMount` 目标路径至 48 B 与 `backing_device_id` 绑定。
- **全量 32/32 算子闭环、零 `unsafe` Ring 2 存储 SDK 与 `StorageExplorerApp`（S2）**：
  - 在 `os-svc-bus` 新增 5 项标准存储算子（`disk.partitions`、`storage.list`、`storage.stat`、`storage.collection.create`、`storage.delete` / `--restore`），`CORE_DOMAIN_CONTRACT_COUNT` 精确升至 `32/32` 满载 `CatalogProjectionView<32>`（`+0 B` SHM 膨胀）；`os-sysd-bin` 落地 `storage_fs_handlers.rs`、`blk_persist` 启动期 GPT/MBR 探测及变更后 `flush_pending_watch` 推送 Domain D `StorageWatchRingV2`，编译期断言验证 32/32 全量路由无缺口。
  - `os-user-rt` 扩展 `Ring1PortalRegions`/`Ring2PortalRegions` 零拷贝投影 `storage_watch`（严格维持 `4/4` `unsafe` 预算），新增 `os_user_rt::storage` Ring 2 存储可视化客户端 SDK（`query_partitions`、`list_entries_page`、`stat_entry`、`create_entry`、`delete_or_restore_entry`、`poll_watch_events`），并以独立 Ring 2 图形应用 `StorageExplorerApp`（零 `os-console` / Ring 1 依赖）实测多读者广播与溢出缺口记账。
- **底层 DOD 代码生成与 `.rodata` 瘦身**：合并 `os-abi::ascii_fmt::{u64_dec_digits, write_u64_dec}` 去内联膨胀；以 7 字节 `UNIT_PREFIXES` LUT 替代 257 字节 `&str` 切片表、单循环 2 位快速时长格式化与复去重 `locale_abi` 字符串（`MSG_HELP_TITLE`/`MSG_WATCHDOG_RERENDER`）；在 `parse_plan9_pipeline`/`parse_idl_command`/`render_table_inner`/`handle_non_t2_with_typed_table`/`handle_storage_fs_query` 建立清晰栈帧隔离。实测独立按包构建的 5 个裸机产物全部 `.data == 0 B` 且严格 W^X：`os-boot-uefi.efi = 28,672 B`、`os-kernel = 45,480 B`、`os-sysd-bin = 119,208 B`（含 32/32 算子 + GPT + 目录树，低于 `163,840 B` 红线 `44.6 KiB`）、**`os-console-bin = 111,016 B`**（直降 `-8,192 B` / `-2` 页，低于 `131,072 B` 红线 `20.1 KiB`）、`os-blkdrv-bin = 16,808 B`。

### 14.8 全架构命名去版本化、零闪烁渲染、真实自省/存储/救援闭环与 Phase 3（M0–M5 / W4–W6 已落地）

- **结构层级重整与零版本后缀契约（M0）**：将 `os-abi`、`os-kernel`、`os-sysd-bin`、`os-console` 细分为清晰领域子目录，全局剥离历史迭代 `*V2`/`*V3`/`_v2` 后缀（由结构体内 `abi_version` / `ABI_VERSION` 表达版本），并由 `os-gates::OS_NO_VERSIONED_TYPE_SUFFIX` 机械拦截回潮；将 `FocusLeaseTable` 下沉至 `os-abi`，`os-svc-rescue` 默认核心收敛为零堆零 `alloc`（事务包经 `pkg-txn` feature 显式开启），严格维持 34/34 锁死 ABI 结构体字节数与 `benches/baseline.json` 数值门禁零放宽。
- **闪烁根治与紧凑自适应表格（M1）**：将渲染看门狗阈值按 TSC 周期缩放并在 `StreamRenderHeartbeat` 内嵌 `idle_sleep_state`（保持 `64 B`）；`Ring2LoopHost` 增加 `pending_dirty_rect` 覆盖合并；取消快路非模态 T0/T1 预提交；Tab 抽屉在视口底部改为零滚动向上浮层并逐格保存/无损恢复 `saved_overlay_rows`；引入 `table_layout.rs` 紧凑自适应列宽算法，消除 `VER` / `ID` 列在 156 列宽屏被拉至最右侧的错位。
- **参数契约标准化与 F1/Tab 说明面板（M2）**：标量类型 `max_inline_len = 0`（消除 `u64` 误报 `max: 32B`），跨存储域统一标志为 `--device-id` / `--parent-id` / `--entry-id`（零旧别名），`hints_pool` 以 `0x1F` 分隔 `<choices>\x1F<short_desc>`，新增 `idl.inspect --name` 动态补全及多行分色 `F1` 帮助抽屉与 `Tab` 参数元数据。
- **真 `proc.list`、实盘聚合 `storage.list`、完整 `jobs.list` 与 AI-Native 救援通道（M3）**：
  - `CatalogProjectionView<48>` 改为 DOD SoA 扁平池（`param_pool[128]` + `hints_pool[2048]`），在既有 24 KiB Domain D 空间内承载 48 项算子（`+0 B` RAM）；拆分 `DOMAIN_MEMORY` / `DOMAIN_SCHED` 并统一输出可读来源徽章 `[R1:proc]` / `[R1:mm]` / `[R1:sched]` / `[R1:resc]`。
  - Ring 0 在 Domain A 实时发布 `KernelProcessTableSnapshot`（`576 B` Seqlock，`proc.list` 展示 8 列逐进程明细及 `--ring`/`--state` 过滤）与 `RescueDiagnosticRing`（`576 B`，单条 `64 B` CRC32C `RescueDiagnosticRecord` + COM1 `RESCUE_EVT` 单行机器可解析日志 + 在线 `rescue.diag` 查询 + 离线 `24 B` `RescueErrorPayload` / `ReadDiagnostics` / `DumpProcessTable`）。
  - `CatalogTreeIndex` 支持 `O(1)` 子树容量聚合、`--include-self`、`< 4 KiB` CRC32C 目录日志持久化、`storage.object.write/read`（SHA-256 校验）与 `storage.entry.rename`；`jobs.list` 扩展为 6 列（含脱敏参数、`|>` 管道阶段、`EXIT` 与 Ring 1 `receipt_id`）。
- **Phase 3 W4–W6 统一事件等待集、真实输入驱动隔离、多 Ring 2 并发与受控按需分页（M4–M5）**：
  - **W4 统一内核等待集**：`os-tcb::waitset::KernelWaitsetTable<8>` 以 O(1) `waiting_bitmap` 统一复用 `INPUT`/`IPC`/`UPCALL`/`TIMER`/`DRIVER_IRQ`/`STORAGE_WATCH`，彻底移除 `context_switch.rs` 中固定 16 次自旋与 `ring2_wait_polls & 0x0F` 取模轮询。
  - **W5 泛化多驱动隔离与真实输入驱动**：`os-tcb::driver_slots::DriverSlotRegistry<4>` 取代硬编码 `SLOT_BLKDRV` 分支，独立追踪每驱动重启预算、单调 grant epoch 与自动隔离；`os-drv-input` 新增零堆 `VirtioInputDecoder`（`EV_KEY`/`EV_REL`/`EV_ABS`/`EV_SYN`）与 `XhciHidKeyboardDecoder`/`XhciHidMouseDecoder`（USB HID Boot Protocol）；新建隔离 Tier 1 `os-inputdrv-bin`（`INPUTDRV.ELF`，`CR3 #5 / ASID=5`），同时保留 Ring 0 COM1 + PS/2 Tier 0 紧急输入通道。
  - **W6 多 Ring 2 并发、硬件焦点仲裁与受控 `#PF` 按需分页**：新建第二并发 Ring 2 应用 `os-explorer-bin`（`EXPLORER.ELF`，`CR3 #4 / ASID=4`，仅依赖 `os-abi` + `os-gfx-raster` + `os-user-rt`），新增 `focus.switch`（全量 `37/37` 核心算子）与 EEVDF 多 Ring 2 抢占调度；`os-tcb::mm::DemandPagingController` + `os-kernel::mm::demand_paging` 实现 VMA 校验、严格 W^X、配额门控、Zero-on-Alloc、单上下文 `INVPCID` 与退出/崩溃 Zero-on-Free 擦除。
  - **7 个裸机发布产物实测（全部 `.data == 0 B`、严格 W^X `wx_fail = 0`）**：`os-boot-uefi.efi = 28,672 B`、`os-kernel = 45,480 B`（`.text = 40,671 B <= 40,960 B`，低于 `49,152 B` 红线 `3,672 B`）、`os-sysd-bin = 139,688 B`、`os-console-bin = 123,304 B`、`os-explorer-bin = 20,904 B`、`os-blkdrv-bin = 16,808 B`、`os-inputdrv-bin = 16,808 B`。

### 14.9 底层架构深化：跨环静态端口、DMAR 硬件枚举、异构 SMP/GPU/合成器、S3-FIFO 存储、页表 X-Ray 与多维 DOD 基线（T0–T6 已落地）

- **跨环接口化与目录/命名规范化（T0）**：新增 `os-abi::ports`（9 项零 `unsafe` 静态分发跨环端口 Trait：`HardwareEnumeratorPort`、`CpuTopologyProbePort`、`SchedulerPolicyPort`、`GpuQueuePort`、`RenderBackendPort`、`BlockCachePort`、`PurposeEnforcerPort`、`PageTableInspectorPort`、`EventLogSinkPort`）；重组 `os-tcb`（`dispatch/`、`preauth/`、`runtime/`）与 `os-svc-storage`（`contract/`、`catalog/`、`pool/`、`cache/`、`media/`）并清零所有遗留品牌/迭代后缀。
- **DMAR 绑定统一 PCIe ECAM 硬件枚举器（T1）**：新增 `HardwareInventorySnapshot<32>`（`.bss` 无锁 Seqlock + 确定性 `stable_device_uid`）、`DmarInfo::resolve_iommu_unit_for_bdf`（显式 `DeviceScope` + `INCLUDE_PCI_ALL` 回退）、`EcamTopologyEnumerator` 与 Ring 1 `SnapshotBusEnumerator`（`O(1)` 拓扑 epoch 跳过），并将 `os-kernel` 启动期发现上限自 16 扩至 32。
- **大小核（P/E/LP-E）+ HFI + SMT 线程优化与多核活跃调度（T2）**：在 `os-tcb::sched::thread_optimizer` 实现 `ThreadPlacementOptimizer<CPUS>`（物理核 SMT 兄弟空闲避让、实时 HFI 热容量迁移、缓存亲和滞回与 `BudgetContext` 守恒防超售）；新增 `os-arch-x86_64::sync::PreemptDisabledGuard` 并将 `os-kernel` AP 从死停转为 `PHASE_ACTIVE_SCHED` 活跃事件唤醒循环。
- **多引擎 GPU 调度、隔离 `GPUDRV.ELF` 与截止期合成器（T3）**：在 `os-drv-accel` 实现 `MultiEngineGpuScheduler<MAX_CTX>`（ACS + PASID 默认拒绝、显存配额与按域隔离 TDR 复位）与 `VirtioGpu2dEncoder`；新建严格隔离 Tier 1 裸机驱动 `os-gpudrv-bin`（`GPUDRV.ELF`，实测 **`12,712 B`**、`.data == 0 B`、严格 W^X）；在 `os-svc-compositor` 新增 `FramePacer` 截止期帧合并与多窗口 Z 序遮挡裁剪。
- **零堆 SoA S3-FIFO 块缓存与精确 256 槽离线重连恢复（T4）**：在 `os-svc-storage::cache::s3_fifo` 实现抗顺序扫描 `S3FifoBlockCache<CAP>`（零堆 SoA、LBA 排序脏页批刷、内存压力分级回收并保护脏 `R2` 持久化块）；为 `StoragePurposeCap` 实现 `PurposeEnforcerPort`；以精确 `dirty_extents_256: [u64; 4]` 彻底消除离线脏区段 `slot % 64` 哈希回绕碰撞。
- **4 级只读页表 X-Ray 故障快照与双层自淘汰日志（T5）**：新增 `PageTableFaultSnapshot`（`128 B / align 64` CRC32C）、`X86PageTableInspector`（零 `unsafe` 4 级页表只读遍历与 `VmaFaultVerdict` 根因判定）及 `DualTierSystemLog`（正常日志自然滚转/TTL 淘汰，异常日志按站址哈希去重常驻防风暴）；在 `os-kernel` `#PF` 路径捕获真实 `CR2`/`CR3` 并输出 `RESCUE_PT cr3=0x... pte=0x...`，同时将 `os-kernel` 严格压回 **`45,480 B`**（`.text = 0x9fcf <= 0xA000`）。
- **24 项机械边界门禁、仿射硬件租约与 8 产物多维 DOD 基线（T6）**：`os-gates` 升级至 **24/24** 门禁（新增 `OS_DATA_DRIVER_STRICT_ISOLATION`、`OS_STATIC_MUT_AUDIT_BUDGET`、`OS_ZERO_DATA_AND_CACHELINE_DOD`）；`os-tcb::objects::affine_tokens` 新增 `PassthroughDoorbellToken` 与 `SurfaceLeaseToken`；`os-bench` 升级覆盖 **107 项零堆指标**（含 `cyc/op`）、**39 项结构布局锁**与全部 **8 个裸机产物**体积 + ELF `.data == 0 B` + 严格 W^X 自动审计（`os-boot-uefi.efi = 28,672 B`、`os-kernel = 45,480 B`、`os-sysd-bin = 139,688 B`、`os-console-bin = 123,304 B`、`os-explorer-bin = 20,904 B`、`os-blkdrv-bin = 16,808 B`、`os-inputdrv-bin = 16,808 B`、`os-gpudrv-bin = 12,712 B`）。

### 14.10 常量化治理、内核深层下沉、核心控制器统一与零堆驱动适配 SDK（P0–P5 已落地）

- **内存/地址常量 SSOT 与 26/26 门禁锁死（P0）**：在 `os-abi::constants::memory` 集中定义 52 位页帧掩码、2 MiB 大页常量、高半核边界、MMIO UC 窗口、SplitMix64/CRC32C 规范常量及 `is_page_aligned`/`align_up_page`（x86 专用 `LAPIC_DEFAULT_PHYS_BASE` 收口于 `os-arch-x86_64::apic::lapic` 以保持架构中立）；新增 `os-gates` **Gate #25（`OS_NO_SCATTERED_ARCH_OR_PAGE_LITERALS`）** 与 **Gate #26（`OS_ZERO_HEAP_STRICT_RING0_DRIVERS`）**，彻底消除跨层散落魔数与 Ring 0 / Tier 1 / 核心 Ring 1 堆分配回潮。
- **页池控制器与内存协调器（P1）**：在 `os-tcb::mm` 新增全零 `.bss` 的 `PagePoolController<WORDS, MAX_DOMAINS>`（2 级 TZCNT O(1) 位图分配/回收、按域配额、16 页救援保留水位、重复释放审计、脏页擦除队列与 3 级内存压力判定，`PagePoolController<8, 16> = 256 B`）与 `MemoryCoordinator`（串联按需分页 `#PF` 分配、按压力回收 `BlockCachePort` 干净 `R1` 块并保护脏 `R2` 块、以及域退出/崩溃 Zero-on-Free 原子回收）；在 `os-arch-x86_64` 补齐 `PreZeroedFramePool::drain_clean_to_target` 与 `ClusterFramePool::trim_clean_under_pressure`。
- **跨环熔断器 SSOT、线程控制器与进程槽控制器（P2）**：将 `CIRCUIT_FSM` 升级为四态（`Closed -> Open -> HalfOpen -> Quarantined`），在 `os-abi::sync::circuit_breaker` 建立唯一跨环 64 B / align 64 `CircuitBreakerCell` SSOT（直接取代 `os-svc-procmgr/src/circuit.rs` 224 行重复实现，零旧别名）；新增 `os-tcb::runtime::fault_circuit::FaultCircuitController`（自动升级 `RescueDiagnosticRecord` 与 `DualTierSystemLog` 异常记录）、`os-tcb::sched::ThreadController`（组合 `ThreadArena` + `ThreadPlacementOptimizer` + Per-CPU `PerCpuRunQueue` + `KernelWaitsetTable`，含唤醒后 `take_ready` 与 `BlockedIpc -> Ready -> Running` 状态同步）与 `os-tcb::sched::ProcessSlotController`（热 32 B / 冷 56 B DOD 拆分、EEVDF `vtime_ticks` 选槽、焦点切换与 Domain A 快照投影）。
- **Ring 0 `os-kernel` 纯机制下沉与 `static mut` 收紧（P3）**：将 PS/2 Set-1 & AUX 滚轮解码下沉至 `os-abi::ps2_emergency` 并与 `os-arch-x86_64::ps2_port` 去重；`os-kernel/src/mm/mem_domain.rs` 与 `proc/cpl3_table.rs` 全面委托给 `PagePoolController` 与 `ProcessSlotController`（累计从 `os-kernel` 剥离 500+ 行可宿主机单测纯逻辑）；将 `arch_bringup`/`smp` 散落全局状态收拢为 `BootApicTimerState`/`CpuStaticStorage`/`SmpWorkState`（`os-kernel` `static mut` 自 27 压降至 **15**，`MAX_KERNEL_STATIC_MUT` 门禁自 30 锁紧至 **16**），并启用 `--icf=all`，使 `os-kernel` 稳守 **`45,480 B`**（`.text = 0x9f2f <= 0xA000`，`.data = 0 B`）。
- **零堆零 `unsafe` 驱动适配框架 `os-drv-core`（P4）**：在 `os/crates/drivers/os-drv-core` 新建统一 Tier 1 驱动适配 SDK（`#![no_std]`、`#![forbid(unsafe_code)]`、仅依赖 `os-abi`、纳入 `os-gates` Gate #10/#11 白名单），提供 `MmioRegisterPort`、`DmaTransferPort`（含 `DmaCoherencyPolicy`）、`IrqDispatcherPort`、`DriverCapabilityManifest`、`InterruptModerationController`（零 `%` NAPI Poll/IRQ 滞回）、`DmaWindowTable<MAX_WINS>`、`DriverTelemetrySnapshot`（`64 B / align 64`）与泛型 `DriverAdapterHost<A, Q>`；全部 5 个驱动库（`os-drv-{block,accel,display,input,platform}`）接入声明式 `MANIFEST`（`os-drv-block` 已复用 `InterruptModerationController`），并以 `< 120` 行 `ReferenceVirtioNetAdapter` 合同测试验证完整绑定/DMA 越界拒绝/NAPI/熔断隔离闭环。
- **行业标准命名收口与 115 项零堆基线门禁（P5）**：清理 `os-kernel` 晦涩局部变量缩写并保持架构标准术语；`os-bench` 扩展至 **115 项零分配指标**（新增 8 项控制器/SDK/PS2 微基准，实测 `0.20–140.68 ns`）、**42 项 DOD 布局锁**（新增 `CircuitBreakerCell = 64 B`、`DriverTelemetrySnapshot = 64 B`、`PagePoolController<8, 16> = 256 B`）与 **8 裸机二进制**全绿校验，Gate #14 同步收紧至 `>= 115` 指标 / `>= 42` 布局锁，Gate #24 新增 `CircuitBreakerCell` 与 `DriverTelemetrySnapshot` 编译期 64 B 布局断言检查。

### 14.11 单层权威统一、双轨兼容清零、裸机减容与热路径消除告警（R0–R5 已落地）

- **裸机专用 `release-baremetal` 轮廓与全 ELF ICF 折叠（R0）**：在 `os/Cargo.toml` 新增 `[profile.release-baremetal]`（`inherits = "release"`、`opt-level = "z"`），使 `os-abi`/`os-tcb`/`os-arch-x86_64`/`os-svc-*`/`os-console` 等所有依赖库在 LTO 前同样按体积最优编译（宿主机 `os-bench` 保持 `--release` `opt-level = 3` 零性能退化）；全部 7 个裸机 ELF `build.rs` 统一启用 `--icf=all`、`--strip-all`、`--gc-sections`。
- **遥测单层权威：128 B 无锁 Seqlock `KernelFastStatus`（R1）**：将 Domain A `KernelFastStatus` 扩展至精确 **`128 B / align 64`**（零 SHM 膨胀、零 CRC32C、零系统调用），合并 `attached_domains_mask`/`snapshot_seq`/`req_seq`/`last_op_id`/`fw_nodes_verified`/`runnable_rt`/`fb_width`/`fb_height`/`theme_preset_id`/`freshness`/`provider_ready_flags`；彻底删除 `ConsoleLiveTelemetry`、`write_live_telemetry`、`read_live_telemetry`、`CONSOLE_IPC_FLAG_NEEDS_TELEMETRY`、`IDL_CONTRACT_NEEDS_TELEMETRY` 与 `proc_provider::build_fallback_rows`。
- **Ring 1 -> Ring 2 单层权威：`ConsoleTypedTableReply`（R2）**：为 Domain D `ConsoleTypedTableReply` 增加 `receipt_id: u64` 与 128 B `notice` 单行负载（仍严守 `<= 8,192 B` 与单次 CRC32C），将 `ConsoleIpcReply` 从 `3,136 B` 压降至 **`64 B` 单缓存行**；彻底删除 `ConsoleStreamChunkInline`、`REPLY_KIND_STREAM_CHUNKS`、`REPLY_KIND_TYPED_TABLE`、`stream_table_into_reply`、`with_fallback_table`、`push_reply_line`、`finalize_reply_eof` 及双轨包装，全链路收敛至 `SysdRuntimeState::dispatch_request`（Ring 1 `os-sysd-bin` 保留 Layer 2 审批弹窗以维持 Gate #21 颜色与安全隔离）。
- **跨 Crate 重复实现清零（R3）**：将 `DmaWindowTable` 提取为 `os-abi::driver::dma_window` 唯一 SoA 实现（支持 `grant_with_epoch`/`revoke_epoch`/`granted_bytes`），`os-drv-core::DmaWindowGuard` 组合复用；统一 PS/2 `0xE0` 与 IntelliMouse 解码原语至 `os-abi::input::ps2_emergency`；删除 `os-svc-procmgr/src/circuit.rs` 薄壳、`CircuitBreakerCell::record_failure` 旧包装与 `cpl3_table.rs` 旧别名，将 `dual_cpl3` 统一更名为 `multi_cpl3`；`os-kernel/src/ipc/rescue_io.rs` 改用共享 `os_arch_x86_64::mm::pt_xray::walk_leaf_pte_with`。
- **热路径优化与 3 项 `LATENCY_WARN` 清零（R4）**：`DriverPassthroughGrant`/`DriverBindPlan` 升级 4-lane GF(2) `crc32c_words14_seeded`（`ring0_passthrough_grant_bind_revoke` 降至 ~49.8 ns，`-30.5%`）；`IdlSchemaRegistry` 新增 `tier_masks`/`all_rights_or`/`bucket_uniform_p8` O(1) 桶快速路径并拆分 `idl_registry_wire.rs`，收紧 `IDL_MAX_PARAMS = 6` 与 `IDL_VALUE_HINTS_POOL_BYTES = 96`，`name_index` 启用 4B/8B 整字加载；`write_glyph_row_8px` 采用空行快跳 + 无分支算术光栅化，`ShadowFramebuffer::blit_pixel_rect` 增加全宽整块快路径；`clip_rect_against_lease` 通过 `mem::swap` + `zip` 消除边界 panic 调用。
- **28/28 机械门禁锁死与 8 产物实测体积（R5）**：`os-gates` 升级至 **28/28**（新增 Gate #27 `OS_SINGLE_AUTHORITY_NO_DUAL_COMPAT`、Gate #28 `OS_BAREMETAL_ICF_AND_SIZE_RATCHET` 及 Gate #24 `KernelFastStatus == 128 B` / `ConsoleIpcReply == 64 B` 锁）；全部 8 个 `release-baremetal` 产物 `.data == 0 B` 且严格 W^X（`wx_fail = 0`）：`os-boot-uefi.efi = 27,136 B`（`-1,536 B`）、`os-kernel = 45,480 B`（`.text = 0x9a2f / 39,471 B`，较前压降 `-1,280 B`，距 `0xA000` 页界余量 `1,489 B`）、`os-sysd-bin = 131,496 B`（`-8,192 B`）、`os-console-bin = 102,824 B`（`-20,480 B`）、`os-explorer-bin = 20,904 B`、`os-blkdrv-bin = 20,904 B`、`os-inputdrv-bin = 16,808 B`、`os-gpudrv-bin = 12,712 B`（总体积净降 `-26,112 B`），并在 `os-bench` 与 `baseline.json` 中全面收紧二进制上限红线。

### 14.12 WSL2 形式化验证闭环、Domain A 零膨胀实景遥测、零 Mock 生产 IDL 与 DOD 热点收口（V0–V5 已落地）

- **WSL2 Kani 有界模型检验稳定化与 133 项核心证明（V0–V1）**：建立 `just os-kani` 入口与 `.github/workflows/os-formal-vopr.yml` 分片矩阵（`RUSTFLAGS='--cfg sha2_backend="soft"' -Z stubbing -j 2`），验证存量 **120/120** 证明并新增 **13 项 T0–R5 核心子系统 Kani 形式化证明**（总计 **133/133 PASS**），覆盖 `PagePoolController`（无重复释放/配额守恒/16 页救援保留水位）、`MemoryCoordinator`（按需分页与 Zero-on-Free 域回收）、`CircuitBreakerCell`（四态 FSM 单调退避）、`ThreadController`（阻塞/唤醒就绪队列一致性）、`ProcessSlotController`（EEVDF 选槽与快照投影）、`DmaWindowTable`（Epoch 撤销与 IOVA 越界拒绝）、`S3FifoBlockCache`（脏 R2 保护）、`DualTierSystemLog`（异常去重保底）及 Domain A `KernelRuntimeTelemetry`/`KernelFirmwareSnapshot<8>` Seqlock 一致性。
- **Domain A Page 0 零 RAM 膨胀实景投影（V2）**：复用原 Page 0 空洞布局新增三个严格对齐的只读投影块（总共享页占用 `+0 B`）：`KernelRuntimeTelemetry`（`256 B / align 64` @ `+256..+512`，原子 Seqlock 投影真实时钟中断、抢占、主动让出、TLB shootdown、AP 调度计数、P/E 核掩码与 APIC/核型编码、Waitset 阻塞掩码、页池/按需分页计数、Upcall 与 VT-d/CPU 隔离位）、`HardwareInventorySnapshot<24>`（`1,600 B / align 64` @ `+1664..+3264`，CRC32C 零拷贝 `alloc_boot_slot()` 启动期写入真实 COM1/GOP/PCIe ECAM 设备清单）与 `KernelFirmwareSnapshot<8>`（`576 B / align 64` @ `+3264..+3840`，真实 ACPI `APIC`/`MCFG`/`DMAR`/`SRAT`/`FACP`/`HPET` 表地址与校验属性）；将 `BRIDGE_READY` 收敛为 `AtomicBool` 并保持 `os-kernel` 稳守 **`45,480 B`**（`.text = 0x9f4f <= 0xA000`，`.data = 0 B`）。
- **零 Mock 生产内置 IDL 与 Gate #29 机械锁死（V3）**：彻底移除 `dev.list`/`dev.tree`/`fw.list` 中的静态硬编码总线字符串，新增 `HwAndFirmwareQueryProvider`（`dev.list` 8 列 + `--bus`/`--bound`、`dev.tree` 7 列 + `--bus`、`fw.list` 6 列 + `--sig`）并将 `sched.stats`（`--view summary|cpus|slots`）、`mem.stats`（`--detail`）、`gov.policy.inspect`（`--section`）与 `sys.status` 全部接入 Domain A Page 0 实景数据；在 `os-gates` 新增 **Gate #29（`OS_NO_MOCK_TELEMETRY_OR_HARDCODED_BUS`）**，通过 `#[cfg_attr(target_os = "none", inline(never))]` 与统一表格构建器将 `os-sysd-bin` 压回 **`135,592 B`**（`.data = 0 B`，低于 `139,264 B` 上限 `3,672 B`）。
- **DOD 热点优化、`os-blkdrv-bin` 降页与 119 项多维基线（V4）**：消除 `UserProcessManager::spawn_job` 每次 96 B 冗余 `label.fill(0)`；将 `parse_typed_command` 禁止字符 256 B LUT 扫描与分词融合成单遍热路径（`ring2_console_parse_typed_command` 自 `62.65 ns` 降至 **`46.23 ns` / `-26.2%`**）；消除 `TrustedColorPipeline::apply_l0_half_dim_veil` 中段每行边界检查；为 `CNode` 新增批量退休 `retire_slots_batch`（`ring0_cspace_revoke_32_descendants` 降至 `174.61 ns`）；压缩 `os-blkdrv-bin` 扇区循环与 DMA 窗口传输，将其裸机体积从 `20,904 B` 压降至 **`16,808 B`**（节省整 4 KiB 页，天花板同步收紧至 `20,480 B`）；`os-bench` 扩展至 **119 项零堆指标**、**45 项结构体布局锁**与 **8 个裸机二进制**全绿通过。
- **WSL2 QEMU 生产级实机回归闭环（V5）**：升级 `os/scripts/run-qemu-console.sh` 强制校验全部 8 个 `release-baremetal` 产物存在，Mode 2 全面覆盖 16 条真实零 Mock IDL 工作流（`sys.status`、`dev.list`、`dev.list |> where bus == pcie`、`dev.tree`、`sched.stats --view cpus|slots`、`proc.list`、`mem.stats --detail true`、`fw.list`、`gov.policy.inspect --section isolation`、`rescue.diag`、`idl.inspect --name dev.list`、`storage.list --include-self true`、`storage.mount`、`workspace.activate`、`jobs.list`），Mode 1 / Mode 2（1280x720 SlateDark GOP 像素审计）/ Mode 4+5（Intel VT-d + 16,808 B `BLKDRV.ELF` 冷重启落盘 + `#PF` 故障自愈）/ Mode 6（`-smp 2` AP 唤醒与 TLB shootdown）全部 `exit=33` 一次性通过。

### 14.13 架构对齐、命令投影修复、L0–L1 生命周期隔离、非阻塞事件泵与按需会话激活（A0–A5 已落地）

- **命令层 P0–P2 投影修复与零膨胀机器标志（A0–A1）**：
  - `os-console` 在 `MissingFlagValue` 时精确保留草稿并标出缺失标志名；`os-console-bin` 修复错误表仍记 `ok` 的作业状态，收紧状态栏 `commit:` 语义标签，`DataFreshness` 未知值 fail-closed 至 `Unavailable`。
  - Domain D `ConsoleTypedTableReply` 复用既有 `flags` 预留位定义 `REPLY_FLAG_ACTION_COMMITTED`（`1 << 4`）、`REPLY_FLAG_TRUNCATED`（`1 << 5`）、`REPLY_FLAG_HAS_MORE_PAGES`（`1 << 6`）（`+0 B` ABI 增长），彻底移除 Ring 2 `"BLOCKED:"` 字符串判定；新增 `SourceFreshnessTracker` 按 Domain A 各子源独立区分 `Live`/`Stale`/`Unavailable`；`storage.list` 统一 24 行分页上限并消除空集合伪 `(no entries)` 行。
- **L0 严格槽位回收、未知域 Fail-Closed 与无用户态存活（A2）**：
  - `os-tcb::sched::process_lifecycle` 新增 `validate_cpl3_caller_realm`（拒绝未知值与 `KernelCore`）、`is_user_workload_realm` 及 `SlotExitLatch<SLOTS>`（未确认退出前禁止槽位复用、代际单调防回绕）；`resolve_resume_user_slot` 升级为 `Option<usize>`（零用户进程时返回 `None` 退回 `SLOT_SYSD` waitset，绝不回落死 `SLOT_CONSOLE`），支持无焦点后台 `UserApplication` 独立调度；`os-kernel` `IdlChannelCall` 非法槽位返回 `u64::MAX`，`os-sysd-bin` 拆分单实例退出（`on_ring2_instance_terminated`）与显式会话登出（`teardown_explicit_session_logout`），并通过 `BootAcpiSummary`、就地初始化（`TopologySmpScheduler`/`PerCpuRunQueue`/`VtdHwController`）、统一 IDT 桩循环、紧凑 AP 跳板写入与冗余边界检查清理将 `os-kernel` 稳守 **`45,480 B`**（`.text = 0x98cf <= 0xA000`，留出 **1,841 B** 页界余量，`.data = 0 B`）。
- **单一非阻塞 `sysd` 事件泵、可暂停 T2 弹窗与 `os-svc-procmgr` 事务修复（A3）**：
  - 移除 `os-sysd-bin/src/ui/approval_modal.rs` 中的阻塞 `sys_wait_notify(0)` 循环，引入全零 `.bss` `PendingT2Modal` 可暂停状态机（支持超时自动拒绝与 Layer 2 遮罩/焦点释放），在顶层事件泵中区分 `modal_was_active` 唤醒源（避免 `sys_wait_notify(0)` 键数返回值与 `SYSD_WAKE_IDL_REQUEST == 1` 冲突）并将 `UpcallRing` 按事件类型分发至 `proc_loop`/`dev_loop`/`gov_loop`。
  - `os-svc-procmgr::reconcile_spawn` 在 `bind_channel`/`step_to_starting` 失败时立即执行 `teardown_cascade` 回滚，旧实例或回滚 teardown 失败时保留句柄并隔离槽位（`ServiceState::Quarantined`）；`ingest_heartbeat` 强制校验 `revocation_epoch` 与 `spawned_tick` 拦截迟到旧代际心跳。
- **L1 多客户端物理隔离与三键分离 `SessionActivationTable`（A4）**：
  - 在 `os-svc-procmgr` 新增与系统单元表严格分离的零堆 `SessionActivationTable`（`session_activation{,_types,_drain}.rs`），强制分离创建请求去重键、进程实例语义键与业务效果键，覆盖 `SERVICE_ACTIVATION.md §5` 全部 8 条反例（并发去重与冲突拒绝、全等待者取消中止、范围收窄即时驱逐共享代际、`(instance_gen, idle_gen)` 空闲排空防误杀、等待队列背压与会话登出清理）。
  - Ring 0 `PinnedChannelTable::authenticate_client_call` 与 `TerminalLifecycleAnchorTable::teardown_by_pid`（拆入 `terminal_anchor.rs`）取代 `portal_bridge.rs` 单一全局 `active_channel_id` 假设，支持多并发 Ring 2 客户端独立认证与按 PID 隔离回收且 `os-kernel` 零字节增长（`45,480 B`）。
- **Gate #30、140/140 Kani 形式化证明、122 项零堆基线与全模式 QEMU 闭环（A5）**：
  - `os-gates` 升级至 **30/30** 边界门禁（新增 **Gate #30 `OS_NO_BLOCKING_MODAL_OR_STRING_DECISION`**）；`os-formal-proofs` 新增 `kani_lifecycle_activation`（7 条 Kani 证明并接入 `.github/workflows/os-formal-vopr.yml`，累计 **140/140 PASS**）；`os-bench` 扩展至 **122 项零堆指标**（新增 `ring1_session_activation_dedup_lease_cycle = 32.54 ns`、`ring1_procmgr_reconcile_heartbeat_gen_check = 2.55 ns`、`ring0_process_slot_l0_exit_latch_and_ack = 0.31 ns`）、**45 项布局锁**与 **8 个裸机二进制**全绿通过；WSL2 QEMU Mode 1 / Mode 2（含非阻塞 T2 拒绝 `'d'` -> 批准 `'a'` -> `power.halt` `'a'` 与 GOP 像素审计）/ Mode 4+5 / Mode 6 全部 `exit=33` 通过。
