# GateOS 终端命令输出、类型记录与诊断

设计补充 · 源码基线 `eaa6250b` · 依据 Native Console 0.1.0 三张 QEMU 截图。截图没有构建标识，只用来固定交互场景。截图只展示当时的全屏客户端。`4030cc32` 中桌面已有独立循环，可申请窗口终端，见[生命周期主规范](TERMINAL_LIFECYCLE.md)。以下行为和状态名均为提案，不变更 ABI。操作语义见[命令解释器](CONSOLE_ARCHITECTURE.md)，硬件和驱动边界见[系统架构](SYSTEM_ARCHITECTURE.md)。

## 1. 从用户需要做的判断倒推

用户要知道自己在看哪个对象、数据什么时候取得、为什么得到这个结果、下一步能做什么、执行后如何核实。查询产生类型记录和明确终态，变更可按回执核实。终端将记录格式化为有界的顺序输出。串口、SDK 与 Agent 从相同契约取得语义，无需打开终端或读取屏幕。

```mermaid
flowchart TD
    H["人或受委托的 Agent"] --> D["Ring2 参数绑定与预览请求"]
    D --> I["Ring0 校验通道与有界传输"]
    I --> V["Ring1 重新解码、验证主体与对象代际"]
    V -->|只读| Q["Ring1 领域查询与可见性裁剪"]
    V -->|变更| P["Ring1 依赖、效果与计划"]
    P -->|需审批| A["可信审批面与独立输入焦点"]
    A --> C["Ring1 提交前复核与回执登记"]
    P -->|策略免审且显式提交| C
    C -->|按需| K["Ring0 能力、映射、调度、IPC 原语"]
    C --> S["Ring1 服务与隔离驱动"]
    K --> F["有界原始快照、完成事件"]
    F --> Q
    S --> Q
    S --> R["Ring1 按实际效果更新回执"]
    K --> R
    P -->|预览或阻塞| T["Ring1 有类型的结果、状态与来源"]
    Q --> T
    R --> T
    T --> B["Ring2 校验、类型管道、终端输出和作业状态"]
    B -->|引用可见证据或填入草稿| D
```

箭头表示依赖和数据方向，物理跨域通信仍走已验证的 IPC。Ring 表示职责。滚动、选择、编辑等局部状态由 Ring2 自己持有。Ring1 将字段解析成领域枚举并检查授权。需要内核机制时才调用 [ClosedSyscallOp](../crates/kernel/os-abi/src/process/syscall_abi.rs)。Ring0 不接收文件路径、业务命令或模型文本。强类型解决含义和范围，能力与当前策略独立决定权限。

## 2. 先修复能改变判断的细节

| 现场问题 | 当前证据 | 目标交互与负责层 |
| --- | --- | --- |
| `mem.stats --detail` 和 `proc.list --state running --ring` 同报 `--flag` | [解析器](../crates/ring2/os-console/src/parse/idl_codec.rs)返回字节区间。[提交路径](../crates/ring2/os-console/src/session/local_commands.rs)拒绝时清草稿，[交互提示](../crates/ring2/os-console/src/render/prompt.rs)仅按错误种类选文案 | Ring2 保留安全字段，定位实际参数，展示 `--detail <true 或 false>` 或 `--ring <0、1、2、driver>`。Tab 填值后由人提交。缺值不派发，布尔项不静默取真 |
| 过滤 Ring1 的 `running` 后只有表头 | [内核调度快照](../crates/kernel/os-tcb/src/sched/process_controller.rs)将内核行标为 Running，用户可运行槽按活跃槽与等待集分类。[进程提供者](../crates/ring1/os-sysd-bin/src/providers/proc_provider.rs)按两条件取交集 | 说明这是采样瞬间。`runnable` 表示具备运行条件，`running` 表示该槽正在执行。内核行单列。不同查询的快照可能变化，不凭第二次查询解释第一次的进程数 |
| `T0:LOC`、`DISC`、`--name*`、`+3` 难读 | [帮助视图](../crates/ring2/os-console/src/render/table.rs)已区分目录状态、访问级别和折叠参数 | 帮助输出附图例，可按操作名查询字段、示例、提供者与允许公开的阻塞原因。`DISC` 仅可发现，`*` 必填，`+3` 还有三个字段。能发起请求不保证提交获准，`T0..T2` 不表示持有 T2 授权 |
| 668 KiB 究竟用在哪里 | [共享页](../crates/boot/os-kernel/src/ipc/shm_io.rs)将初始提交页与动态使用页相加。[内存提供者](../crates/ring1/os-sysd-bin/src/providers/telemetry.rs)用同一快状态生成 `mem_committed` 和 `shm_elf_committed`，后者名称容易误解 | 状态栏标 `Commit 668 KiB`，详情分列 `Managed 207.1 MiB`、`Pool 32 / 2048 KiB`、`Free 2016 KiB`。同一次采样的含基础设施合计为 668 + 384 = 1052 KiB。禁止再加 32 KiB 或当作整机 RAM 利用率 |
| `volumes` 16 MiB，磁盘 `USED` 0 B | [目录投影](../crates/ring1/os-sysd-bin/src/storage/state.rs)对 blk0 取容量和用量的较大值作为逻辑大小，目录物理值至少一页。[磁盘查询](../crates/ring1/os-svc-storage/src/catalog/query.rs)使用已用块数乘页大小 | 改列名为逻辑大小、块使用量和容量，详情给来源与计量粒度。不能将卷、分区和目录合计解释为无重复的物理占用 |
| `live`、`vtd_enforced true`、`82/82` 容易过度解读 | 快状态按 `multi_cpl3_active` 选择 Live 或 BootSnapshot。[块驱动遥测](../crates/boot/os-kernel/src/drivers/vtd_blk.rs)返回 `vtd_ready`。合成器暴露帧数与命中数 | 将采样状态、是否订阅、历史位置分开。标明块路径 VT-d 就绪，逐设备保护需设备绑定、域与授权代际等独立证据。直绘命中数不能证明帧率、尾延迟或无闪烁 |

### 一次 REPL 交互

下面是同一操作者的两次提交。第一条在本地拒绝，第二条假定 Ring1 已证明结果有效且完整。错误与说明不进入下游数据管道。

```text
> proc.list --state running --ring
ERR  --ring requires a value (0, 1, 2, driver)
> proc.list --state running --ring 1
0 matches in this sample (ring=1, state=running)
Hint  running = executing, runnable = ready to run
> _
```

1. 用户只输入到 `--ring` 时，保留 `--state running`，光标定位到缺值处。解析前 `trim` 产生的偏移、管道分段及字素宽度分别转换。只回显可公开的字段名。超长、不可解析和敏感行不保留原文，不进历史、滚屏、日志或 AI 上下文。
2. 补值后提交，零行时保留查询条件。从历史召回并删去状态条件得到 `proc.list --ring 1`，显式提交才再次查询。改成 `runnable` 也是新查询。只有同一授权快照上的统计才能解释有多少项被过滤。
3. 查询 `SYSD.ELF` 所在的进程表时，输出注明来源和采样点。字段帮助说明状态定义与内存口径。进程行的 `TICKS` 对内核为内核 tick，对普通槽为 `vtime_ticks`，禁用跨口径排名和 CPU 百分比。无稳定对象代际时仅可查看或重新查询。
4. 历史结果保持原值，底栏的最新读数显式标 `Current`。后台更新合并为计数，不抢焦点或跳回底部。返回当前区后清未读提示。后续命令显式绑定稳定引用，不得按滚屏中的行号执行操作。

## 3. 从现有数据通路增量建设

### 3.1 Ring0 提供可核对的最小事实

- 复用 Domain A 的 `KernelFastStatus`、`KernelRuntimeTelemetry`、[进程快照](../crates/kernel/os-abi/src/process/proc_snapshot.rs)和硬件库存。`ProcessTableView` 已有 `seq`、`total_ticks`。先消费已有字段，不给每个界面新增系统调用。敏感事实只交授权服务。已经映射到 Ring2 的原始页不能靠隐藏列保密，新增字段前审计页级可见性。
- 一个来源使用其已有发布和一致读取协议。跨快照没有公共屏障时，按来源显示采样点。确实需要同时刻计算才引入共同发布代际或有界前后复读。冲突耗尽预算返回过期或不可用，不在中断路径等待、拼表或分配。内核启动代际变化使旧序号无效。
- 驱动设备详情从库存、驱动实例、队列、授权域、完成与复位计数分别取证。设备枚举、驱动绑定、服务就绪、DMA 保护、业务健康分开显示。拔插或复位先使旧引用失效，再由驱动侧验证停止、解绑与回收。Ring2 只接收可公开结论。

### 3.2 Ring1 负责有效性、语义与可见范围

[sysd 取样](../crates/ring1/os-sysd-bin/src/lib.rs)在 `read_consistent` 成功时更新进程与运行时缓存。[派发器](../crates/ring1/os-sysd-bin/src/dispatch/dispatcher.rs)取快状态的新鲜度并传给管道和回包。单个来源读取失败可能留用此前值。应分别记录本次读取是否成功、上次有效样本和失效原因。只在同一主体与授权范围且允许展示时保留旧值，标 `Stale`。首次失败为 `Unavailable`。在管道执行前完成判定，缺关键数据时停止计算。旧格式不能逐字段表达时保守降级整表或分开查询。

| 需要区分的维度 | 先用已有信息 | 如仍不足，下一版补充的语义 |
| --- | --- | --- |
| 这是谁的回复 | [ConsoleTypedTableReply](../crates/kernel/os-abi/src/idl/typed_table_reply.rs) 的 `req_seq`、`domain_id`、`origin_badge`、`render_epoch`、`receipt_id` | 由在途上下文绑定会话、通道代际、请求号、操作、契约指纹和作业。`render_epoch` 仅管重绘，`req_seq` 仅管关联，两者都不能代替采样时间 |
| 数据来自哪里 | [IdlCell 与结果表](../crates/kernel/os-abi/src/idl/table.rs)已有数值、字节、布尔、文本与 `truncated` | 每份契约用稳定字段编号描述单位、口径、来源、聚合规则和敏感等级。动态元数据只带变动的来源代际、采样点、有效性。状态枚举保留机器值，展示时本地化 |
| 能否继续浏览 | [StoragePageCursor](../crates/kernel/os-abi/src/storage/storage_fs_abi.rs)已有 `next_cursor` 和 `has_more` | Ring1 将游标绑定主体、父对象、过滤、排序和目录版本。明确本页行数、可见总数是否已知、是否有后页和是否截断。授权裁剪先于计数和分页 |
| 下一步能否执行 | [目录与字段提示](../crates/ring1/os-svc-bus/src/core_services_sys.rs)、[操作契约](../crates/kernel/os-abi/src/idl/types.rs)、[资源引用](../crates/kernel/os-abi/src/ipc/operation_abi.rs) | 按可见对象返回允许尝试的动作、阻塞码和可公开的依赖。引用与权限分离。当前资源种类未覆盖进程，禁止把 PID 单独当授权引用 |

[存储查询](../crates/ring1/os-sysd-bin/src/providers/storage_fs.rs)内部页上限 20，目录声明允许 24。空页可能写入 `(no entries)` 行，游标总数进入标题。目标为页上限计入 `include-self`，实际生效值可见，分页元数据独立于标题。空页返回零数据行，`count` 不计占位文字。变更现有可观察行为前先核对 SDK 和管道消费者并协商兼容版本。旧端不从标题或行名推测游标。

### 3.3 Ring2 只呈现经过判定的结果

[原生事件循环](../crates/ring2/os-console-bin/src/lib.rs)已传递参数、预览位与管道并校验回表。保留原有校验，按下表自上而下处理。只在校验通过后读取有效范围。CRC 用于检错，不能认证主体。不要从颜色、列名、标题或本地化句子反推权限和结果。

| 条件 | 表现与下一步 |
| --- | --- |
| 错关联、旧会话、未知版本、非法枚举或长度 | 丢弃或隔离并提示重新查询。Ring1 和 Ring2 的未知 `freshness` 回退 `Live` 路径应改为显式拒绝或不可用 |
| 操作失败、拒绝或提供者不可用 | 显示允许公开的原因，不泄漏对象或隐藏数量。即使带表也保留错误码。[表格渲染](../crates/ring2/os-console/src/render/table.rs)目前调用 `finish_active_job(0)`，应由调用方统一按实际结果完成一次 |
| 旧样本或启动库存 | 显示采样来源和时间范围，不用于当前在线性证明。只允许契约明确支持的历史计算 |
| 有后页、截断、出现事件缺口或完整性未知 | 显示“本页 0 行”或“部分结果”，有有效游标才允许继续。缺口重取，禁止报告全量为空 |
| 成功、有效、完整且零行 | 显示“当前可见范围无匹配”，有筛选则列出并允许编辑。无需插入假行。完整并有数据时按类型排序、对齐、展开原始单位 |

### 3.4 有界缓存与失效

- 单槽通道限制一个在途请求、一个待刷新位。只保留当前管道需要的记录和有界游标，历史使用现有滚屏和脱敏摘要。终端退出释放实例缓存，服务回执按独立策略保留。共享回包只在租约有效期内借用，不跨回调保存引用。旧页缺证据时重新查询并标为新样本。
- [IDL 限额](../crates/kernel/os-abi/src/constants/idl.rs)为 6 参数、表 24 × 8、通用负载 512 B。当前原生请求参数缓冲 256 B，文本行也限 256 B，两者分别校验。超限拒绝整次提交，禁止裁剪有效负载继续。版本扩展先核对大小、对齐、CRC 覆盖、页权限和双方协商，不借保留位或并行建第二条结果通道。
- 优先手动刷新。订阅复用现有流、丢失标志和重绘机制，只推送有界变更或失效通知。重复合并，序号缺口、回绕歧义或服务重启时重取。断开取消订阅、释放引用，撤权或切主体时清可见缓存、历史敏感区域、任务关联和候选。按变化行更新，保留全量恢复路径。

## 4. 从操作意图到可信结果

**先修工作区切换。** [工作区提供者](../crates/ring1/os-sysd-bin/src/providers/workspace.rs)已经探测依赖并解析图，但将 `rep.runnable` 写入英文通知。原生循环把成功且未找到 `BLOCKED:` 当作可切换。语言变更或截断不能决定工作区。用同一服务结论生成机器结果与本地化说明。区分仅预览、依赖阻塞、可提交、已经生效和结果未知。只有匹配本次非预览请求且确认生效的结果才能更新提示符。若只是本地工作区切换，则由经验证的就绪决定触发本地绑定，绑定成功后再显示。旧端缺明确证据时保留原工作区并提示复查。

**再用挂载验证闭环。** 取一次性内存卷，从 `disk.list` 选设备，解析卷与命名空间。显示代际、目标占用、驱动就绪、文件系统恢复、只读与写入影响、生命周期。`Ctrl+P` 生成零写入计划。读写模式按策略进入[可信审批](../crates/ring1/os-sysd-bin/src/ui/approval_modal.rs)。提交前复核卷、策略、主体、依赖版本和预算。提交后读取命名空间确认。拔插返回过期，提交后失联先用原回执对账。取消只是请求，卸载是独立变更。不可逆操作明确标出不可恢复项。[现有 T2 预览](../crates/ring1/os-sysd-bin/src/dispatch/reply_fmt.rs)是通用零写提示，不能代表已计算具体影响。

**人和 Agent 共用证据。** Agent 只能引用自己的可见快照、字段和对象代际，建议带上依据与未知项。人可逐字段修改或拒绝，改目标、权限或效果后重算计划。普通终端输出与可信审批通道隔离。审批者看到真实主体、代理链、目标和后果，模型无法写入批准事件。无模型、无鼠标、无色串口仍能查询、修正、取消和恢复。无法建立可信审批面时保留只读与救援能力。

## 5. 命令输出的实施顺序与否决用例

以下 P0–P3 仅覆盖命令层，可用直启模式验证。桌面与终端共存依照[生命周期 L0–L4](TERMINAL_LIFECYCLE.md)验收。先为每条反例建立失败测试，再做最小改动。每阶段单独评审和回退，安全判定缺失时收回对应动作。

| 顺序 | 首批改动与入口 | 必须通过的正反例 |
| --- | --- | --- |
| P0 不扩 ABI | Ring2 字段提示、可编辑安全草稿、页内零行、列名及帮助图例。Ring1 和 Ring2 校正未知新鲜度、失败完成语义。[字段测试](../crates/ring2/os-console/tests/schema_completion_and_pointer_contracts.rs)、[交互测试](../crates/ring2/os-console/tests/interactive_console_contracts.rs) | 两条缺值精确定位，前导空格与管道偏移正确，历史无敏感值。`running` 与 `runnable` 不混合。旧表只承诺本页行数。未知新鲜度不报实时，非零状态带表不报成功 |
| P1 先保证结果可信 | 将工作区决定和按来源有效性接通。必要时版本化扩展现有回复。[依赖测试](../crates/ring1/os-sysd-bin/tests/ir_preview_and_probe_contracts.rs)、[类型表测试](../crates/ring1/os-sysd-bin/tests/typed_table_rpc_contracts.rs) | 同一结果改语言、截通知、加入同名文字，决定不变。卷由第 2 代变第 3 代阻止切换。进程页读取失败而快状态成功时不伪造新样本。旧版、撤权、错域、迟到回复均不更新当前对象 |
| P2 可组合查询 | 先验进程筛选与字段类型，再接存储游标、分页和管道输出。[进程与存储测试](../crates/ring1/os-sysd-bin/tests/live_proc_storage_rescue_contracts.rs) | 0、1、20、21、24、25 行与包含自身的边界，空目录计数为 0，目录变代不能拼页，隐藏项不进入数量。相同 PID 或同名新卷不继承旧引用 |
| P3 动态与恢复 | 订阅、脏区、任务回执和可信审批。[预览与取消测试](../crates/ring2/os-console/tests/console_preview_approval_cancel_contracts.rs)、[作业脱敏测试](../crates/ring2/os-console/tests/jobs_audit_trail_contracts.rs) | 队列满、重启、前后台切换、焦点丢失、取消晚到、提交后丢回复。无二次效果、无抢焦点、无凭证残留。审批和 DMA 保护另做隔离与目标硬件验证 |

**复用决定。** 直接复用本地 IDL、快照读取、现有流、作用域与回执。适配旧表到有界类型记录。仅参考 [PowerShell 对象管道](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_pipelines)的数据与格式分离、[Kubernetes List/Watch](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes)的断流重取。排除通用脚本执行器、远程控制面和全量快照复制。本文不引入第三方代码。实现前按[参考目录](REFERENCE_IMPLEMENTATIONS.md)核对具体版本、许可和差异。

**验证边界。** 宿主合同测试后按[工作区规则](../AGENTS.md)验证门禁。改共享协议时补双端、旧版拒绝和裸机检查。QEMU 重放三张图对应操作，固定镜像、分辨率、输入序列与可见对象。比较相同结果下每次输入至呈现的 p50/p99、重绘字节、IPC 次数、最大栈、静态尺寸、丢帧与恢复次数。无基线不声称提速。真机再验证设备热插拔、IOMMU、复位和恢复。
