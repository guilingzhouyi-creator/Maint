# GateOS 共享分发算法实施计划

**接手位置**　A0、A1、A2 已完成并通过验证；A3-sim、A4-sim 模拟验证及 **前置 #3（逐目标单调回执位图 `TargetReceiptMask` 与 `PLAN_LIFECYCLE_FSM` 可恢复 `Partial`/`NeedsRecovery` 对账）** 已在 Stage Q5 落地。当前无生产调用方接入，真实 **A3 / A4 / A5 仍处于 BLOCKED**，仍缺前置 #1（Ring1 权威物理网格拓扑表）与前置 #2（真实 1-to-N 分支复制多播传输）。生产路径保持原样。

**完整架构**　参见[共享分发完整架构](FANOUT_ARCHITECTURE.md)、[系统级架构补充](SYSTEM_ARCHITECTURE.md)、[ATG 分层融合设计](ATG_INTEGRATION.md)与[成熟实现参考目录](REFERENCE_IMPLEMENTATIONS.md)。后者规定新低阶算法、数据结构和接口必须先复用本地 SSOT，再对照成熟实现并记录差异。

**目标**　在一份不可变输出同时交付给多个授权接收者时，以相同交付结果、相同拒绝行为和相同逻辑预算为前提，验证选择副本和首轴能否减少物理链路占用，以及收益能否覆盖规划开销。

## 采用的算法与适用范围

| 项目 | 决定 |
| --- | --- |
| 仓库内算法标识 | `shared-fanout-hpwl-xy-yx-v1`，唯一代码定义在 [ALGORITHM_ID](../crates/ring1/os-svc-bus/src/graph/placement.rs) |
| 方法来源 | 受算术张量几何（ATG）按整组参与者计共享成本的思路启发。采用已有的 HPWL 下界和维序路由。详见[来源、推导和反例](FANOUT_PLACEMENT.md) |
| 本地实现 | 等权二维网格。对每个可用副本先算包围盒半周长，再按需精算 XY、YX 两种树的有向单位边并集。按成本、输入序号、X 优先顺序决胜 |
| 生效范围 | 只在 Ring1 主动调用建议或离线对照时使用。没有在 Ring0、驱动、控制台或真实传输中启用，也不包含张量求解器 |
| 版本规则 | 改动代价单位、拓扑假设、候选集语义、路由族或决胜顺序时分配新标识并保留 v1 对照。只改实现且输出等价时保留标识，另记代码修订和剪枝计数。标识不进入 ABI、权限或配置解析 |

### 先选择真实负载

| 场景 | 处理方式 | 首项必须取得的证据 |
| --- | --- | --- |
| 一个图节点向多个节点交付相同只读快照 | 第一候选，先在测试中构造 | 同一对象及版本、相同传输字节、所有直接后继、稳定的候选次序 |
| 多个消费者读取同一块数据或同一帧 | 后续独立评估 | 租期、隔离、同步、目标设备真实分支复制及链路计数。逐端加密或裁剪导致内容不同时排除 |
| [现有控制台管线](../crates/ring1/os-svc-bus/src/typed_pipeline.rs) | 作为线性兼容用例 | `compile_into_graph` 逐级连接前一节点。不得把每个处理阶段当成同一输出的接收者 |
| 非等权网络、普通单播、任意 NUMA 距离矩阵、未知拓扑 | 保留已有授权路径 | 需另建模型并独立证明下界。禁止从 CPU、LLC 或设备序号合成网格 |
| Ring0 调度、撤权、权限判定和预算扣减 | 不使用本算法 | 模型链路数不能代表授权、载荷字节数、截止期或队列容量 |

## 已落地的骨架

| 位置 | 合同与职责 |
| --- | --- |
| [TypedOpGraph](../crates/ring1/os-svc-bus/src/graph.rs) | `validate_and_order` 校验图、取消状态、类型、静态队列深度和累加预算。`on_cap_revoked` 传播已收到的代次撤销。两者均无法证明实时权限、队列余量或快照新鲜度 |
| [plan_shared_fanout](../crates/ring1/os-svc-bus/src/graph/placement.rs) | 借用接收者和候选，要求直接出边一一匹配，最多 16 个接收者、64 个副本。`FanoutPlan` 中的索引只对本次切片有效 |
| [ShadowInput::compare](../crates/ring1/os-svc-bus/src/graph/placement/shadow.rs) | 复用同次校验和规划，在同一网格内计算给定 `ReferenceRoute` 的成本。仅返回 `ShadowStats`，无发送、存储和授权行为 |
| [bind_snapshot / BoundAdvice](../crates/ring1/os-svc-bus/src/graph/placement/snapshot.rs) | A1 零堆可信快照适配（[snapshot_types.rs](../crates/ring1/os-svc-bus/src/graph/placement/snapshot_types.rs)）。经 `FanoutAuthority` 与两阶段代次校验、SHA-256 `binding_digest` 绑定及 `revalidate`，严格区分 `Eligible`、`Skip` 与 `Err` 硬拒绝 |
| [ShadowSampler](../crates/ring1/os-svc-bus/src/graph/placement/sampler.rs) | A3-sim 默认关闭（`SamplingMode::Off`）、有界预算、仅聚合计数的只读采样器。关闭时零构造工作，不存对象、坐标、能力或载荷 |
| [fanout_ab 隔离基准](../crates/dev/os-bench/src/fanout_ab.rs) | A2 独立子命令 `os-bench fanout-ab`（不修改 [baseline.json](../benches/baseline.json)），含无剪枝参照、旧版 `O(K·R²)` 参照、200 次选址对照及适配器开销测量；[fanout_ab_atg.rs](../crates/dev/os-bench/src/fanout_ab_atg.rs) 补充 ATG Tier A 加权对照与分项生命周期成本拆解 |
| [cost_model.rs](../crates/ring1/os-svc-bus/src/graph/placement/cost_model.rs) 与 [weighted_mesh.rs](../crates/ring1/os-svc-bus/src/graph/placement/weighted_mesh.rs) | ATG Tier A 纯函数骨架：`FanoutCostModel`、`VerifiedPlan`、`ProofLevel`（`P0` 禁止剪枝且下界为 0、`P1–P3` 强校验 `lower_bound ≤ total_cost`）、`SupportSummary` 规范摘要、以及独立版本 `shared-fanout-weighted-mesh-bounded-v1`（仅离线/建议原型，未接生产传输） |
| [fanout_placement / snapshot / commit_sim / weighted 测试](../crates/ring1/os-svc-bus/tests/fanout_placement.rs) | 3×3 逐边集合穷举（[fanout_placement.rs](../crates/ring1/os-svc-bus/tests/fanout_placement.rs)）、A1 快照拒绝测试（[fanout_snapshot_contract.rs](../crates/ring1/os-svc-bus/tests/fanout_snapshot_contract.rs)）、A3/A4 模拟测试（[fanout_commit_sim.rs](../crates/ring1/os-svc-bus/tests/fanout_commit_sim.rs)）及 Tier A 加权 3×3 穷举/溢出/防误剪枝契约（[fanout_weighted_contracts.rs](../crates/ring1/os-svc-bus/tests/fanout_weighted_contracts.rs)） |

**最小复现**　接收点 `(0,0) (0,1) (0,2) (1,0)`，副本依次为 `(2,3) (4,0) (9,9)`。参考选索引 0、首轴 X 时为 8 条单位链路，最优选索引 1、首轴 X 时为 6 条，跳过 1 个候选。固定参考首轴要原样计费。单播距离和属于另一种代价，不能填到 `reference_units`。

## 实施顺序

每个阶段单独提交可复核的改动和证据。A1、A2 可并行。A3 依赖两者，A4 依赖 A3，A5 依赖 A4 及目标机证据。后续阶段的类型和开关均为设计建议，接入前先核对真实所有者与调用点。

### [x] A0　冻结算法语义，提供离线对照

- 保持原有 `plan_shared_fanout` 签名与 `FanoutPlan` 布局。对照先运行规划器，传播原始拒绝，之后才解引用参考索引。
- 以逐边集合核对两种轴序。要求 `lower_bound ≤ best_units ≤ reference_units`，首项下界取所选源，后项参考必须在相同候选和路由族内。参考索引越界返回 `ResourceNotFound`。
- 已有覆盖包括小网格轮转、同址与满容量、图错误、预算、撤权和参考树对照。工作量计数只对[指定穷举输入](FANOUT_PLACEMENT.md)成立。

**A0 验证记录（2026-12-18）**　`66c9867` 加本地改动，Rust 1.100.1。此次增加算法标识、对照模块、两项拒绝和参考树测试及交接说明。`cargo test` 专项调试和发布构建各 7 项通过，服务总线与控制台共 26 项通过。`just os-check` 汇总 183 项通过，`just os-gates` 通过 21 项边界检查。服务总线宿主与裸机 Clippy、涉及文件格式检查通过。工作区 `cargo fmt --all -- --check` 在变更前后均有其他文件差异。`just os-bench 66c9867` 通过硬预算，报告 57 项回退及 23 条警告。工作树含其他改动且检查期间有并行构建，现有基准没有直接测量此算法。A2 的隔离实验、真实传输和硬件测试均未运行。

### [x] A1　建立可信快照的输入合同

**已完成实现与权威盘点**　在 `graph/placement` 下落地零堆可信适配 [snapshot_types.rs](../crates/ring1/os-svc-bus/src/graph/placement/snapshot_types.rs)（181 行）与 [snapshot.rs](../crates/ring1/os-svc-bus/src/graph/placement/snapshot.rs)（384 行），以及测试侧模拟权威 [fanout_snapshot_contract.rs](../crates/ring1/os-svc-bus/tests/fanout_snapshot_contract.rs)（4 项专项测试，无生产侧绕过桩）。

1. **Ring1 权威归属与真实缺口盘点**：
   - **对象身份与版本**：[native_bus.rs](../crates/kernel/os-abi/src/ipc/native_bus.rs) 已有 `ObjectId`/`ObjectVersion`，[types.rs](../crates/ring1/os-svc-storage/src/pool/types.rs) 的 `LogicalObjectRecord` 仅存静态落盘 `content_hash`，尚无按接收者区分的线上传输表示摘要 `wire_digest`（且按层 DAG 门禁 `os-svc-bus` 仅能依赖 `os-abi`）。
   - **能力与代次**：`TypedOpGraph` 节点记录 `cap_slot`/`cap_generation`，但尚无实时对接 Ring0 CSpace 的 Ring1 权威查询服务；已通过 `FanoutAuthority::verify_capability_live`、`boot_instance_id` 重启失效、以及 `0` / `u64::MAX` 代次回绕哨兵固定边界。
   - **物理网格拓扑与坐标**：[topology.rs](../crates/kernel/os-abi/src/process/topology.rs) 仅含 CPU/LLC/NUMA 掩码，[orchestrator_types.rs](../crates/ring1/os-svc-devmgr/src/orchestrator_types.rs) 仅含总线设备槽，**仓库当前无权威二维网格 `GridPoint` 与 `topology_epoch` 来源**，严格保持离线/测试提供者边界。
2. **三态结果与防跨请求重用**：`bind_snapshot` 借助调用方 `SnapshotBuf`（1,520 B，0 堆分配），使 `BoundFanoutSnapshot` 收敛至 8 B、`SnapshotOutcome` 为 16 B。严格先执行全图校验、代次合法性、实时能力与源身份核验，之后才允许返回 `Skip(SkipReason)`；任何预算、撤权、槽位复用、同版异字节、超限（`R>16` / `K>64`）或重复副本均返回 `Err(KernelErrorCode)`。两阶段代次核对 + `os_abi::crypto::Sha256` 绑定摘要 `binding_digest` 确保 `BoundAdvice::revalidate` 拒绝旧快照、重启、撤权、槽位复用及候选重排。
3. **A1 验证记录（2026-12-18）**：`cargo test --locked --release -p os-svc-bus --test fanout_snapshot_contract` 4/4 通过，含 `Plan9TypedPipeline::compile_into_graph` 返回 `Skip(SingleOrNoFanout)`；宿主与裸机 `x86_64-unknown-none` Clippy 0 告警；生产路径调用数 0。

### [x] A2　分别测量剪枝开销和选址收益

**已完成实现与实测数据**　在 `os-bench` 新增隔离子命令 `os-bench fanout-ab`（[fanout_ab.rs](../crates/dev/os-bench/src/fanout_ab.rs)，不改动 [baseline.json](../benches/baseline.json) 与既有 97 项指标）。固定种子 `0x474154454F534132`，预热后 31 轮交替 A/B，全程 `CountingAlloc` 验证 **0 堆分配**、**0 结果不一致**（含 6 项错误路径）。

- **瓶颈定位与底层 `AxisSpans` 优化（保持 `shared-fanout-hpwl-xy-yx-v1` 100% 比特等价）**：
  - 首轮基线暴露：在 `R=16, K=64` 的分散与对抗分布下，16 列分支总长远超包围盒半周长，HPWL 剪枝率为 `0/64`，旧版 `O(K·R²)` 内层循环耗时高达 `12,406–15,050 ns`。
  - 改用预计算接收者列区间 `AxisSpans`（`O(R² + K·C)`、惰性 X/Y 构造、同址 `xs.low==xs.high && ys.low==ys.high` 快路径与 `base_width` 轴级提前跳过）后，`FanoutPlan`（含 `lower_bound` 与 3×3 穷举 `47,767 / 59,049` 剪枝计数）保持比特一致。
- **Windows 宿主微基准实测结果（Release，非目标机硬件性能）**：

| 场景（交替 A/B） | 无剪枝 `O(K·R²)` p50 | 旧版 HPWL p50 | 优化 `AxisSpans` v1 p50 | 优化 vs 旧版 | 备注 |
| --- | ---: | ---: | ---: | ---: | --- |
| `R01_K01_scattered` | 17.5 ns | 16.0 ns | 16.0 ns | +0.2% | 同址快路径消除初始化回退 |
| `R01_K64_scattered` | 328.5 ns | 93.7 ns | 87.8 ns | -6.2% | 跳过 59/64 候选 |
| `R02_K02_scattered` | 33.9 ns | 34.6 ns | 45.0 ns | +30.0% | +10.4 ns，含真实私有边双射核验（基准参照未重复边扫描） |
| `R04_K08_scattered` | 191.0 ns | 149.9 ns | 106.8 ns | -28.7% | 0 堆分配 |
| `R08_K08_scattered` | 531.5 ns | 567.4 ns | 186.4 ns | -67.2% | 0 堆分配 |
| `R16_K08_scattered` | 1,689.1 ns | 1,858.1 ns | 402.3 ns | -78.3% | 0 堆分配 |
| `R16_K64_scattered` | 12,675.0 ns | 13,500.0 ns | 956.2 ns | -92.9% | 逐事件 p50 由 11,800 ns 降至 1,000 ns（QPC ~100 ns 粒度） |
| `R16_K64_all_ties` | 12,231.2 ns | 13,581.2 ns | 981.2 ns | -92.8% | 平局决胜一致 |
| `R16_K64_opt_last_adv` | 6,781.2 ns | 5,837.5 ns | 818.8 ns | -86.0% | 最坏不可剪枝对抗分布，逐事件 p50 800 ns |
| `R16_K64_coincident` | 2,520.0 ns | 342.3 ns | 346.6 ns | +1.2% | 跳过 63/64 候选 |

- **选址收益（离线模型，200 次 `R=8, K=16` 种子试验）**：相对固定 `replica[0]+X` 累计少用 `57,097 / 179,032` 模型单位链路（差值中位数 246、p90 587、最大 1,372）；相对单播距离和最近副本 `+X` 累计少用 `13,141 / 135,076`（155/200 胜出，差值中位数 41、最大 367）；零参考用例仅报绝对差 0。
- **接入与只读采样开销（宿主测量）**：`R04_K08` 上 `validate_only=28.7 ns`、`plan_v1=108.6 ns`、`shadow_cmp=119.1 ns`、`skip_unicast=48.9 ns`、`bind+plan=1,344.1 ns`、`revalidate=1,229.5 ns`、`sampler_off=0.4 ns`、`sampler_on=1,363.8 ns`；`R16_K64` 上 `plan_v1=1,004.8 ns`、`shadow_cmp=1,085.3 ns`、`bind+plan=6,262.5 ns`、`sampler_off=0.4 ns`、`sampler_on=6,225.0 ns`。
- **边界声明**：以上为 Windows 宿主 Release 微基准与模型计数，**不代表真实目标机硬件性能或网络多播加速**。

### [ ] A3　在真实多接收者调用方只读采样（模拟骨架已完成，生产接入 BLOCKED）

- **A3-sim 已完成**：新增默认关闭的零堆聚合采样器 [sampler.rs](../crates/ring1/os-svc-bus/src/graph/placement/sampler.rs)（177 行，`SamplingMode::Off` 时 0.4 ns 且 0 快照构造，`ShadowAggregate` 不含对象/坐标/能力/载荷）与 [fanout_commit_sim.rs](../crates/ring1/os-svc-bus/tests/fanout_commit_sim.rs) 故障注入验证（预算耗尽、`OutputStreamRing` 满环隔离、撤权拒绝一致性、开关两组交付比特一致）。
- **生产阻塞项（保持 `[ ]`）**：`Plan9TypedPipeline` 为线性链、`PlumberRouter` 为单规则 1-to-1、`OutputStreamRing` 为单 SPSC 环，Ring1 尚无真实 1-to-N 多播调用方与权威二维网格坐标源。按照本路线图规则止于模拟。

### [ ] A4　验证传输提交边界和中断恢复（模拟对照与账本缺口审计已完成，生产接入 BLOCKED）

- **A4-sim 已完成**：[fanout_commit_sim.rs](../crates/ring1/os-svc-bus/tests/fanout_commit_sim.rs) 验证模拟有向链路数与 `advice.plan.link_units` 一致、共享链路不折减逻辑目标/字节预算、提交前代次变化零发送零泄漏、预留不足原子回滚、首目标可见后禁止整组盲目重发。
- **前置 #3 已补齐（A4 生产接入仍保持 `[ ] BLOCKED`）**：Stage Q5 已在 [receipt_ledger.rs](../crates/ring1/os-svc-bus/src/receipt_ledger.rs) 嵌入零堆 `TargetReceiptMask`（`<= 16` 目标单调位图、`VisibleCommitted` 不可逆、`retryable_mask()` 严格排除已提交/已失败目标），并将 [plan_fsm.rs](../crates/kernel/os-abi/src/ipc/plan_fsm.rs) 中 `Partial` / `NeedsRecovery` 调整为可恢复对账态，配套 Kani 有界证明 `proof_receipt_ledger_per_target_monotonicity` 与 [fanout_commit_sim.rs](../crates/ring1/os-svc-bus/tests/fanout_commit_sim.rs) 验证。因尚缺前置 #1（权威二维物理网格拓扑）与前置 #2（真实 1-to-N 分支复制传输），A4 生产启用继续保持 `BLOCKED`。

### [ ] A5　受控启用与回退（BLOCKED，等待真实拓扑、传输与目标机实测）

- 先限定一个已验证的负载和传输实现。分别保留关闭、只读采样和使用建议三种策略，默认关闭。算法标识仅供辨认方法，不能选择运行权限。
- 预先记录目标机交付时延、物理链路、吞吐、最坏开销及错误上限。任何权限、预算、内容或重复交付差异都停止接纳新优化请求。性能无确定收益时退回只读或关闭。
- 关闭时先停止新规划，排空或对账在途请求，释放租期和预留，确认新请求使用原有经授权路径。不得对已部分提交的请求执行整组回退。

**验收**　提交含开关、回滚演练和真实设备重复试验的结果，再更新本页状态和调用位置。仅在目标负载上报告收益。

## 复核命令和交接格式

从仓库根目录开始。先按[工作区约束](../AGENTS.md)检查本地差异，保留无关改动。以下第一组在 `os` 目录执行。

```sh
cd os
cargo test --locked -p os-svc-bus --test fanout_placement --test fanout_snapshot_contract --test fanout_commit_sim -- --nocapture
cargo test --locked --release -p os-svc-bus --test fanout_placement --test fanout_snapshot_contract --test fanout_commit_sim -- --nocapture
cargo run --locked --release -p os-bench -- fanout-ab
cargo test --locked -p os-svc-bus -p os-console --tests
cargo clippy --locked -p os-svc-bus -p os-bench --all-targets -- -D warnings
cargo clippy --locked --target x86_64-unknown-none --no-default-features -p os-svc-bus --lib -- -D warnings
cd ..
just os-gates
just os-check
```

涉及性能或二进制时，核对变更前修订含有 OS 基线，并按[构建配方](../../justfile)运行 `just os-bench <base>`。该命令只比较存储预算。按改动补做[目标平台检查](../../.github/workflows/os-baremetal-ci.yml)。未运行的目标机试验明确记为 `NOT RUN`。

**交接记录**　每次更新本页对应阶段，记录修订及未提交范围、调用位置、启用状态、输入与失败用例、执行命令、实测结果、未验证风险和下一项。仅在验收条件满足后勾选。新阶段依赖不满足时保留原路径，说明缺哪一项证据。

> 下一位实现者请先检查 GateOS 是否已具备三项前置基础：（1）Ring1 权威物理网格拓扑与 `topology_epoch` 表（**缺口**）；（2）真实 1-to-N 分支复制多播传输与调用方（**缺口**）；（3）支持逐目标状态位图与部分恢复对账的回执账本（**已在 Stage Q5 补齐**）。前两项补齐前保持生产路径不变；补齐后先对接 `FanoutAuthority` 开展真实 A3 只读采样，再推进 A4 与 A5。
