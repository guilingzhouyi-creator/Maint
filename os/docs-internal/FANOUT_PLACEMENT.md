# Ring1 共享分发的副本选择

**算法标识** `shared-fanout-hpwl-xy-yx-v1` · **状态** 已完成 A0–A2（核心规划、离线对照、A1 零堆可信快照适配、A2 隔离 A/B 基准与 `AxisSpans` 底层优化）及 A3/A4 模拟验证骨架，未启用生产运行时分发。接手实现请先读[阶段计划与验收条件](FANOUT_ROADMAP.md)。

当同一份只读快照同时发给多个接收节点时，逐个相加的距离会重复计算公共链路。[规划器](../crates/ring1/os-svc-bus/src/graph/placement.rs)在显式二维网格上比较候选副本，返回所选副本在输入切片中的索引、先走的轴、有向单位链路数、该副本的下界和跳过精算的候选数。它只提供建议。当前没有接入传输、控制台派发、Ring0 调度或权限判定。

## 与算术张量几何的关系

[《Arithmetic tensor geometry》摘要与示例](https://github.com/openai/math/blob/d8a83e95f2784780115951f4e26343f0de305676/preprints/Arithmetic-tensor-geometry-December-11-2026/build/main.tex#L76-L105)将共享指标放在辅助欧氏平面上，按参与点凸包的半周长乘以指标取值数的二进制对数计费。[共享比特的论述](https://github.com/openai/math/blob/d8a83e95f2784780115951f4e26343f0de305676/preprints/Arithmetic-tensor-geometry-December-11-2026/build/main.tex#L154-L181)启发了这里的问题选择，即按一份数据的整组接收者估计共享成本。

[Dedekind ζ 函数扩展黎曼猜想预印本](https://github.com/openai/math/blob/d8a83e95f2784780115951f4e26343f0de305676/preprints/The-extended-Riemann-hypothesis-for-Dedekind-zeta-functions-December-11-2026/build/main.tex)引用了该方法。[原仓库](https://github.com/openai/math/blob/d8a83e95f2784780115951f4e26343f0de305676/README.md)说明各项结果的验证程度不同。下文的轴对齐包围盒半周长（HPWL）是常见的网格下界，可独立证明，不依赖预印本结论。规划器没有实现张量运算。

## 调用合同

1. 只考虑同一版本、逐字节相同、不可变的数据。调用方确认副本就绪、读写与传输授权、接收者身份、稳定的等权网格及支持分支复制的传输。不同密文、逐端单播、异构链路和未知拓扑不适用。禁止从 CPU、LLC 或 NUMA 编号推算坐标。
2. `TypedOpGraph::plan_shared_fanout` 先调用[全图校验](../crates/ring1/os-svc-bus/src/graph.rs)，检查类型、队列、环路、取消和目标数与字节总预算。接收节点必须与源的全部直接出边一一对应，允许不同节点同址，拒绝重复目的边。类型相同无法证明内容相同。
3. 建议仅对本次输入快照有效。执行前必须重新核验能力及代次、版本、拓扑、目标和预算。图校验失败、撤权或超预算时停止，不得以单播绕过拒绝。缺少共享传输条件时保留原有经授权的传输流程。共享链路的估计不得用于减少逻辑目标数或预算扣费。

## 离线对照

[ShadowInput::compare](../crates/ring1/os-svc-bus/src/graph/placement/shadow.rs) 借用同一组输入，先调用规划器，再按 `ReferenceRoute` 指定的副本索引与首轴计算一棵固定树。参考树不得自动换成更优首轴。它和规划器共用分支计费函数，独立正确性证据来自测试中的逐边集合。每次对照最多额外计算一棵树，增加 `O(R²)` 工作与常量空间。

`ShadowStats` 只返回算法标识、接收者数、候选数、跳过精算的候选数和两棵树的模型链路数。参考索引越界返回 `ResourceNotFound`，规划器出错时优先返回原错误。该接口不检查传输能力，不授予权限，不发送数据，不写日志。参考树和下文的单播距离和属于两种不同的对照。

## 计费和剪枝

将候选源与所有接收点放入同一个包围盒，记两轴跨度为 `dx` 和 `dy`。任意连通路径集合必须跨过最左与最右之间的每一条竖直分界，也必须跨过最上与最下之间的每一条水平分界。一条单位边只能跨过其中一条分界，因此 `B = dx + dy` 是所需链路数的下界。

- 先走 X 时，水平主干经过源，长为 `dx`。对每个不同的目标列，取源的 y 和该列所有目标 y 的最大值减最小值。把这些跨度加到主干上，就得到有向单位边并集的大小。同列分支都从主干向外走，共享段只算一次。
- 先走 Y 时交换两个轴。先走 X 已达到下界时可省略 Y。若新候选的下界大于等于当前最优值，可跳过它的精算。平局优先保留输入靠前的副本，同一副本优先 X。
- 最优性仅覆盖给定副本和这两类按轴路由的树。允许任意分叉的 Steiner 树、拥塞、时延和能耗均超出模型。

设接收者数 `R` 为 1 至 16，候选数 `K` 为 1 至 64。全图校验后，扫描 `E` 条边并匹配目的节点最多需要 `O(E·R)` 工作量。对非同址接收者，实现通过惰性预计算的 `AxisSpans` 将各不相同列/行的接收跨度压缩为至多 `C ≤ R` 个区间，并将每次候选的精算复杂度由 `O(R²)` 降至 `O(C)`（总计最坏 `O(R² + K·R)`），同时用 `base_width` 提前跳过不可能改优的单轴扫描；同址或单接收者直接走 `O(1)` 下界快路径。校验栈空间与图节点容量 `N` 成正比，计费部分使用常量额外栈空间（无堆分配）。每棵树至多含一段主干和 16 个分支区间，长度合计不超过 `17 × 65,535 = 1,114,095`，可用 `u32` 表示。

## A1 快照输入与防重用合同

[snapshot.rs](../crates/ring1/os-svc-bus/src/graph/placement/snapshot.rs) 通过 `FanoutAuthority` Trait、`SnapshotBuf` 借用缓冲和 `bind_snapshot` 固定快照边界。严格先执行全图校验、代次合法性（`0` / `u64::MAX` 哨兵与 `boot_instance_id`）、实时能力与源身份校验，之后才允许返回 `Skip(SkipReason)`；权限、预算、撤权、槽位复用、同版异字节或超限均返回硬拒绝 `Err(KernelErrorCode)`。产出的 `BoundAdvice` 携带 SHA-256 `binding_digest` 与所选副本 ID/代次，消费前必须通过 `revalidate` 复核。

## 可复现证据

接收点为 `(0,0) (0,1) (0,2) (1,0)` 时，两种选址准则给出不同结果。

| 副本 | 各点单播距离和 | 两种共享树中较小的链路数 |
| --- | ---: | ---: |
| A `(2,3)` | 16 | 8 |
| B `(4,0)` | 18 | 6 |

按单播距离会选 A。在支持共享的模型下，选 B 可少用 2 条单位链路（25%）。这个比例只描述该例。

[独立测试](../crates/ring1/os-svc-bus/tests/fanout_placement.rs)逐步行走并用集合去重有向边。在 3×3 网格上枚举三个接收者的 729 个有序组合（含同址），逐一检查 6,561 个单源结果，再轮转九个候选的输入顺序，核对 6,561 个多候选结果。59,049 次候选下界检查中跳过 47,767 次精算（80.89%），其余 11,282 次进入精算。测试还覆盖满容量、最大坐标、撤权、预算、映射和图错误。

从仓库根目录运行以下命令可复核计数与宿主 A2 隔离基准（Windows 宿主微基准数据详见 [FANOUT_ROADMAP.md](FANOUT_ROADMAP.md)，未测目标机实机加速）。

```sh
cd os
cargo test --locked --release -p os-svc-bus --test fanout_placement --test fanout_snapshot_contract --test fanout_commit_sim -- --nocapture
cargo run --locked --release -p os-bench -- fanout-ab
```

计数随输入分布和候选顺序变化，未测得实际加速比。接入运行时前，先用相同输入和构建条件交替重复比较有无剪枝的精算，验证选择和失败语义相同，记录每次规划耗时与波动。再用可信拓扑和真实多播链路计数核对模型，覆盖撤权、拓扑变化和向原传输路径回退的情况。
