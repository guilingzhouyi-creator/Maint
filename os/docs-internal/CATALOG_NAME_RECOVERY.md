# 目录名从创建到恢复的保真验收

**现行结论**　`9e5e973f` 和 `24329760` 的[目录日志](../crates/ring1/os-svc-storage/src/catalog/journal.rs)已采用 GCJ2。`1f38bbe5` 的截断、单页容量和失败后旧树受损是历史缺陷。下列旧版路径、实验与修复要求保留为回归依据，定位旧版须用指定提交。

- `CATALOG_JOURNAL_FORMAT_VERSION = 2`。头 32 B，定长记录各 48 B，名称另占完整 UTF-8 字节。64 槽按每名 43 B 保守估算 `32 + 64 × (48 + 43) = 5856 B`，计入根名 `/` 后上界 5814 B，均小于 8192 B。GCJ2 是格式名。`read_u32_le` 读取 `0x47434A32`，介质起始四字节为 `32 4A 43 47`（十六进制）。
- `validate_journal_raw` 先验证，再恢复槽、名称和子树统计。旧 GCJ1 返回 `UnsupportedVersion`，不得自动格式化或推断被截去的字节。块池恢复后还须检查目录恢复状态，只有 `FreshSeeded` 或 `RecoveredClean` 通过 `allows_mutation`。另验[挂载、写者代与撤销](STRICT_MOUNT_CONTRACTS.md)。
- **复测**　在 `24329760` 隔离归档 `os/` 内把下文 Rust 样例原样置于 `os-svc-storage` 的 `tests/name_roundtrip.rs`，运行 `cargo test --release --offline --locked -p os-svc-storage --no-default-features --test name_roundtrip --test catalog_name_roundtrip_contracts`。`boundary`、`long_ascii`、`scalar_split` 三项通过，[仓内五项](../crates/ring1/os-svc-storage/tests/catalog_name_roundtrip_contracts.rs)通过，含 55/56/57/64 容量、旧版和损坏输入、500 种子故障注入。宿主通过仍需以真实介质验证掉电顺序、重挂、旧写者拒绝和无隐式写。

## 1. GCJ1 历史边界

以 `git grep -n <符号> 1f38bbe5 -- os/crates` 定位。下列路径相对该提交的 `os/crates/ring1`，本地旧检出缺少独立守护进程。`os` 子树与 `218c6afc` 同为 `ce07a411`。

| 边界 | 代码证据 | 实际语义 |
|---|---|---|
| 创建请求 | `os-storaged-bin/src/rpc.rs` 的 `STORAGED_OP_CREATE_ENTRY` | 64 B 临时区，稳定复制后验证 UTF-8。`create_entry_tracked` 调用 `validate_entry_name` 并原样传给 `create_entry`，没有另设 26 B 上限。创建回复含条目 ID 与目录代，未证明已耐久 |
| 新建与改名 | [目录树](../crates/ring1/os-svc-storage/src/catalog/tree.rs) 的 `validate_entry_name`、`create_entry`、`rename_entry` | [条目](../crates/kernel/os-abi/src/storage/storage_fs_abi.rs) 名称区 43 B，按父级与完整字节查重。根 `/` 另行初始化 |
| 编码 | [目录日志](../crates/ring1/os-svc-storage/src/catalog/journal.rs) 的 `serialize_journal` | `GCJ1` 头 24 B，每条 72 B。记录偏移 45 存长度，区间 `[46,72)` 存前 `min(len,26)` 字节，随后计算校验值。完整性校验无法发现编码前已丢弃的后缀 |
| 持久化 | `os-storaged-bin/src/rpc.rs` 的 `STORAGED_OP_PERSIST_JOURNAL` | `args[0] == 0` 才序列化目录到 `io_scratch`。非零为另一条对象写入路径，临时区 256 B。目录暂存单页 4096 B，[块后端](../crates/ring1/os-svc-storage/src/media/block_backend.rs) 单对象上限也为 4096 B |
| 重放 | `deserialize_journal` 和 `os-storaged-bin/src/lib.rs` 的 `attach_and_recover_media` | 验头与 CRC 后先 `init_zeroed` 再逐条读，声明长度被限制到 26，非法 UTF-8 返回 `InvalidField`。守护进程在读到目录时丢弃反序列化返回值，底层 `DiskMediaState::Recovered` 无法证明目录已完整恢复 |

## 2. 可复查的反例

Windows GNU，Rust 1.100.1，隔离归档 `1f38bbe5`，原锁 `os-svc-storage`，关闭默认特性。每行独立初始化 `CatalogTreeIndex<64>`，执行 `seed_default_hierarchy(0)`，在根下创建对象。将 `serialize_journal` 的有效区交给另一个已有条目的树，按原 ID 调 `stat_entry` 比对完整字节。没有构造替代编解码器。每项结果仅描述本次取样。

| 输入 | 实际返回与内容 | 生产验收 |
|---|---|---|
| 26 个 ASCII `a` | `Ok(5)`，26 B 相同 | 保持往返相同 |
| 43 个 ASCII `a` | `Ok(5)`，只剩 26 B | 拒绝静默缩短 |
| 9 个 `中`，共 27 B | 第九个标量只写了前两字节，回读 `InvalidField`。目标树原有 `previous` 已被 `system` 取代 | 失败不改变已发布目录，禁止暴露半棵树 |
| 同父下 26 个 `a` 分别加 `1`、`2` | `Ok(6)`，不同 ID 都读成相同的 26 B | 原名、兄弟唯一性与按名反查必须同时保持 |

**容量独立核算**　计入根、已有默认项和占槽隔离项。`24 + 72 × N` 在 56 条时为 4056 B，57 条时为 4128 B，64 条时为 4632 B。真实单页输出前者成功，后两者均为 `BufferTooSmall`。即使所有名称都很短仍存在这个边界。把名称区从 26 直接扩到 43 会使每条至少 89 B，保留旧头及其他字段时 64 条至少需要 5720 B。仅扩大临时缓冲仍受块对象上限约束。

### 复验方法

把下列契约测试放入隔离检出的 `os/crates/ring1/os-svc-storage/tests/name_roundtrip.rs`。在 `os` 执行 `cargo test --release --offline --locked -p os-svc-storage --no-default-features --test name_roundtrip`。断言由输入决定。当前取样应出现失败，修复时保留相同的完整名称要求。此例针对接受完整名称的目标格式，兼容旧格式的明确拒绝须另测。

```rust
use os_abi::storage_fs_abi::StorageEntryKind;
use os_svc_storage::{CatalogTreeIndex, CATALOG_ROOT_ENTRY_ID as ROOT};

fn roundtrip(name: &str) {
    let mut tree = CatalogTreeIndex::<64>::ZERO;
    tree.seed_default_hierarchy(0);
    let id = tree.create_entry(ROOT, name, StorageEntryKind::Object, 1, 0, 0, 1).unwrap();
    let mut buf = [0; 4096];
    let n = tree.serialize_journal(&mut buf).unwrap();
    let mut recovered = CatalogTreeIndex::<64>::ZERO;
    recovered.deserialize_journal(&buf[..n]).unwrap();
    assert_eq!(recovered.stat_entry(id).unwrap().name_str(), name);
    assert_eq!(recovered.find_child_id_by_name(ROOT, name), Some(id));
}

#[test]
fn boundary() { roundtrip(&"a".repeat(26)); }
#[test]
fn long_ascii() { roundtrip(&"a".repeat(43)); }
#[test]
fn scalar_split() { roundtrip(&"中".repeat(9)); }
```

**样例执行记录**　从本文提取上述代码，在该归档执行。`boundary` 通过，`long_ascii` 的原名断言失败，`scalar_split` 在反序列化时返回 `InvalidField`。原有 `os-abi`、`os-svc-bus`、`os-svc-storage`、`os-storaged-bin` 的七个定向宿主套件共 35 项通过，未覆盖这两个往返失败。新增样例仅在隔离目录运行，未注册进 CI。

在同一提交的 `os` 目录，以下命令复验原有七个套件。它们保留默认特性，与上方关闭默认特性的独立往返样例分别报告。

```sh
cargo test --locked --offline --release -j 3 -p os-abi --test abi_validation_contracts --test utf8_crc_raster_contracts --test locale_pack_contracts --test device_procmgr_loop_contracts
cargo test --locked --offline --release -j 3 -p os-svc-storage -p os-storaged-bin -p os-svc-bus --test gpt_catalog_extent_vopr --test dynamic_registry_and_pipeline_contracts --test daemon_contracts
```

## 3. 回归与迁移验收

现行实现已选择紧凑记录和名称区。以下保留设计比较与未来迁移条件。旧盘导入需要单独工具和授权，当前读取器遇 GCJ1 拒绝加载。

1. **先封住错误承诺**。按目标格式预检所有名称、记录数、展开长度、单对象和提交峰值。无法持久化的新增或改名在可见变更前明确拒绝，存量不可表示时禁止覆盖旧副本。不得自动截短、替换、改名或把临时成功当成耐久回执。按 UTF-8 边界截短仍会丢失身份。
2. **独立验证再发布**。先读到受限候选区，核格式、长度、CRC、类型、唯一 ID、根、父子可达性、无环、同父活跃名称唯一、隔离恢复冲突和下一 ID。原生名称按[字段契约](STRING_CONTRACTS.md)验证。声明大于字段容量直接失败。完整重建索引并回查后一次切换。失败保留上一可信代，没有可信代则进入明确的只读诊断或救援，禁止自动格式化。分别返回介质、目录与可写状态。
3. **版本化解决容量**。比较紧凑记录加名称区和多对象快照。前者证明最坏分布可装入，后者先验证块后端能同时保留旧代、新分片和提交根。逐片绑定目录代、顺序、长度及完整性，全部落盘并回读后最后发布根。旧读者排空后才回收。无原子发布与断电证据时保留旧快照并禁止迁移写入。不得原地重释已有记录。
4. **验证双向兼容**。旧盘先只读导入，保留原始镜像与来源。旧记录恰为 26 B 无法仅凭长度判别曾否截短，缺失后缀只能从独立可信来源恢复。遇重复、非法或歧义时冻结相关写入。验证升级中断、旧端拒绝新格式、回滚后数据可见性，禁止旧端覆盖新代。
5. **签收**。创建和改名覆盖 25/26/27/42/43/44 B、跨界多字节、同前缀与隔离恢复。记录数覆盖 55/56/57/64，另测首条和末条损坏、检查值正确但字段越界、每个提交点掉电、恢复后再次重挂。校验原 ID、父级、版本、原名、反查、已发布代及资源差。最后经真实 RPC、块设备和重启复验。此处未执行介质迁移或真机恢复。
