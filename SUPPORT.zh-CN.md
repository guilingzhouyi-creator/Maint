# 技术支持与社区交流指南

> [English](SUPPORT.md) · [简体中文](SUPPORT.zh-CN.md) · [贡献指南](CONTRIBUTING.zh-CN.md) · [安全策略](SECURITY.zh-CN.md)
>
> 最后验证：2026-12-29（`v5.3.1`）

请按问题类型选择下方对应渠道，以便维护者与社区更快定位并跟进：

| 场景类别 | 推荐渠道 | 建议附带信息 |
| :--- | :--- | :--- |
| **使用咨询、架构原理与性能调优** | **GitHub Discussions**（`Architecture & Win32 Q&A` / `Benchmarks & Ideas`） | `maint.exe --version`、脱敏后的 `capabilities` 摘要或 `policy.local.json` 片段 |
| **功能异常与 Win32 探针失败** | **GitHub Issues**（`bug_report_zh.yml` / `bug_report.yml`） | 复现命令、退出码、`MaintErrorEnvelope` JSON、Windows 版本与完整性级别（`Medium`/`High`） |
| **性能回退或体积膨胀告警** | **GitHub Issues**（`perf_regression_zh.yml` / `perf_regression.yml`） | `maint-dev.exe bench --sandbox-only` 相对 `benches/baseline.json`（112 项 Schema v4）的对比输出 |
| **新能力 / 新规则 / 适配器提案** | **GitHub Issues**（`feature_request_zh.yml` / `feature_request.yml`） | 目标 Crate、对 22 条规范约束 ID 的影响、中立默认设计及 Dry-Run/可逆保障 |
| **OS 区 / 治理内核 / PR 四轨道总规范** | **置顶 Issues**（[`#101` OS](https://github.com/guilingzhouyi-creator/Maint/issues/101) · [`#102` 治理](https://github.com/guilingzhouyi-creator/Maint/issues/102) · [`#107` PR](https://github.com/guilingzhouyi-creator/Maint/issues/107)） | 使用对应中英独立分区表单（`blank_issues_enabled: false`） |
| **权限越权、路径逃逸或安全漏洞** | **GitHub Security Advisories**（私密上报，切勿发公开 Issue） | 请遵循 [`SECURITY.zh-CN.md`](SECURITY.zh-CN.md) 规范提交 |

## 提问前建议先运行的自检命令

```powershell
# 1. 核验发行包 SLSA 溯源签名与本机生产完整性
gh attestation verify maint-v5.3.1-win64.zip -R guilingzhouyi-creator/Maint
.\maint.exe verify-prod --home <MAINT_HOME>

# 2. 导出脱敏只读诊断摘要
.\maint.exe --home <MAINT_HOME> capabilities --format jsonl
.\maint.exe --home <MAINT_HOME> daemon status
.\maint.exe --home <MAINT_HOME> companion status
.\maint.exe --home <MAINT_HOME> net-stacks status
.\maint.exe --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary
```

请勿在公开 Issue 或讨论区粘贴未脱敏令牌、私有代理口令或包含隐私的本地配置文件。
