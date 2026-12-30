# 外部贡献审查、Harm-First 前置停审、署名与分级机制

> [English](contributors.md) · [简体中文](contributors.zh-CN.md) · [文档中心](README.zh-CN.md) · [贡献指南](../CONTRIBUTING.zh-CN.md) · [子系统索引](subsystems/README.zh-CN.md) · [复盘台账](lessons.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）

`Maint` 欢迎符合 [`LICENSE`](../LICENSE)（`MITNC-1.0`）条款的外部贡献。由于本仓同时承担双权限 Windows 维护内核与 AI Agent 控制平面职责，且由人类与 Agent 协同审查，所有 PR 在本地执行或深度审查前均须通过 **Harm-First 前置静态筛查**。

---

## 1. Harm-First 停审红线（`HARM001`–`HARM006`）

在真实工作站运行任何外部 PR 分支之前，先执行只读差分扫描（`maint-dev review --base origin/main --harm-first`）。命中任一 `stop` 规则即暂停执行并标注 `harm-stop`，等待维护者人工确认后放行：

| 规则 | 级别 | 触发条件 | 停审原因 |
| :--- | :--- | :--- | :--- |
| `HARM001` | `stop` | 修改 `.github/`、`.githooks/`、`.ast-grep/`、`CODEOWNERS`、`deny.toml`、`release.yml` 或 `maint-dev` 门禁定义 | CI、签名与防篡改边界必须经可信维护者复核 |
| `HARM002` | `stop` | 新增非 loopback 外部 URL、上传、遥测接收端或出站网络请求 | 防止数据外传或硬编码第三方端点 |
| `HARM003` | `stop` | 新增凭证/Token/Cookie 读取、注册表持久化或超出 `PathPrefixTrie` 白名单的路径操作 | 保护宿主敏感凭据与双权限边界 |
| `HARM004` | `stop` | 在 `Cargo.toml` / `Cargo.lock` 中新增或变更外部依赖、`[patch]` / `[replace]` 或构建安装脚本 | 供应链扩张必须显式论证与审计 |
| `HARM005` | `stop` | 引入二进制文件、大段编码载荷或运行时拼接执行命令 | 防止不透明或混淆载荷执行 |
| `HARM006` | `stop` | 在无头核心/守护 crate 中引入 GUI、WebView、图表或 SVG 渲染依赖 | 守住 `Maint` 严格无头内核架构 |

---

## 2. 免深度审查直接关闭场景

出现以下情况时可直接附简短事实说明关闭（不运行 PR 代码）：

- 在未对齐 RFC / Issue 的前提下推翻已裁定架构边界（如向 `maint-core` / `maint-observe` 引入 UI 渲染）；
- 在无新证据回应原拒绝理由的情况下重复提交已关闭方案；
- 秒级批量生成的机器灌水或低价值重复 PR。

---

## 3. 贡献者署名（`Co-authored-by`）

仅在正文或标题里口头致谢**不会**计入 GitHub 贡献图。凡引用、改写或基于他人补丁、夹具或根因分析完成修复：

- Fork PR 直接 squash 合入保留原作者归属，或显式添加 Git Trailer：
  `Co-authored-by: <login> <id+login@users.noreply.github.com>`
  （无公开邮箱时用 `gh api users/<login> --jq .id` 获取 `<id>`）。
- 仅提供缺陷现象的报告者在 PR 正文以 `#<issue>, @<login>` 提及，不加 `Co-authored-by`。
- 合入前由 `maint-dev git merge-pr` 自动校验 Trailer 邮箱格式。

---

## 4. 审查深度分级

| 等级 | 适用范围 | 审查要求 |
| :--- | :--- | :--- |
| `Standard` | 边界清晰且无 `harm-stop` 信号的 PR | 跑通自动门禁、核对 Diff 与 Red→Green 测试证据，使用 `--match-head-commit` 合入 |
| `Extra Care` | 首次 Fork PR、命中 `security-boundary` / `unsafe-review` / `gate-touched` 或既往出现低质量 PR | 逐行审查描述之外的全部变更、排查兄弟路径、在隔离沙箱基于最新 `main` 复验 |
| `Blocked` | 反复隐藏越界改动、伪造验证结果或持续违背仓库红线 | Agent **仅整理客观证据提案**（PR 号、日期、规则 ID），由维护者最终决定 |

- 外部 PR 自动化注释通过只读 `workflow_run` 消费纯 JSON artifact，**绝不** checkout 或执行 Fork PR 代码。
- 四轨道分区路由、中英分表表单、stale `harm-stop` 提示及 SHA 锁定回执合入详见 [`commit-and-release-standard.zh-CN.md`](commit-and-release-standard.zh-CN.md) 与置顶规范 [Issue #107](https://github.com/guilingzhouyi-creator/Maint/issues/107)。
