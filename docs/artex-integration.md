# 与 ARTEX 的对应关系

本文记录苍龙在增强漏洞挖掘和 AI 编排时，从 `F:\data\github\ARTEX` 借鉴了什么、如何落地，以及哪些能力没有集成。

ARTEX 是 LLM 驱动的自主渗透测试平台，核心是双图（资产图 + 探索图）、规划器/执行器闭环、真实工具执行和流量证据。苍龙是面向 Go 源码的静态审计工具，核心是确定性事实、假设和验证。两者共享“尝试要可回放、结论要有证据”的工程思路，但边界不同。

## 1. 能力映射

| ARTEX 能力 | 苍龙里的落地 | 代码位置 |
| --- | --- | --- |
| 规划器多轮循环 | 第一轮跑高信号规则，后续轮次展开启发式规则；无新假设时提前收口 | `internal/agents/run.go` |
| 目标生命周期与覆盖率 | 目标 `open / met / exhausted`；汇点面与假设对账 | `internal/agents/run.go`、`internal/coverage` |
| 假设账本 | 假设按规则、文件、行、汇点、函数、参数索引去重，记录来源和轮次 | `internal/agents/run.go`、`internal/model` |
| 探索图 | 目标是节点，假设、裁决、发现、覆盖、审批是边连接的图 | `internal/memory`、`internal/agents/run.go` |
| 发现去重 | 规则 + 文件 + 行 + 函数组成稳定指纹 | `internal/agents/run.go` |
| 防重复轮询 | 一轮没有新假设就停止，避免在相同方向空转 | `internal/agents/run.go` |
| 覆盖账本 | 每类汇点面统计 `surfaces / hypotheses / confirmed / likely / rejected / uncovered` | `internal/coverage` |
| 发现质量门 | 启发式规则和外部工具最多得到待复核；确认必须来自确定性复核 | `internal/verify` |
| 不可信输出边界 | 模型复核时把源码和证据包在 `<untrusted_code>` 中，只接受严格 JSON | `internal/reason/review.go` |
| 预算控制 | 整个任务用 `context` 超时；到点返回检查点 | `internal/agents/run.go` |
| 人工审批门 | 严重和高危确认发现先停住，签收只记录裁决 | `internal/redteam`、`internal/api` |
| 外部扫描结果当假设 | govulncheck 可升级为供应链发现，gosec 只保留为待复核 | `internal/facts/external.go`、`internal/agents/run.go` |

## 2. 具体改动

### 2.1 事实层

- 新增请求输入源：`PathValue`、`URL.Path`、`RawQuery`、`mux.Vars`、`chi.URLParam`、表单、Header、Cookie、Body 解码等。
- 新增 return 污点摘要：同包普通函数和方法可以把参数污点带到返回值；调用方的赋值目标继承返回值污点。
- 新增清理函数识别：`strconv` 数值解析、`filepath.Base`、`html.EscapeString`、`regexp.QuoteMeta`。清理是有类别的，跨类别不构成安全证明。
- 新增汇点类别和覆盖账本面的记录。常量汇点不进入覆盖面，结构型风险（监听、弱加密、TLS 关闭校验）始终记账。
- 硬编码凭据证据改为掩码，报告不再二次泄露密钥值。

### 2.2 规则层

- 高信号规则：SQL 注入、命令执行、文件路径、压缩条目、SSRF、开放重定向、弱哈希/弱加密、弱随机数、TLS 关闭校验、硬编码凭据、过宽权限、服务超时。
- 启发式规则：ORM `Raw/Where` 原始查询、`text/template` 模板注入、`syscall.Exec`、`net.Dial` 出站地址。
- 每条规则映射到一个覆盖类别，规则与账本使用同一套类别名。

### 2.3 验证层

- 常量参数直接驳回。
- 动态参数经过覆盖该规则的清理函数时驳回，并在裁决轨迹里写明清理函数。
- 污点且可达确认；污点但不可达待复核；动态但无来源证明待复核。
- 启发式规则永远不能确认，只能待复核。
- 裁决增加 `confidence` 和 `sanitized` 字段，便于前端和报告区分证据强度。

### 2.4 编排层

- 轮次上限默认 3，可配置 1 到 8。
- 每轮只处理仍有缺口的目标，执行器并行生成假设。
- 每轮结束重新计算覆盖账本，更新目标状态。
- 轮次、缺口、目标状态都写入事件和结果快照，可回放。
- 最终仍有缺口的目标标成 `exhausted`，不会显示成完成。

### 2.5 模型使用

- 修复叙述：只对已确认发现生成，最多 6 条。
- 复核意见：可选，最多 8 条，写入 `advisory`，字段为 `verdict / priority / rationale`。
- 模型输出中出现 `exploit`、`payload`、`poc`、`reverse shell` 等词时整段丢弃。
- 模型不能修改 `status`、`reachable`、`severity` 或覆盖账本。

## 3. 没有集成的部分

| ARTEX 能力 | 不集成的原因 |
| --- | --- |
| 真实利用与载荷生成 | 苍龙的策略层明确拒绝；代码审计不需要执行利用 |
| MITM 录制代理、浏览器扩展 | 面向运行中的 HTTP 目标，苍龙扫描的是静态源码 |
| 共享浏览器、验证码/2FA 接管 | 需要真实交互目标，超出静态审计边界 |
| 资产图与网络资产同步 | 苍龙的对象是文件、函数和调用点，不是域名/IP/服务 |
| Ghidra 二进制分析 | 当前事实层只处理 Go 源码；二进制需要另一套事实提取器 |
| MCP 与远程工具 | 会增加外部副作用面；当前只调用本机 govulncheck/gosec |
| capability ledger | ARTEX 用它记录已取得的目标能力；苍龙不取得能力，只证明代码路径 |
| LLM 自主执行工具 | 苍龙保留确定性裁决，模型只做叙述和复核 |

## 4. 使用建议

- 需要覆盖 ORM 或模板项目时，至少保留两轮编排；只跑一轮会跳过启发式规则，覆盖账本会如实留下缺口。
- 没有安装 govulncheck 时，供应链目标会显示 `exhausted`。这是有意的：`go.mod` 清单本身不等于依赖漏洞复核。
- `uncovered` 大于 0 表示有汇点面没有生成假设。先看覆盖账本的类别，再决定是否补充规则或人工审计。
- 模型复核是建议，不是裁决。关闭 `--triage` 不影响任何发现的状态。
