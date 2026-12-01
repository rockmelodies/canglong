# 苍龙 Canglong

可验证的代码审计与漏洞挖掘智能体。Go 实现。

规划器按安全域下发目标，执行器并行提出假设，验证器用语法树、污点、清理函数和入口可达性把假设收成发现。编排按轮次推进：第一轮跑高信号规则，后续轮次展开 ORM、模板等启发式规则；覆盖账本把汇点面和假设对账，没有检查过的类别不会被写成干净。高影响发现在人工签收前停住。模型如果接入，只补写修复叙述或复核意见，不能改裁决，也不能执行利用。

## 运行

在仓库根目录：

```powershell
go test ./...
go run ./cmd/cl audit --path testdata/vulnapp
go run ./cmd/cl serve
```

控制台默认监听 `http://127.0.0.1:8787`。界面沿用中后台的左侧导航、顶栏和标签栏，深色主题用于审计作战视图。

样例在 `testdata/vulnapp`。里面同时放了动态 SQL、常量预编译查询、不可达 SQL、命令执行、路径、出站请求、重定向、弱哈希、`math/rand`、关闭 TLS 校验、过宽权限和硬编码密钥，用来看验证器如何确认、降级和驳回。

常用参数：

```powershell
go run ./cmd/cl audit --path <目录> --budget 180 --rounds 3 --vulncheck=false
go run ./cmd/cl audit --path <目录> --triage          # 需要同时配置模型
go run ./cmd/cl serve --addr 127.0.0.1:8787 --data data
```

`--rounds` 控制编排轮次，默认 3，上限 8。第一轮只跑高信号规则；从第二轮起展开 ORM 原始查询、模板注入等启发式规则。某一轮没有新假设时提前收口，避免重复轮询。

`--triage` 打开模型复核。模型对已确认和待复核发现给出 `supports / questions / unknown` 与优先级，写进 `advisory` 字段；`status` 仍由验证器决定。也可以用 `CANGLONG_LLM_TRIAGE=1` 作为默认值。

`--gosec` 会把本机 gosec 的结果收成外部假设，验证器不会据此直接确认。`--vulncheck` 默认打开；未安装 `govulncheck` 时只保留 `go.mod` 清单，供应链覆盖账本会留下缺口。

可选的模型叙述：

```powershell
$env:CANGLONG_LLM_BASE_URL="https://example/v1"
$env:CANGLONG_LLM_API_KEY="..."
$env:CANGLONG_LLM_MODEL="..."
$env:CANGLONG_LLM_TRIAGE="1"   # 可选：默认打开模型复核
```

## 架构

1. **事实层**不依赖模型。标准库解析器提取调用、赋值、return、导入和结构标记，包内做污点不动点，并沿同包普通函数与方法传递参数和返回值污点。清理函数（数值解析、`filepath.Base`、HTML 转义等）会被记录，但只有覆盖对应汇点类别时才构成安全证明。
2. **汇点面**是覆盖账本的计数单位。每个可能接收动态数据的调用点按安全域和类别记账：`sql`、`orm`、`command`、`template`、`file`、`archive`、`http-client`、`redirect`、`server`、`hash`、`cipher`、`random`、`tls`、`secret`、`perm`、`module`。
3. **规划器**只决定要扫哪些域：注入、路径、网络、密码学、凭据、暴露面、供应链。目标有 `open / met / exhausted` 生命周期。
4. **执行器**每个域一个 goroutine，只产出假设。第一轮只跑高信号规则；后续轮次展开 ORM 原始查询、模板注入等启发式规则。
5. **假设账本**按 `规则 + 文件 + 行 + 汇点 + 函数 + 参数索引` 去重，记录来源、轮次和最终状态。某一轮没有新假设时提前收口。
6. **验证器**重放同一处调用。常量参数驳回；参数经过覆盖该规则的清理函数时驳回；污点且可达则确认；有动态参数但证明不了来源、或函数不可达，则降为待复核。启发式规则最多只能得到待复核。
7. **覆盖账本**把汇点面、假设和裁决对账。有汇点面却没有假设的类别记为 `uncovered`，目标只能标成 `exhausted`，不能标成 `met`。供应链在没有跑 `govulncheck` 时也会留下缺口。
8. **记忆**是目标、假设、裁决、发现、覆盖和审批组成的图。每个域只取自己的切片。
9. **预算**用 `context` 超时。到点保留检查点。
10. **审批门**拦下严重和高危的已确认发现。战役步骤只有证据复核、影响面、修复建议和签收。
11. **事件**写进任务快照，并在 `data/events/<id>.jsonl` 留一份。

精确率按 `确认 / (确认 + 驳回)` 计算。驳回表示数据流条件不成立，不进入发现列表。

## 与 ARTEX 的对应关系

参考 `F:\data\github\ARTEX` 后，本项目吸收了适合代码审计的编排机制，没有引入需要实际攻击面的部分。详细说明见 [docs/artex-integration.md](docs/artex-integration.md)。

已吸收：

- **多轮规划循环**：第一轮高信号规则，后续轮次启发式展开；无新假设时收口。
- **双账本**：假设账本记录尝试、来源和裁决状态；覆盖账本区分“没发现问题”和“没有检查”。
- **目标生命周期**：`open / met / exhausted`，没有覆盖证据不能标成干净。
- **发现指纹去重**：规则、文件、行、函数组合成稳定指纹，避免同一处重复登记。
- **停滞保护**：一轮没有新假设就停止，不重复轮询。
- **不可信数据边界**：模型复核时把源码和证据包在不可信标记里，输出只接受严格 JSON，含利用内容的文本整段丢弃。
- **模型只做建议**：复核意见写入 `advisory`，不改变 `status`。

没有吸收：真实利用、载荷生成、MITM 流量录制、浏览器接管、网络资产图、Ghidra、MCP 和外部扫描器编排。这些能力要么依赖实际攻击面，要么会突破本项目“不执行利用”的边界。ARTEX 的 capability ledger 以取得实际能力为前提，也不适用于纯代码审计。

## 边界

苍龙不生成载荷，不执行利用、命令、凭证提取或横向移动。这些动作在策略层直接拒绝。

当前事实层针对 Go。把目录指到其他语言时，不会编造发现。启发式规则（ORM、模板）只产生待复核假设，不能单独升级为确认。

覆盖账本只证明“这一轮检查了哪些汇点面”。它不等价于功能测试或运行时验证；缺口需要人工补测或换用更专门的工具。

## 目录

```text
cmd/cl                 命令行与控制台
internal/facts         程序事实、跨函数污点、清理函数、govulncheck、gosec
internal/rules         分轮假设生成
internal/verify        确定性裁决
internal/coverage      汇点面与假设的覆盖账本
internal/agents        多轮编排、并行执行、裁决、模型复核
internal/memory        目标记忆图
internal/redteam       受治理验证战役与策略门
internal/report        证据报告
internal/api           HTTP
internal/web           控制台
docs                   与 ARTEX 的对应关系和边界说明
testdata/vulnapp       可复现样例
```
