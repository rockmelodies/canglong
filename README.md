# 苍龙 Canglong

可验证的代码审计与漏洞挖掘智能体。Go 实现。

规划器按安全域下发目标，执行器并行提出假设，验证器用语法树、污点和入口可达性把假设收成发现。高影响发现在人工签收前停住。模型如果接入，只补写修复叙述，不能改裁决，也不能执行利用。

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
go run ./cmd/cl audit --path <目录> --budget 180 --vulncheck=false
go run ./cmd/cl serve --addr 127.0.0.1:8787 --data data
```

`--gosec` 会把本机 gosec 的结果收成外部假设，验证器不会据此直接确认。`--vulncheck` 默认打开；未安装 `govulncheck` 时只保留 `go.mod` 清单。

可选的模型叙述：

```powershell
$env:CANGLONG_LLM_BASE_URL="https://example/v1"
$env:CANGLONG_LLM_API_KEY="..."
$env:CANGLONG_LLM_MODEL="..."
```

## 架构

1. **事实层**不依赖模型。标准库解析器提取调用、赋值和导入，包内做污点不动点，再从 `main`、`init` 和 HTTP 处理函数做可达性。
2. **规划器**只决定要扫哪些域：注入、路径、网络、密码学、凭据、暴露面、供应链。
3. **执行器**每个域一个 goroutine，只产出假设。
4. **验证器**重放同一处调用。常量参数驳回；污点且可达则确认；有动态参数但证明不了来源，或函数不可达，则降为待复核。
5. **记忆**是目标、假设、裁决、发现、审批组成的图。每个域只取自己的切片。
6. **预算**用 `context` 超时。到点保留检查点。
7. **审批门**拦下严重和高危的已确认发现。战役步骤只有证据复核、影响面、修复建议和签收。
8. **事件**写进任务快照，并在 `data/events/<id>.jsonl` 留一份。

精确率按 `确认 / (确认 + 驳回)` 计算。驳回表示数据流条件不成立，不进入发现列表。

## 边界

苍龙不生成载荷，不执行利用、命令、凭证提取或横向移动。这些动作在策略层直接拒绝。

当前事实层针对 Go。把目录指到其他语言时，不会编造发现。

## 目录

```text
cmd/cl                 命令行与控制台
internal/facts         程序事实、govulncheck、gosec
internal/rules         假设
internal/verify        确定性裁决
internal/agents        规划、并行执行、裁决
internal/memory        目标记忆图
internal/redteam       受治理验证战役与策略门
internal/report        证据报告
internal/api           HTTP
internal/web           控制台
testdata/vulnapp       可复现样例
```
