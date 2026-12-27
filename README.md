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

控制台默认监听 `http://127.0.0.1:8787`。界面沿用中后台的左侧导航、顶栏和标签栏，深色主题用于审计作战视图。页面说明和截图见 [docs/console.md](docs/console.md)。

![总览](docs/images/dashboard.png)

样例在 `testdata/vulnapp`。里面同时放了动态 SQL、常量预编译查询、不可达 SQL、命令执行、路径、出站请求、重定向、弱哈希、`math/rand`、关闭 TLS 校验、过宽权限和硬编码密钥，用来看验证器如何确认、降级和驳回。C/C++ 与内核目标走原生结构扫描，不依赖 Go 语法树。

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

## AI 模型中心（M1.2）

控制台新增「AI 模型」页（管理员与审计员可读，管理员可写）：

- **多供应商**：OpenAI 兼容接口、Anthropic、Ollama。Base URL、模型、代理、超时、成本都可配置。
- **角色路由**：`fast` 用于假设反证，`reasoning` 用于复核与修复叙述，`embedding` 预留给知识库检索。未绑定角色时自动使用第一个启用的供应商。
- **连通性测试**：请求一次最小对话，返回延迟、状态和错误原因，并写回供应商健康状态。
- **Token / 成本账本**：每次模型调用记录角色、供应商、模型、输入/输出 Token、延迟和成本（微单位）。
- **密钥安全**：API Key 使用 AES-256-GCM 加密落库，AAD 绑定 `llm_providers.api_key`；接口只返回 `sk-****1234` 形式的掩码。主密钥来自 `CANGLONG_MASTER_KEY`，否则首次启动生成 `data/keys/master.key`（0600）。
- **网络策略**：远程供应商必须使用 HTTPS；默认拦截环回、内网、链路本地和 CGNAT 地址。Ollama 自动允许本机，其他本机/内网模型需要显式勾选“允许内网/本机地址”。出站连接在拨号时重新解析并校验 IP，避免 DNS rebinding。

控制面配置保存在 `data/control/control.json`，使用原子写入和 0600 权限。存储接口已抽象为 `control.Store`；当前会话无法执行 Go 工具链生成依赖校验，因此先用纯标准库文件实现，SQLite/PostgreSQL 适配器可在下一阶段替换而不改 API。

## 执行总线与 MCP 节点（M1.3）

控制台新增「执行节点」页：

- **统一 Worker 总线**：本地确定性引擎（`facts.sniff`、`facts.extract`）、受控 Docker 沙箱（`audit.run`，需 `CANGLONG_SANDBOX_IMAGE`）、MCP/Hermes 节点。`GET /api/bus/workers` 返回健康、能力标签和工具列表。
- **MCP 传输**：本地 `stdio`、`stdio-over-SSH`（本机 OpenSSH 客户端）、`SSE`、`Streamable HTTP`。
- **工具发现与白名单**：`initialize` + `tools/list` 自动发现，描述截断到 512 字；只有加入白名单的 `tools/call` 才会被转发。
- **健康心跳**：服务启动后每分钟探测启用的节点；`POST /api/mcp/servers/{id}/test` 返回延迟、状态和错误原因。
- **安全边界**：stdio 命令必须命中 `CANGLONG_MCP_COMMANDS`（默认 `npx,uvx,node,python,python3,bun,deno,canglong-mcp`）；不使用 shell，环境变量只保留路径/语言相关项。SSH 远程参数拒绝空白和 shell 元字符；私钥写入 0600 临时文件并用后删除。HTTP 节点受 URL 白名单和内网拦截约束，Token/私钥均 AES-256-GCM 加密，接口只返回掩码。
- **沙箱**：`CANGLONG_SANDBOX_IMAGE=<镜像>` 才会注册 Tier 1 Worker；容器固定 `--network none --read-only --memory 512m --pids-limit 128`，只执行固定 `audit --path /src`。

新增 API：

```text
GET/POST         /api/mcp/servers
GET/PATCH/DELETE /api/mcp/servers/{id}
POST             /api/mcp/servers/{id}/test
POST             /api/mcp/servers/{id}/discover
GET/PUT          /api/mcp/servers/{id}/tools
GET              /api/mcp/servers/{id}/health
GET              /api/bus/workers
```

权限：`mcp:read`（管理员、审计员）、`mcp:write`（管理员）。

## 新建审计向导与工作区（M2）

「新建审计」升级为 3 步向导：

1. **目标来源**：本地目录、Git 仓库（https/ssh、分支/Tag/Commit、可选基线 Diff、Token/SSH 私钥）、源码包上传（`.zip` / `.tar` / `.tar.gz` / `.tgz`）。
2. **范围与维度**：预检语言、构建文件、框架；交互式目录树勾选；漏洞大类 / CWE / 战术卡包；自定义 glob 忽略规则。Go、C/C++、Android / iOS，以及 Java / Python / PHP / JS 都可直接审计。空目录会在预检阶段明确阻断。
3. **模式与资源**：快速初筛（Tier 0）、深度代码审计（多轮 + 知识库）、混合深度挖掘（绑定 MCP / Hermes 节点）；预算、轮次、模型供应商、MCP 节点。

安全边界：

- Git 只允许 `https://` / `ssh://`；默认拦截环回、内网、链路本地和 CGNAT，仅管理员可显式放行内网。
- 浅克隆 + `core.hooksPath=` 禁用 hooks；Token 通过 Git 配置环境注入，不进入 URL 或日志；SSH 私钥写入 0600 临时文件并用后删除；克隆超时 15 分钟、配额 2 GB。
- 上传包拒绝路径穿越、绝对路径、符号链接、条目数/解压体积超限。
- 工作区目录隔离在 `data/workspaces/<id>`；本地目录只登记不复制，删除工作区不会删除本地目标。

新增 API：

```text
GET              /api/workspaces
POST             /api/workspaces/local
POST             /api/workspaces/git
POST             /api/workspaces/upload
GET/DELETE       /api/workspaces/{id}
GET              /api/workspaces/{id}/tree
GET              /api/workspaces/{id}/events   # SSE 进度
```

创建审计时新增 `workspace_id`、`paths`、`ignore`、`domains`、`cwes`、`tactical_packs`、`mode`、`mcp_server_ids` 字段。未选择路径时默认审计整个工作区；Git 基线下自动使用变更文件。

## 降噪、多语言与知识库（M3）

- **Go 引擎降噪**：包级/函数内常量折叠；`strconv.Itoa` / `FormatInt` / `FormatUint` / `FormatFloat` / `FormatBool` 视为安全整型转换；纯常量或全部数值转换的汇点直接驳回。确认级污点若没有 HTTP / RPC / CLI / Env 入口，严重度最高降为中危。
- **推导源类型**：事实层记录污点来源（http、cli、env、file、rpc、message），本包与本模块跨包的返回值与参数继续传播；验证器把来源写入裁决，前端可见。
- **Go 规则扩展**：XSS、缺失鉴权、gob/YAML 反序列化、Cookie 属性、CORS `*`、日志凭据泄露。启发式结果最多待复核。
- **C/C++ 与操作系统内核**：原生扫描用户态无界拷贝、命令执行和格式化字符串，以及 Linux `copy_from_user` / ioctl、Windows `METHOD_NEITHER`、XNU/BSD `copyin`、释放后使用和双重释放。验证器会重读源码行；高信号结构模式可以确认，其余保留为待复核。
- **Android / iOS**：原生扫描 `AndroidManifest.xml`、`Info.plist`、entitlements，以及 Java / Kotlin / Swift / Objective-C 中的导出组件、备份与调试开关、明文传输、WebView 桥接、世界可读写存储、Keychain 属性和 ATS 任意加载。不依赖 semgrep。
- **Java / Python / PHP / JS**：原生扫描命令执行、动态 SQL、pickle / yaml.load / unserialize / ObjectInputStream、eval 与 PHP 动态包含。高信号结构模式可以确认，拼接类问题保留为待复核。
- **Semgrep 多语言 Tier 0**：自动检测本机 `semgrep`，使用内嵌的 Java / Kotlin / Python / PHP / JS / C / Swift / 通用规则。Semgrep 结果永远只是待复核，不升级为确认。
- **模型语义反证**：待复核假设可交给 `fast` 模型复证；模型只能把假设标记为 `refuted` 并给出原因，不能升级为确认。输入包含规则、CWE、证据、补充上下文和裁决轨迹。
- **战术卡知识库**：`internal/kb` 加载内嵌 YAML 与 `data/kb/*.yaml`，字段包括适用语言/框架、漏洞域、CWE、指纹、攻击模式、`falsify_checks`、`oracle_criteria` 和修复方向。创建审计时按工作区语言/框架和所选漏洞域/CWE 自动匹配，最多注入 12 张，写入任务结果和报告。
- **审批门拆分**：高影响发现生成 `结论签收`（signoff）；混合模式绑定 MCP 节点时额外生成 `执行放行`（execution）。审批详情包含任务、位置、代码/证据上下文和动作预览。人工驳回会把该规则沉淀为进化库反模式。

新增 API：

```text
GET      /api/kb/cards
POST     /api/kb/cards
DELETE   /api/kb/cards/{id}
GET      /api/kb/match?languages=&frameworks=&domains=&cwes=
```

权限：`kb:read`（全部登录角色）、`kb:write`（管理员）。Java / Python / PHP / JS 现在走原生扫描，不再依赖 semgrep 才能开始审计。

## 报告中心与多格式导出（M4）

- **结构化报告**：`internal/report` 用 `Build(res)` 从任务快照生成统一报告结构，包括安全评分（0–100，越低越差）、等级（A–E）、风险分布、优先修复 Top5、逐条发现的 CVSS 3.1 与 EPSS 估计、源码上下文（命中行 ±5 行）、污点路径与修复补丁建议。
- **EPSS 估计**：`internal/report` 为每条发现给出现场利用概率（0–1）与分位，基础概率按严重度、按 CWE 常见野外利用程度做乘性调整，`Source` 标记为 `canglong-estimate` 以区别于官方 FIRST.org 数据。
- **复现与检测材料**：`internal/poc` 从确认发现确定性生成复现步骤、pocsuite3 / nuclei 复现脚本、验证抓包（pcap）方案与 Suricata 检测规则，随任务快照写入 `Finding.PoC` / `Finding.Reproduction`，并渲染进 HTML / Markdown / JSON 与发现抽屉。只生成证据，不执行利用；引擎选择（auto / pocsuite3 / nuclei / none）与验证目标来自任务选项，auto 依据本机可用工具决定。
- **安全评分**：按 `严重×25 + 高危×12 + 中危×5 + 低危×1` 累加确认与待复核发现，封顶 100 后取 `100 - 总分`。任务列表与报告中心直接展示评分和等级。
- **源码上下文**：读取目标目录下相对路径时用 `filepath.Rel` 做路径穿越防护，越界路径直接返回空上下文。
- **多格式导出**：HTML（`html/template` 内嵌模板，自动转义）、SARIF 2.1.0、JSON、Markdown、PDF（本机 Edge / Chrome 无头打印，可用 `CANGLONG_CHROME` 覆盖二进制路径）。
- **报告中心页**：按评分/等级一览全部任务，支持逐任务查看与导出菜单。

新增 API：

```text
GET   /api/reports                                   # 报告中心索引（含评分/等级）
GET   /api/engagements/{id}/report/export?format=    # html|json|sarif|md|pdf
```

权限：`report:read`（全部登录角色）。PDF 需要本机可用的 Edge 或 Chrome。

## 商用前端与实时交互（M5）

- **设计系统**：统一令牌层（间距/圆角/字体/缓动）、焦点环、滚动条、幽灵按钮悬停态，深浅主题共用同一套色阶变量。
- **总览图表**：严重度分布横条图 + 裁决构成环形图，纯内嵌 SVG，零外部依赖；严重度沿用状态色，标签与数值直接标注，不依赖颜色单独传达。
- **SSE 事件时间线**：`GET /api/engagements/{id}/events` 用 `text/event-stream` 推送运行中任务的事件与状态，前端实时追加到时间线并在终态自动关闭；运行中不再轮询整页。
- **发现抽屉**：`GET /api/engagements/{id}/findings/{findingID}` 返回单条发现的结构化报告（CVSS、EPSS、污点路径、源码上下文、补丁建议、复现过程、复现 PoC、验证抓包、Suricata 规则、模型复核），点「详情」滑出侧边抽屉，与导出报告同源。
- **进化流水线**：阶段计数管线（原始轨迹→草稿→靶场→待审阅→已合入→已硬化→已淘汰）+ 候选统计。
- **响应式**：≤800px 侧栏改为抽屉式（汉堡切换 `nav-open`），表格横向滚动，图表单列堆叠。

新增 API：

```text
GET   /api/engagements/{id}/events            # SSE 事件时间线
GET   /api/engagements/{id}/findings/{fid}    # 单条发现的结构化报告
```

## 全链路能力分类（能力矩阵）

面向「单点突破到全链路攻防」的赛题形态，把每个攻防方向抽象成统一总线上的能力域：

- **能力目录**：`internal/cap` 定义 `whitebox`（白盒）、`web-blackbox`（Web 黑盒）、`rev`（二进制逆向）、`pwn`（PWN）、`social`（仿真社工）、`agent-vuln`（Agent 产品漏洞）。worker 用 `cap:<id>` 标签宣告自己提供某能力，`cap.Availability` 一解析出「能力 → 提供者」矩阵。
- **Web 黑盒 worker**：`internal/bus/blackbox` 包装本机 nuclei，暴露 `probe.nuclei` / `probe.tech`，只对操作者授权的 http(s) 目标做模板探测，结果作为待复核外部假设。
- **二进制逆向事实层**：`internal/binfact` 用 `debug/elf` / `debug/pe` 静态解析保护位（NX/PIE/RELRO/Canary/Fortify）、导入、符号、危险函数与关注字符串，纯确定性、不执行目标；`internal/bus/reverser` 暴露 `bin.facts` / `bin.checksec`。
- **PWN 利用规划**：`internal/pwn` 依据保护位确定性选择策略（NX 关闭→`ret2shellcode`；NX 开且无 canary→`ret2libc`；NX 与 canary 都开→`rop-with-canary-leak`）并生成 pwntools 模板；`internal/bus/pwn` 暴露 `pwn.plan`。它只做规划，不执行利用，真实运行必须经执行放行后在受控沙箱进行。
- **Agent 产品漏洞检测**：`internal/agentvuln` 用规则引擎对系统提示与工具定义做确定性审计，覆盖 Prompt 注入（含中英文越狱 / 提示窃取 / 角色越权）、工具滥用、MCP 越权；`internal/bus/agentvuln` 暴露 `agent.audit`。
- **执行门槛**：`execution 放行` 与 `campaign:run` 权限继续作为 PWN/社工等执行类能力的闸门，黑盒探测也走 `campaign:run`。
- 审计创建新增 `capabilities` 字段（`Options.Capabilities`），向导第三步可选能力方向并持久化。

新增 API 与目录：

```text
GET   /api/capabilities              # 能力目录 + 提供者矩阵
POST  /api/capabilities/{id}/probe   # 运行能力探测（web-blackbox / rev / pwn / agent-vuln）

internal/cap             能力分类与 worker 提供者矩阵
internal/bus/blackbox    Web 黑盒探测 worker（nuclei）
internal/binfact         二进制逆向事实层（ELF/PE）
internal/bus/reverser    逆向事实层 worker
internal/pwn             PWN 利用规划 + pwntools 模板
internal/bus/pwn         PWN 规划 worker
internal/agentvuln       Agent 产品漏洞检测规则
internal/bus/agentvuln   Agent 漏洞检测 worker
```

## 架构

![架构](docs/images/architecture.png)

1. **事实层**不依赖模型。标准库解析器提取调用、赋值、return、导入和结构标记，包内做污点不动点，并沿本包与本模块跨包函数传递参数和返回值污点。清理函数（数值解析、`filepath.Base`、HTML 转义等）会被记录，但只有覆盖对应汇点类别时才构成安全证明。C/C++ 走独立的原生扫描，不假装成 Go 语法树。
2. **汇点面**是覆盖账本的计数单位。每个可能接收动态数据的调用点按安全域和类别记账：`sql`、`orm`、`command`、`template`、`xss`、`deserialization`、`file`、`archive`、`http-client`、`redirect`、`server`、`cors`、`hash`、`cipher`、`random`、`tls`、`secret`、`log-leak`、`perm`、`auth`、`cookie`、`module`，以及内核的 `copy-user`、`alloc`、`ioctl`、`lifetime`。
3. **规划器**只决定要扫哪些域：注入、路径、网络、密码学、凭据、暴露面、供应链，以及用户态 C 与操作系统内核。目标有 `open / met / exhausted` 生命周期。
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

Go 目标走语法树、污点和可达性验证。C/C++、内核、Android / iOS，以及 Java / Python / PHP / JS 目标走原生结构扫描，验证器重读源码行。semgrep 仍可作为补充，但其结果只保留为待复核。启发式规则（ORM、模板、ioctl 权限缺口、释放后使用、WebView 桥接、动态 SQL 拼接）不能单独升级为确认。

覆盖账本只证明“这一轮检查了哪些汇点面”。它不等价于功能测试或运行时验证；缺口需要人工补测或换用更专门的工具。

## 进化

完成的审计会把确认规则和驳回规则收成候选卡片，写到 `data/evolution/library.json`。卡片先去掉地址和凭据，再在固定夹具上检查召回和误报。通过的候选停在待审阅，管理员合入后才进入知识库。同一张高信号卡片被反复命中后，会生成一份尚未注册的 Go 检查器源码，不会自动加载。

进化不能改策略门，也不能保存利用步骤、载荷或隐蔽探测。说明见 [docs/evolution.md](docs/evolution.md)。

## 目录

```text
cmd/cl                 命令行与控制台
internal/config        数据目录、控制面路径、主密钥解析
internal/control       控制面存储接口与原子文件实现
internal/secret        AES-256-GCM 密封与密钥掩码
internal/policy        出站 URL 与拨号地址策略
internal/llm           多供应商客户端、角色路由、连通测试、用量账本
internal/bus           统一 Worker 总线、本地引擎、受控沙箱
internal/mcp           MCP JSON-RPC、stdio/SSH/SSE/HTTP 传输、发现与白名单
internal/workspace     本地/Git/上传工作区、预检、安全解压、SSE 进度
internal/kb            结构化战术卡加载、匹配与持久化
internal/semgrep       Semgrep CLI 驱动与内嵌多语言规则
internal/facts         程序事实、跨函数污点、C/内核扫描、清理函数、govulncheck、gosec
internal/rules         分轮假设生成
internal/verify        确定性裁决
internal/coverage      汇点面与假设的覆盖账本
internal/agents        多轮编排、并行执行、裁决、模型复核
internal/memory        目标记忆图
internal/redteam       受治理验证战役与策略门
internal/evolution     脱敏、靶场门禁、人工合入和检查器硬化
internal/report        证据报告
internal/api           HTTP
internal/web           控制台
docs                   控制台截图、与 ARTEX 的对应关系和边界说明
testdata/vulnapp       可复现样例
```
