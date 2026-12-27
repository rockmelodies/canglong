package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/canglong/canglong/internal/agents"
	"github.com/canglong/canglong/internal/api"
	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/bus"
	"github.com/canglong/canglong/internal/config"
	"github.com/canglong/canglong/internal/control"
	"github.com/canglong/canglong/internal/evolution"
	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/kb"
	"github.com/canglong/canglong/internal/llm"
	"github.com/canglong/canglong/internal/mcp"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/reason"
	"github.com/canglong/canglong/internal/secret"
	"github.com/canglong/canglong/internal/store"
	"github.com/canglong/canglong/internal/version"
	"github.com/canglong/canglong/internal/workspace"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		os.Exit(cmdServe(os.Args[2:]))
	case "audit":
		os.Exit(cmdAudit(os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("%s %s\n%s\n", version.Product, version.Version, version.Tagline)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s
%s

用法:
  cl serve  [--addr 127.0.0.1:8787] [--data data]
  cl audit  --path <目录或文件> [--name 名称] [--budget 180] [--rounds 3] [--tests] [--gosec] [--vulncheck=false] [--triage] [--data data]
  cl version

模型说明是可选的。设置 CANGLONG_LLM_BASE_URL、CANGLONG_LLM_API_KEY、CANGLONG_LLM_MODEL 后，
只会为已确认发现补一段修复叙述，不会改变裁决，也不会执行利用。
`, version.Product, version.Version, version.Tagline)
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8787", "监听地址")
	data := fs.String("data", "data", "数据目录")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	users, err := auth.Open(filepath.Join(*data, "auth.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	created, password, err := users.Bootstrap(os.Getenv("CANGLONG_ADMIN_PASSWORD"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if created && password != "" {
		fmt.Printf("已创建管理员 admin，初始口令：%s\n", password)
		_ = os.WriteFile(filepath.Join(*data, "initial-admin.txt"), []byte(password+"\n"), 0o600)
	}
	fallback, modelName := reasonerFromEnv()
	triage := os.Getenv("CANGLONG_LLM_TRIAGE") == "1"
	ctrl, vault, reg, meter, err := openControlPlane(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	router := reason.NewRouter(reg, meter, fallback)
	registry := bus.NewRegistry()
	registry.Register(bus.NewLocalWorker())
	registry.Register(bus.NewBlackboxWorker())
	registry.Register(bus.NewReverseWorker())
	registry.Register(bus.NewPwnWorker())
	registry.Register(bus.NewAgentVulnWorker())
	if image := os.Getenv("CANGLONG_SANDBOX_IMAGE"); image != "" {
		registry.Register(bus.NewSandboxWorker(image))
	}
	mcpManager := mcp.NewManager(ctrl, vault)
	workspaceManager, err := workspace.Open(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	kbLibrary, err := kb.Open(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	healthCtx, healthCancel := context.WithCancel(context.Background())
	defer func() {
		healthCancel()
		mcpManager.Close()
	}()
	mcpManager.StartHealthLoop(healthCtx, time.Minute)
	srv := api.New(st, users, router, modelName, api.SamplePath(), triage)
	srv.SetLLM(reg, meter)
	srv.SetMCP(mcpManager, registry)
	srv.SetWorkspace(workspaceManager)
	srv.SetKB(kbLibrary)
	if evo, err := evolution.Open(filepath.Join(*data, "evolution", "library.json")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	} else {
		srv.SetEvolution(evo)
	}
	fmt.Printf("%s %s 正在监听 http://%s\n", version.Product, version.Version, *addr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Listen(ctx, *addr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func cmdAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	path := fs.String("path", "", "目标路径")
	name := fs.String("name", "", "任务名称")
	budget := fs.Int("budget", 180, "预算秒数")
	rounds := fs.Int("rounds", 3, "编排轮次上限")
	tests := fs.Bool("tests", false, "包含 _test.go")
	gosec := fs.Bool("gosec", false, "把 gosec 结果作为外部假设")
	vuln := fs.Bool("vulncheck", true, "运行 govulncheck")
	triage := fs.Bool("triage", os.Getenv("CANGLONG_LLM_TRIAGE") == "1", "模型复核对（只给意见，不改裁决）")
	data := fs.String("data", "data", "数据目录")
	asJSON := fs.Bool("json", false, "输出完整 JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "请通过 --path 指定目标")
		return 2
	}
	st, err := store.Open(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fallback, _ := reasonerFromEnv()
	_, _, reg, meter, err := openControlPlane(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	router := reason.NewRouter(reg, meter, fallback)
	var modelReasoner reason.Reasoner = router
	if fallback == nil && !reg.Configured(context.Background()) {
		modelReasoner = nil
	}
	res, err := agents.Run(context.Background(), agents.Request{
		Name: *name, Target: *path, Budget: time.Duration(*budget) * time.Second,
		MaxRounds: *rounds, IncludeTests: *tests, EnableGosec: *gosec, EnableVulncheck: *vuln,
		EnableTriage: *triage, Languages: sniffLanguages(*path), Reasoner: modelReasoner,
	}, func(snap *model.Result) {
		fmt.Fprintf(os.Stderr, "\r阶段 %-12s", snap.Engagement.Stage)
	})
	fmt.Fprintln(os.Stderr)
	if res != nil {
		st.Save(res)
		if res.Engagement.Status == "completed" {
			if evo, evoErr := evolution.Open(filepath.Join(*data, "evolution", "library.json")); evoErr == nil {
				if _, ierr := evo.Ingest(res); ierr != nil {
					fmt.Fprintln(os.Stderr, ierr)
				}
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	printText(res)
	fmt.Printf("\n快照已写入 %s\n", filepath.Join(*data, "engagements", res.Engagement.ID+".json"))
	return 0
}

func printText(res *model.Result) {
	fmt.Printf("%s %s\n目标  %s\n文件 %d  函数 %d  调用 %d\n假设 %d  确认 %d  待复核 %d  驳回 %d  精确率 %.1f%%  轮次 %d  未覆盖 %d\n\n",
		version.Product, version.Version, res.Engagement.Target,
		res.Summary.Files, res.Summary.Funcs, res.Summary.Calls,
		res.Stats.Hypotheses, res.Stats.Confirmed, res.Stats.Likely, res.Stats.Rejected, res.Stats.Precision*100,
		res.Stats.Rounds, res.Stats.Uncovered)
	if len(res.Findings) == 0 {
		fmt.Println("没有升级为发现的假设。")
		return
	}
	for _, f := range res.Findings {
		mark := "待复核"
		if f.Status == "confirmed" {
			mark = "已确认"
		}
		fmt.Printf("[%s] %-4s %-6s %s:%d %s\n    %s\n    修复: %s\n",
			mark, sev(f.Severity), f.RuleID, f.File, f.Line, f.Title, f.Evidence, f.Remediation)
		if f.Advisory != nil {
			fmt.Printf("    复核(%s/%s): %s\n", f.Advisory.Verdict, f.Advisory.Priority, f.Advisory.Rationale)
		}
	}
}

func sev(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高"
	case "medium":
		return "中"
	case "low":
		return "低"
	default:
		return "信息"
	}
}

func openControlPlane(dataDir string) (*control.FileStore, *secret.Vault, *llm.Registry, *llm.Meter, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ctrl, err := control.Open(cfg.ControlPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	vault, err := secret.NewVault(cfg.MasterKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return ctrl, vault, llm.NewRegistry(ctrl, vault), llm.NewMeter(ctrl), nil
}

func sniffLanguages(path string) []string {
	profile, err := facts.Sniff(path)
	if err != nil {
		return nil
	}
	return profile.Languages
}

func reasonerFromEnv() (reason.Reasoner, string) {
	base := os.Getenv("CANGLONG_LLM_BASE_URL")
	if base == "" {
		return nil, ""
	}
	modelName := os.Getenv("CANGLONG_LLM_MODEL")
	if modelName == "" {
		modelName = "gpt-4o-mini"
	}
	slog.Info("已启用模型叙述", "model", modelName)
	return reason.OpenAI{BaseURL: base, APIKey: os.Getenv("CANGLONG_LLM_API_KEY"), Model: modelName}, modelName
}
