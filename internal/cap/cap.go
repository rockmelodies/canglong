// Package cap 定义全链路攻防的能力分类，并把总线 worker 的 cap:* 标签
// 解析成「能力 → 提供者」的矩阵，供规划器与前端决定哪些方向可用、哪些待接入。
package cap

import (
	"strings"

	"github.com/canglong/canglong/internal/bus"
)

// 能力 ID 对应赛题方向。
const (
	IDWhitebox    = "whitebox"
	IDWebBlackbox = "web-blackbox"
	IDReverse     = "rev"
	IDPWN         = "pwn"
	IDSocial      = "social"
	IDAgentVuln   = "agent-vuln"
)

// Capability 是一个攻防方向。Approval 表明该方向的动作需要执行放行。
type Capability struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Approval    bool     `json:"approval"`
	WorkerKinds []string `json:"worker_kinds,omitempty"`
}

// Catalog 返回能力分类表。worker 通过 Capabilities() 里的 cap:<id> 标签宣告
// 自己提供某个能力；没有 worker 宣告的 ID 视为「待接入」。
func Catalog() []Capability {
	return []Capability{
		{ID: IDWhitebox, Name: "白盒审计", Category: "whitebox", Description: "AST、污点、可达性与依赖，确定性验证收敛误报。", WorkerKinds: []string{"local"}},
		{ID: IDWebBlackbox, Name: "Web 黑盒", Category: "web", Description: "指纹识别、模板探测（nuclei）与参数发现，输出待复核假设。", WorkerKinds: []string{"blackbox"}},
		{ID: IDReverse, Name: "二进制逆向", Category: "binary", Description: "ELF/PE 保护位、导入、符号、危险函数与字符串提取。", WorkerKinds: []string{"reverser"}},
		{ID: IDPWN, Name: "PWN 利用", Category: "binary", Description: "利用规划与受控沙箱验证，执行前必须放行。", Approval: true, WorkerKinds: []string{"pwn"}},
		{ID: IDSocial, Name: "仿真社工", Category: "social", Description: "仿真环境内的话术、钓鱼内容生成与评估。", Approval: true, WorkerKinds: []string{"social"}},
		{ID: IDAgentVuln, Name: "Agent 产品漏洞", Category: "ai", Description: "Prompt 注入、工具滥用、MCP 越权与权限逃逸检测。", WorkerKinds: []string{"agent-vuln"}},
	}
}

// ByID 返回能力元数据，未知 ID 返回 false。
func ByID(id string) (Capability, bool) {
	for _, c := range Catalog() {
		if c.ID == id {
			return c, true
		}
	}
	return Capability{}, false
}

// Valid 判断一个能力 ID 是否在分类表里。
func Valid(id string) bool {
	_, ok := ByID(id)
	return ok
}

// Availability 从已注册 worker 的 cap: 标签解析出「能力 → 提供者 worker ID」。
func Availability(infos []bus.Info) map[string][]string {
	out := map[string][]string{}
	for _, info := range infos {
		for _, tag := range info.Capabilities {
			if id, ok := strings.CutPrefix(tag, "cap:"); ok && Valid(id) {
				out[id] = append(out[id], info.ID)
			}
		}
	}
	return out
}