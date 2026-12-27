// Package pwn 从逆向事实层（binfact）确定性推导利用策略并生成 pwntools
// 模板。它只做规划，不执行利用；实际运行需执行放行并在受控沙箱中进行。
package pwn

import (
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/binfact"
)

// Plan 是针对一个二进制的确定性利用规划。
type Plan struct {
	Arch     string   `json:"arch"`
	Bits     int      `json:"bits"`
	Strategy string   `json:"strategy"`
	Reason   string   `json:"reason"`
	Steps    []string `json:"steps"`
	Template string   `json:"template"`
}

// PlanFor 依据保护位选择策略。NX 关闭走 shellcode；NX 开且无 canary 走
// ret2libc/ROP；NX 与 canary 都开则需要先泄漏 canary。
func PlanFor(p binfact.Profile) Plan {
	plan := Plan{Arch: p.Arch, Bits: p.Bits}
	switch {
	case !p.NX:
		plan.Strategy = "ret2shellcode"
		plan.Reason = "栈可执行（NX 关闭），可直接写入并跳转 shellcode。"
		plan.Steps = []string{"确认偏移并定位可写可执行栈地址", "构造 shellcode 覆盖返回地址", "跳转执行拿到交互"}
	case p.NX && p.Canary:
		plan.Strategy = "rop-with-canary-leak"
		plan.Reason = "NX 与 Canary 均开启，需先泄漏 canary 再构造 ROP 链。"
		plan.Steps = []string{"寻找 canary 泄漏点（格式化字符串 / 越界读）", "泄漏 libc 基址", "构造 ROP 链调用 system('/bin/sh')"}
	case p.NX:
		plan.Strategy = "ret2libc"
		plan.Reason = "NX 开启但无 canary，可直接覆盖返回地址走 ret2libc / ROP。"
		plan.Steps = []string{"确定覆盖偏移", "泄漏 libc 基址", "调用 system('/bin/sh') 或 one_gadget"}
	default:
		plan.Strategy = "overflow"
		plan.Reason = "按通用栈溢出流程处理。"
		plan.Steps = []string{"确定偏移", "根据保护位选择后续利用方式"}
	}
	plan.Template = template(plan, p)
	return plan
}

func template(plan Plan, p binfact.Profile) string {
	arch := pwntoolsArch(p.Arch, p.Bits)
	binary := p.Format + " 目标"
	return fmt.Sprintf(`#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 苍龙确定性生成的 pwntools 利用模板（策略：%s）。仅供授权靶场使用。
# 请在 <<< >>> 处补全偏移与地址；本模板不包含真实载荷。
from pwn import *

context.arch = '%s'
context.log_level = 'info'
# io = process(%q)          # 本地
# io = remote('host', port) # 远程

# 1. 确定覆盖偏移：cyclic + pattern_offset
# payload = b'A' * OFFSET
# 2. 策略步骤：
# %s
# 3. 载荷（占位，请替换为真实地址）：
payload = b'A' * 0  # <<< OFFSET >>>

# io.sendline(payload)
# io.interactive()
`, plan.Strategy, arch, binary, strings.Join(plan.Steps, "\n# "), )
}

func pwntoolsArch(arch string, bits int) string {
	lower := strings.ToLower(arch)
	switch {
	case strings.Contains(lower, "x86-64"):
		return "amd64"
	case strings.Contains(lower, "i386"), strings.Contains(lower, "x86"):
		return "i386"
	case strings.Contains(lower, "aarch64"):
		return "aarch64"
	case strings.Contains(lower, "arm"):
		return "arm"
	case strings.Contains(lower, "mips"):
		return "mips"
	default:
		if bits == 64 {
			return "amd64"
		}
		return "i386"
	}
}