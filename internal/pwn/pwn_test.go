package pwn

import (
	"strings"
	"testing"

	"github.com/canglong/canglong/internal/binfact"
)

func TestPlanForNXDisabled(t *testing.T) {
	plan := PlanFor(binfact.Profile{Arch: "x86-64", Bits: 64, NX: false})
	if plan.Strategy != "ret2shellcode" {
		t.Fatalf("期望 ret2shellcode，得到 %s", plan.Strategy)
	}
}

func TestPlanForNXAndCanary(t *testing.T) {
	plan := PlanFor(binfact.Profile{Arch: "x86-64", Bits: 64, NX: true, Canary: true})
	if plan.Strategy != "rop-with-canary-leak" {
		t.Fatalf("期望 rop-with-canary-leak，得到 %s", plan.Strategy)
	}
}

func TestPlanForNXOnly(t *testing.T) {
	plan := PlanFor(binfact.Profile{Arch: "i386", Bits: 32, NX: true})
	if plan.Strategy != "ret2libc" {
		t.Fatalf("期望 ret2libc，得到 %s", plan.Strategy)
	}
	if !strings.Contains(plan.Template, "context.arch = 'i386'") {
		t.Fatalf("模板应包含 i386 架构，得到：%s", plan.Template)
	}
}

func TestTemplateContainsStrategy(t *testing.T) {
	plan := PlanFor(binfact.Profile{Arch: "aarch64", Bits: 64, NX: true, Canary: true})
	if !strings.Contains(plan.Template, plan.Strategy) {
		t.Fatal("模板应包含策略名")
	}
}
