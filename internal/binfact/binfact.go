// Package binfact 从 ELF/PE 二进制提取确定性逆向事实：架构、保护位、导入、
// 符号、危险函数与字符串。它只做静态解析（debug/elf、debug/pe），不执行目标。
package binfact

import (
	"debug/elf"
	"debug/pe"
	"errors"
	"os"
	"regexp"
	"strings"
)

const (
	maxStrings = 64
	maxSymbols = 300
)

// Profile 是一个二进制的确定性逆向画像。
type Profile struct {
	Format    string   `json:"format"`             // elf / pe
	Arch      string   `json:"arch"`               // x86-64 / arm64 / i386 ...
	Bits      int      `json:"bits"`               // 32 / 64
	NX        bool     `json:"nx"`                 // 栈不可执行
	PIE       bool     `json:"pie"`                // 地址无关 / ASLR
	RELRO     string   `json:"relro"`              // full / partial / none
	Canary    bool     `json:"canary"`             // 栈保护
	Fortify   bool     `json:"fortify"`            // FORTIFY_SOURCE
	Imports   []string `json:"imports,omitempty"`  // 导入符号
	Dangerous []string `json:"dangerous,omitempty"` // 危险函数命中
	Symbols   []string `json:"symbols,omitempty"`  // 函数符号（未剥离时）
	Strings   []string `json:"strings,omitempty"`  // 关注字符串
	Notes     []string `json:"notes,omitempty"`
}

var (
	interestingRe = regexp.MustCompile(`(?i)(passwd|password|secret|token|api[_-]?key|flag|/bin/|/etc/|sh -c|cmd=|http|sql|select|system\(|\.sh|\.php)`)
	dangerousSet  = map[string]bool{
		"system": true, "execve": true, "execv": true, "execl": true, "execlp": true, "execvp": true,
		"popen": true, "gets": true, "strcpy": true, "strcat": true, "sprintf": true, "vsprintf": true,
		"mktemp": true, "tmpnam": true, "alloca": true,
	}
)

// Inspect 识别文件类型并返回逆向画像。
func Inspect(path string) (Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Profile{}, err
	}
	defer f.Close()
	if ef, err := elf.NewFile(f); err == nil {
		return inspectELF(ef, path), nil
	}
	if pf, err := pe.NewFile(f); err == nil {
		return inspectPE(pf, path), nil
	}
	return Profile{}, errors.New("无法识别为 ELF 或 PE 二进制")
}

func inspectELF(ef *elf.File, path string) Profile {
	p := Profile{Format: "elf", Arch: elfArch(ef.Machine), RELRO: "none"}
	if ef.Class == elf.ELFCLASS64 {
		p.Bits = 64
	} else {
		p.Bits = 32
	}
	p.NX = true
	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_GNU_STACK && prog.Flags&elf.PF_X != 0 {
			p.NX = false
		}
		if prog.Type == elf.PT_GNU_RELRO {
			p.RELRO = "partial"
		}
	}
	p.PIE = ef.Type == elf.ET_DYN
	if p.RELRO == "partial" && hasBindNow(ef) {
		p.RELRO = "full"
	}
	imports := importedNames(ef.ImportedSymbols())
	p.Imports = imports
	for _, name := range imports {
		if dangerousSet[name] {
			p.Dangerous = append(p.Dangerous, name)
		}
		if name == "__stack_chk_fail" || name == "__stack_chk_guard" {
			p.Canary = true
		}
		if strings.HasSuffix(name, "_chk") {
			p.Fortify = true
		}
	}
	if syms, err := ef.Symbols(); err == nil {
		for _, s := range syms {
			if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Name == "" {
				continue
			}
			p.Symbols = append(p.Symbols, s.Name)
			if len(p.Symbols) >= maxSymbols {
				break
			}
		}
	}
	p.Strings = extractStrings(path)
	if p.Bits == 64 && !p.PIE {
		p.Notes = append(p.Notes, "64 位非 PIE 二进制，可利用固定地址构造 ROP")
	}
	if p.NX {
		p.Notes = append(p.Notes, "NX 开启，shellcode 直写栈不可行，需 ROP/ret2libc")
	}
	return p
}

func inspectPE(pf *pe.File, path string) Profile {
	p := Profile{Format: "pe", Arch: peArch(pf.Machine), RELRO: "n/a"}
	p.NX = true
	p.PIE = true
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		p.Bits = 32
		p.NX = oh.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0
		p.PIE = oh.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0
	case *pe.OptionalHeader64:
		p.Bits = 64
		p.NX = oh.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0
		p.PIE = oh.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0
	}
	imports, _ := pf.ImportedSymbols()
	p.Imports = imports
	for _, name := range imports {
		if dangerousSet[name] {
			p.Dangerous = append(p.Dangerous, name)
		}
		if strings.Contains(strings.ToLower(name), "security_cookie") {
			p.Canary = true
		}
	}
	p.Strings = extractStrings(path)
	return p
}

func hasBindNow(ef *elf.File) bool {
	if vals, err := ef.DynValue(elf.DT_BIND_NOW); err == nil && len(vals) > 0 {
		return true
	}
	if vals, err := ef.DynValue(elf.DT_FLAGS); err == nil {
		for _, v := range vals {
			if v&uint64(elf.DF_BIND_NOW) != 0 {
				return true
			}
		}
	}
	if vals, err := ef.DynValue(elf.DT_FLAGS_1); err == nil {
		for _, v := range vals {
			if v&uint64(elf.DF_1_NOW) != 0 {
				return true
			}
		}
	}
	return false
}

func importedNames(syms []elf.ImportedSymbol, _ error) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range syms {
		if s.Name == "" || seen[s.Name] {
			continue
		}
		seen[s.Name] = true
		out = append(out, s.Name)
	}
	return out
}

func extractStrings(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	const capBytes = 64 << 20
	if len(b) > capBytes {
		b = b[:capBytes]
	}
	seen := map[string]bool{}
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) < 4 {
			cur = cur[:0]
			return
		}
		s := string(cur)
		if interestingRe.MatchString(s) || len(cur) >= 8 {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		cur = cur[:0]
	}
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			cur = append(cur, c)
		} else {
			flush()
		}
	}
	flush()
	if len(out) > maxStrings {
		out = out[:maxStrings]
	}
	return out
}

func elfArch(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "x86-64"
	case elf.EM_386:
		return "i386"
	case elf.EM_AARCH64:
		return "aarch64"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_MIPS:
		return "mips"
	case elf.EM_RISCV:
		return "riscv"
	default:
		return m.String()
	}
}

func peArch(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86-64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "i386"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	default:
		return "pe-unknown"
	}
}