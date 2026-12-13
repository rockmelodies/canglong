package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// MCPCommandAllowlist reads CANGLONG_MCP_COMMANDS (comma separated), else a
// conservative default set. Both stdio and SSH remote commands must match.
func MCPCommandAllowlist() []string {
	raw := strings.TrimSpace(os.Getenv("CANGLONG_MCP_COMMANDS"))
	if raw == "" {
		raw = "npx,npx.cmd,uvx,uvx.exe,node,node.exe,python,python.exe,python3,python3.exe,bun,bun.exe,deno,deno.exe,canglong-mcp"
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ValidateMCPCommand checks a local stdio command. It does not use a shell, so
// only control characters and the allowlist matter.
func ValidateMCPCommand(command string, args []string) error {
	if err := validateCommandName(command); err != nil {
		return err
	}
	return validateArgs(args, false)
}

// ValidateSSHRemote checks a remote command launched through the OpenSSH CLI.
// OpenSSH concatenates remote argv with spaces, so whitespace and shell
// metacharacters are rejected to prevent remote shell injection.
func ValidateSSHRemote(command string, args []string) error {
	if err := validateCommandName(command); err != nil {
		return err
	}
	return validateArgs(args, true)
}

func validateCommandName(command string) error {
	command = strings.TrimSpace(command)
	if command == "" {
		return errors.New("命令不能为空")
	}
	if len(command) > 512 || strings.ContainsAny(command, "\x00\r\n") {
		return errors.New("命令格式不合法")
	}
	base := filepath.Base(command)
	allowed := MCPCommandAllowlist()
	hasSep := strings.ContainsAny(command, `/\`)
	for _, item := range allowed {
		if item == command || (item == base && !hasSep) {
			return nil
		}
	}
	return errors.New("命令不在 MCP 允许列表中")
}

func validateArgs(args []string, remote bool) error {
	if len(args) > 64 {
		return errors.New("参数过多")
	}
	for _, arg := range args {
		if len(arg) > 4096 {
			return errors.New("参数过长")
		}
		for _, r := range arg {
			if r == 0 || r == '\r' || r == '\n' || unicode.IsControl(r) {
				return errors.New("参数包含控制字符")
			}
		}
		if remote && strings.ContainsAny(arg, " \t;&|`$(){}<>\\\"'*?[]") {
			return errors.New("SSH 远程参数包含 shell 元字符")
		}
	}
	return nil
}

// ValidateSSHHost rejects shell-ish hosts before passing them to OpenSSH.
func ValidateSSHHost(host string, port int) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("SSH 主机不能为空")
	}
	if len(host) > 255 || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t;&|`$(){}<>\\\"'*?[]@\x00\r\n") {
		return errors.New("SSH 主机格式不合法")
	}
	if port < 0 || port > 65535 {
		return errors.New("SSH 端口不合法")
	}
	return nil
}

// SafeEnv returns a scrubbed environment for local MCP processes. It keeps
// path and locale variables, never the full parent environment.
func SafeEnv() []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "USER": true, "USERNAME": true,
		"TMPDIR": true, "TEMP": true, "TMP": true,
		"SYSTEMROOT": true, "WINDIR": true, "APPDATA": true, "LOCALAPPDATA": true,
		"PROGRAMDATA": true, "PROGRAMFILES": true, "PROGRAMFILES(X86)": true,
		"USERPROFILE": true, "HOMEDRIVE": true, "HOMEPATH": true,
		"PATHEXT": true, "COMSPEC": true, "OS": true,
		"NUMBER_OF_PROCESSORS": true, "PROCESSOR_ARCHITECTURE": true,
		"LANG": true, "LC_ALL": true, "LC_CTYPE": true,
		"NODE_PATH": true, "NPM_CONFIG_PREFIX": true, "PYTHONPATH": true,
	}
	var out []string
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if ok && allow[strings.ToUpper(name)] {
			out = append(out, kv)
		}
	}
	return out
}
