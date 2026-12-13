package policy

import (
	"strings"
	"testing"
)

func TestMCPCommandPolicy(t *testing.T) {
	t.Setenv("CANGLONG_MCP_COMMANDS", "npx,node,canglong-mcp")
	if err := ValidateMCPCommand("npx", []string{"-y", "@scope/server"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMCPCommand("bash", nil); err == nil {
		t.Fatal("bash should be rejected")
	}
	if err := ValidateMCPCommand("/tmp/npx", nil); err == nil {
		t.Fatal("path-qualified commands should be rejected unless explicitly allowlisted")
	}
	if err := ValidateSSHRemote("node", []string{"server with space"}); err == nil {
		t.Fatal("remote shell metacharacters should be rejected")
	}
	if err := ValidateSSHHost("host;rm", 22); err == nil {
		t.Fatal("ssh host injection should be rejected")
	}
	env := strings.Join(SafeEnv(), "\n")
	if strings.Contains(strings.ToLower(env), "canglong_llm_api_key") {
		t.Fatal("safe env must not include API keys")
	}
}
