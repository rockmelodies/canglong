package policy

import (
	"net"
	"testing"
)

func TestCheckBaseURL(t *testing.T) {
	if err := CheckBaseURL("https://api.example.com/v1", false); err != nil {
		t.Fatalf("public https rejected: %v", err)
	}
	if err := CheckBaseURL("http://api.example.com/v1", false); err == nil {
		t.Fatal("remote plaintext http should be rejected")
	}
	if err := CheckBaseURL("https://127.0.0.1:8443/v1", false); err != ErrBlocked {
		t.Fatalf("loopback should be blocked, got %v", err)
	}
	if err := CheckBaseURL("http://127.0.0.1:11434", true); err != nil {
		t.Fatalf("local ollama should be allowed: %v", err)
	}
	if err := CheckBaseURL("https://user:pass@example.com", false); err == nil {
		t.Fatal("userinfo should be rejected")
	}
	if err := CheckBaseURL("file:///etc/passwd", false); err == nil {
		t.Fatal("file scheme should be rejected")
	}
}

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "0.0.0.0"}
	for _, raw := range blocked {
		if !IsBlockedIP(net.ParseIP(raw)) {
			t.Errorf("%s should be blocked", raw)
		}
	}
	if IsBlockedIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public address should be allowed")
	}
}
