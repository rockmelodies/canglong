package policy

import "testing"

func TestCheckGitURL(t *testing.T) {
	if err := CheckGitURL("https://github.com/org/repo.git", false); err != nil {
		t.Fatalf("public https rejected: %v", err)
	}
	if err := CheckGitURL("ssh://git@github.com/org/repo.git", false); err != nil {
		t.Fatalf("public ssh rejected: %v", err)
	}
	if err := CheckGitURL("http://github.com/org/repo.git", false); err == nil {
		t.Fatal("plain HTTP should be rejected")
	}
	if err := CheckGitURL("file:///etc/passwd", false); err == nil {
		t.Fatal("file scheme should be rejected")
	}
	if err := CheckGitURL("https://127.0.0.1/repo.git", false); err != ErrBlocked {
		t.Fatalf("loopback should be blocked, got %v", err)
	}
	if err := CheckGitURL("https://127.0.0.1/repo.git", true); err != nil {
		t.Fatalf("allow_private should permit local https: %v", err)
	}
	if err := CheckGitURL("https://user:pass@github.com/org/repo.git", false); err == nil {
		t.Fatal("https userinfo should be rejected")
	}
	if err := CheckGitURL("ssh://git:pass@github.com/org/repo.git", false); err == nil {
		t.Fatal("ssh password should be rejected")
	}
	if err := CheckGitURL("git@github.com:org/repo.git", false); err == nil {
		t.Fatal("scp-style URL should be rejected")
	}
}
