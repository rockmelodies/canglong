package secret

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func TestSealOpenAndAAD(t *testing.T) {
	v, err := NewVault(testKey())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := v.Seal("sk-live-secret", "llm_providers.api_key")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "sk-live") {
		t.Fatal("密文包含明文")
	}
	plain, err := v.Open(sealed, "llm_providers.api_key")
	if err != nil || plain != "sk-live-secret" {
		t.Fatalf("plain=%q err=%v", plain, err)
	}
	if _, err := v.Open(sealed, "another.column"); err == nil {
		t.Fatal("AAD 错配应失败")
	}
}

func TestMask(t *testing.T) {
	cases := map[string]string{
		"sk-live-1234567890": "sk-****7890",
		"ghp_abcdefghijklmn": "ghp_****klmn",
		"short":              "****",
		"":                   "",
	}
	for in, want := range cases {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q)=%q want %q", in, got, want)
		}
	}
}

func TestMaskURL(t *testing.T) {
	if got := MaskURL("http://user:pass@127.0.0.1:7890"); strings.Contains(got, "pass") || !strings.Contains(got, "127.0.0.1") {
		t.Fatalf("masked proxy=%q", got)
	}
	if got := MaskURL("http://127.0.0.1:7890"); got != "http://127.0.0.1:7890" {
		t.Fatalf("plain proxy changed: %q", got)
	}
}

func TestParseKeyAndLoadOrCreate(t *testing.T) {
	raw := testKey()
	hexKey := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	parsed, err := ParseKey(hexKey)
	if err != nil || string(parsed) != string(raw) {
		t.Fatalf("hex parse err=%v", err)
	}
	derived, err := ParseKey("this is a passphrase with enough length")
	if err != nil || len(derived) != 32 {
		t.Fatalf("derived len=%d err=%v", len(derived), err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "master.key")
	k1, err := LoadOrCreateMasterKey(path)
	if err != nil || len(k1) != 32 {
		t.Fatalf("create err=%v len=%d", err, len(k1))
	}
	k2, err := LoadOrCreateMasterKey(path)
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("reload err=%v", err)
	}
	if st, err := os.Stat(path); err != nil || st.Size() != 32 {
		t.Fatalf("key file stat=%v err=%v", st, err)
	}
}
