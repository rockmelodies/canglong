// Package secret provides AES-256-GCM sealing and key management for
// control-plane secrets. Plaintext keys never leave this package except to an
// outbound model client.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const keySize = 32

// Vault seals and opens secrets with AES-256-GCM. AAD binds a ciphertext to its
// logical column so a value cannot be moved between fields.
type Vault struct {
	aead cipher.AEAD
}

// NewVault builds a vault from a 32-byte key. Other lengths are derived with
// SHA-256 so operators can supply a passphrase without truncation.
func NewVault(key []byte) (*Vault, error) {
	if len(key) != keySize {
		sum := sha256.Sum256(key)
		key = sum[:]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// Seal encrypts plaintext and returns base64(nonce||ciphertext). Empty
// plaintext stays empty, which means "no credential configured".
func (v *Vault) Seal(plaintext, aad string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := v.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return base64.RawStdEncoding.EncodeToString(out), nil
}

// Open decrypts a value produced by Seal.
func (v *Vault) Open(sealed, aad string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(sealed)
	if err != nil {
		return "", errors.New("密文格式无效")
	}
	ns := v.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("密文长度无效")
	}
	plain, err := v.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return "", errors.New("密文无法解开，主密钥可能已变化")
	}
	return string(plain), nil
}

// Mask returns a display-safe form: known prefixes keep their family and the
// last four characters; everything else is reduced to four stars.
func Mask(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, prefix := range []string{"sk-ant-", "sk-proj-", "sk-", "ghp_", "gho_", "github_pat_", "xoxb-"} {
		if strings.HasPrefix(s, prefix) {
			return prefix + "****" + tail(s, 4)
		}
	}
	if len([]rune(s)) <= 8 {
		return "****"
	}
	return string([]rune(s)[:3]) + "****" + tail(s, 4)
}

func tail(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return string(r)
	}
	return string(r[len(r)-n:])
}

// MaskURL hides URL userinfo (proxy credentials) while keeping the host and
// path visible for diagnosis. Values without userinfo are returned unchanged.
func MaskURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("redacted")
	return u.String()
}

// ParseKey accepts hex, base64, a raw 32-byte value, or derives SHA-256 from a
// passphrase. The derived form is for convenience, not for low-entropy secrets.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("主密钥为空")
	}
	if len(s) == keySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == keySize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == keySize {
			return b, nil
		}
	}
	if len(s) == keySize {
		return []byte(s), nil
	}
	if len(s) < 16 {
		return nil, errors.New("主密钥至少需要 16 个字符，或使用 32 字节原始/Base64/Hex 密钥")
	}
	sum := sha256.Sum256([]byte(s))
	return sum[:], nil
}

// LoadOrCreateMasterKey reads a 32-byte key at path, creating it with mode 0600
// when absent. A non-32-byte file is parsed with ParseKey.
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) == keySize {
			return b, nil
		}
		return ParseKey(string(b))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Another process created it between ReadFile and OpenFile.
		if b, readErr := os.ReadFile(path); readErr == nil {
			if len(b) == keySize {
				return b, nil
			}
			return ParseKey(string(b))
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(key); err != nil {
		return nil, fmt.Errorf("写入主密钥失败: %w", err)
	}
	return key, nil
}
