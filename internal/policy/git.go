package policy

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

// CheckGitURL enforces https/ssh and blocks local/private destinations unless
// the operator explicitly allows them. Hostnames are resolved best-effort; a
// failed lookup does not hide a literal private address.
func CheckGitURL(raw string, allowPrivate bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("Git 地址为空")
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return errors.New("Git 地址包含控制字符")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("Git 地址格式无效")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.User != nil {
			return errors.New("HTTPS Git 地址不能包含用户名或口令，请使用 Token 字段")
		}
	case "ssh":
		if u.User != nil {
			if _, hasPassword := u.User.Password(); hasPassword {
				return errors.New("SSH Git 地址不能包含口令")
			}
		}
	default:
		return errors.New("只允许 https:// 或 ssh:// Git 地址")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return errors.New("Git 地址缺少主机名")
	}
	if allowPrivate {
		return nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ErrBlocked
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedIP(ip) {
			return ErrBlocked
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
		for _, ip := range ips {
			if IsBlockedIP(ip.IP) {
				return ErrBlocked
			}
		}
	}
	return nil
}
