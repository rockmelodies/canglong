// Package policy holds deterministic network gates shared by model providers
// and future Git/MCP transports.
package policy

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

// ErrBlocked is returned when a destination is loopback, private, link-local,
// CGNAT, multicast or unspecified and the caller did not explicitly allow it.
var ErrBlocked = errors.New("目标地址在禁止范围内")

// CheckBaseURL validates a control-plane base URL without DNS resolution.
// Remote plaintext HTTP is rejected unless private destinations are allowed.
// DNS is checked again at dial time by GuardedDialContext.
func CheckBaseURL(raw string, allowPrivate bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("地址为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("地址格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("只允许 http/https 地址")
	}
	if u.User != nil {
		return errors.New("地址不能包含用户名或口令")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return errors.New("地址缺少主机名")
	}
	if allowPrivate {
		return nil
	}
	if scheme == "http" {
		return errors.New("非本机模型必须使用 https")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return ErrBlocked
	}
	if ip := net.ParseIP(host); ip != nil && IsBlockedIP(ip) {
		return ErrBlocked
	}
	return nil
}

// GuardedDialContext resolves the destination on every dial and connects only
// to addresses that pass the private-range check. It prevents DNS rebinding
// between the URL validation and the actual connection.
func GuardedDialContext(allowPrivate bool, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		allowed := false
		for _, ip := range ips {
			if IsBlockedIP(ip.IP) {
				continue
			}
			allowed = true
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if !allowed {
			return nil, ErrBlocked
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, ErrBlocked
	}
}

// IsBlockedIP reports whether an address is not safe for a public outbound
// connection. Site-local, loopback, link-local, CGNAT and unspecified ranges
// are blocked; public addresses are allowed.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10, carrier-grade NAT.
		if v4[0] == 100 && v4[1]&0xc0 == 64 {
			return true
		}
	}
	return false
}
