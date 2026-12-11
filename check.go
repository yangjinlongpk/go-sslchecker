package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// lookupIPAddr is replaced in tests. Production uses the system resolver.
var lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func CheckHost(ctx context.Context, host string, port int, now time.Time, warnDays, critDays int, prevFingerprint string) Result {
	return checkHost(ctx, host, port, now, warnDays, critDays, prevFingerprint, nil)
}

func checkHost(ctx context.Context, host string, port int, now time.Time, warnDays, critDays int, prevFingerprint string, roots *x509.CertPool) Result {
	in := Input{
		Host:            host,
		Now:             now,
		WarnDays:        warnDays,
		CritDays:        critDays,
		PrevFingerprint: prevFingerprint,
	}
	ips := resolveHostIPs(ctx, host)
	state, presented, peer, err := dialTLS(ctx, host, port)
	finish := func(res Result) Result {
		res.ResolvedIPs = ips
		res.PeerIP = peer
		return res
	}
	if err != nil {
		in.DialError = err.Error()
		return finish(Analyze(in))
	}
	in.Presented = presented
	in.TLSVersion = tlsVersionName(state.Version)
	in.Cipher = tls.CipherSuiteName(state.CipherSuite)
	in.ALPN = state.NegotiatedProtocol
	in.Group, in.Hybrid = groupName(state.CurveID)
	in.OCSP = len(state.OCSPResponse) > 0
	if len(presented) == 0 {
		return finish(Analyze(in))
	}
	leaf := presented[0]
	in.HostnameOK = leaf.VerifyHostname(host) == nil
	chain, verifyErr, recovered := verifyChain(ctx, leaf, presented[1:], now, roots)
	in.VerifiedChain = chain
	in.AIARecovered = recovered
	if verifyErr != nil {
		in.VerifyError = verifyErr.Error()
	}
	return finish(Analyze(in))
}

func resolveHostIPs(ctx context.Context, host string) []string {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := lookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	return normalizeIPAddrs(addrs)
}

func normalizeIPAddrs(addrs []net.IPAddr) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, a := range addrs {
		if len(a.IP) == 0 {
			continue
		}
		s := a.IP.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i], out[j]) })
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

func ipLess(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return a < b
	}
	a4, b4 := ia.To4() != nil, ib.To4() != nil
	if a4 != b4 {
		return a4
	}
	return bytes.Compare(ia.To16(), ib.To16()) < 0
}

func dialTLS(ctx context.Context, host string, port int) (tls.ConnectionState, []*x509.Certificate, string, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, nil, "", fmt.Errorf("连接 %s 失败: %w", addr, err)
	}
	peer := connPeerIP(raw)
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS10,
		// 证书无效时仍要读出链和公钥，验证放在 dial 之后。
		InsecureSkipVerify: true,
		ServerName:         host,
	}
	if net.ParseIP(host) != nil {
		cfg.ServerName = ""
	}
	conn := tls.Client(raw, cfg)
	defer conn.Close()
	if err := conn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, nil, peer, fmt.Errorf("TLS 握手失败: %w", err)
	}
	state := conn.ConnectionState()
	return state, state.PeerCertificates, peer, nil
}

func connPeerIP(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func verifyChain(ctx context.Context, leaf *x509.Certificate, intermediates []*x509.Certificate, now time.Time, roots *x509.CertPool) ([]*x509.Certificate, error, bool) {
	pool := roots
	if pool == nil {
		var err error
		pool, err = x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
	}
	inter := x509.NewCertPool()
	for _, c := range intermediates {
		inter.AddCert(c)
	}
	try := func() ([]*x509.Certificate, error) {
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: inter,
			CurrentTime:   now,
		})
		if err != nil {
			return nil, err
		}
		if len(chains) == 0 || len(chains[0]) == 0 {
			return nil, fmt.Errorf("验证结果为空")
		}
		return chains[0], nil
	}
	chain, err := try()
	if err == nil {
		return chain, nil, false
	}
	seen := map[string]bool{}
	batch := append([]*x509.Certificate{leaf}, intermediates...)
	for hop := 0; hop < 4; hop++ {
		var urls []string
		for _, c := range batch {
			urls = append(urls, c.IssuingCertificateURL...)
		}
		fetched := fetchAIA(ctx, urls, seen)
		if len(fetched) == 0 {
			break
		}
		batch = fetched
		for _, c := range fetched {
			inter.AddCert(c)
		}
		chain, err = try()
		if err == nil {
			return chain, nil, true
		}
	}
	return nil, err, false
}

func fetchAIA(ctx context.Context, urls []string, seen map[string]bool) []*x509.Certificate {
	client := aiaClient()
	var out []*x509.Certificate
	fetched := 0
	for _, raw := range urls {
		if fetched >= 4 || len(out) >= 6 {
			break
		}
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "go-sslchecker/"+version)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		certs := parseCertBytes(body)
		if len(certs) == 0 {
			continue
		}
		out = append(out, certs...)
		fetched++
	}
	return out
}

func aiaClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var chosen net.IP
			for _, ip := range ips {
				if blockedIP(ip.IP) {
					continue
				}
				chosen = ip.IP
				break
			}
			if chosen == nil {
				return nil, fmt.Errorf("拒绝访问非公网地址")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	return &http.Client{
		Timeout:   8 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return fmt.Errorf("重定向过多")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("不支持的协议")
			}
			return nil
		},
	}
}

func blockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 0 || v4[0] == 127 {
		return true
	}
	// 运营商级 NAT 100.64.0.0/10，以及云元数据常见地址。
	if v4[0] == 100 && v4[1]&0xc0 == 64 {
		return true
	}
	return false
}

func parseCertBytes(b []byte) []*x509.Certificate {
	if strings.Contains(string(b), "-----BEGIN") {
		var out []*x509.Certificate
		rest := b
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				out = append(out, c)
			}
		}
		return out
	}
	certs, err := x509.ParseCertificates(b)
	if err == nil && len(certs) > 0 {
		return certs
	}
	c, err := x509.ParseCertificate(b)
	if err != nil {
		return nil
	}
	return []*x509.Certificate{c}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case 0:
		return ""
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func groupName(id tls.CurveID) (string, bool) {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case tls.MLKEM1024:
		return "MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "P-256", false
	case tls.CurveP384:
		return "P-384", false
	case tls.CurveP521:
		return "P-521", false
	case 0:
		return "", false
	default:
		return fmt.Sprintf("0x%04x", uint16(id)), false
	}
}
