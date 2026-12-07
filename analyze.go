package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

type Input struct {
	Host            string
	Now             time.Time
	WarnDays        int
	CritDays        int
	PrevFingerprint string
	Presented       []*x509.Certificate
	VerifiedChain   []*x509.Certificate
	VerifyError     string
	HostnameOK      bool
	TLSVersion      string
	Cipher          string
	ALPN            string
	Group           string
	Hybrid          bool
	OCSP            bool
	AIARecovered    bool
	DialError       string
}

func Analyze(in Input) Result {
	res := Result{
		TLSVersion:   in.TLSVersion,
		Cipher:       in.Cipher,
		ALPN:         in.ALPN,
		Group:        in.Group,
		Hybrid:       in.Hybrid,
		OCSPStapled:  in.OCSP,
		VerifyError:  strings.TrimSpace(in.VerifyError),
		HostnameOK:   in.HostnameOK,
		CheckedAt:    in.Now,
		AIARecovered: in.AIARecovered,
	}
	if in.DialError != "" {
		res.Status = statusError
		res.Error = limitRunes(in.DialError, 500)
		return res
	}
	if len(in.Presented) == 0 && len(in.VerifiedChain) == 0 {
		res.Status = statusError
		res.Error = "握手完成，但服务器没有发送证书"
		return res
	}

	presentedFP := map[string]bool{}
	for _, c := range in.Presented {
		presentedFP[fp(c)] = true
	}
	chain := in.VerifiedChain
	verified := len(in.VerifiedChain) > 0
	if !verified {
		chain = in.Presented
	}
	res.Verified = verified
	res.Certs = make([]StoredCert, 0, len(chain))
	for i, c := range chain {
		view := describeCert(c, i)
		view.SentByServer = presentedFP[view.SHA256]
		view.FromStore = verified && !view.SentByServer
		res.Certs = append(res.Certs, view)
	}

	leaf := chain[0]
	res.HasLeaf = true
	res.Fingerprint = fp(leaf)
	res.Subject = cnOf(leaf.Subject)
	res.Issuer = cnOf(leaf.Issuer)
	res.NotBefore = leaf.NotBefore.UTC()
	res.NotAfter = leaf.NotAfter.UTC()
	res.DaysLeft = daysUntil(in.Now, leaf.NotAfter)
	res.HostnameOK = in.HostnameOK

	res.Findings = buildFindings(in, res.Certs, leaf)
	if in.PrevFingerprint != "" && res.Fingerprint != "" && in.PrevFingerprint != res.Fingerprint {
		res.Findings = append(res.Findings, Finding{
			Code:     "replaced",
			Severity: sevInfo,
			Title:    "证书已更换",
			Detail:   "叶子证书指纹和上次检测不同。请确认这次更换是计划内的签发或部署。",
			Action:   "核对颁发者、到期日和证书链。如果不是你发起的更换，检查签发渠道和服务器上的证书文件。",
		})
	}
	sortFindings(res.Findings)
	res.Status = rollup(res.Findings)
	return res
}

func buildFindings(in Input, certs []StoredCert, leaf *x509.Certificate) []Finding {
	var out []Finding
	warnDays := in.WarnDays
	critDays := in.CritDays
	if warnDays <= 0 {
		warnDays = 30
	}
	if critDays <= 0 {
		critDays = 14
	}

	if !in.HostnameOK {
		out = append(out, Finding{
			Code:     "hostname",
			Severity: sevCrit,
			Title:    "证书与域名不匹配",
			Detail:   fmt.Sprintf("访问名 %s 不在叶子证书的使用者可选名称里。", in.Host),
			Action:   "重新签发包含该域名的证书。通配符只能覆盖一级标签，IP 访问需要 IP SAN。",
		})
	}

	if leaf.NotBefore.After(in.Now) {
		out = append(out, Finding{
			Code:     "not_yet_valid",
			Severity: sevCrit,
			Title:    "证书尚未生效",
			Detail:   fmt.Sprintf("叶子证书要到 %s 才开始有效。请核对服务器时间。", leaf.NotBefore.UTC().Format("2006-01-02 15:04 UTC")),
			Action:   "校正系统时间，或安装生效日期已经到来的证书。",
		})
	}

	switch sev := expirySeverity(in.Now, leaf.NotAfter, warnDays, critDays); sev {
	case sevCrit, sevWarn:
		title := "证书即将到期"
		if !leaf.NotAfter.After(in.Now) {
			title = "证书已过期"
		}
		out = append(out, Finding{
			Code:     "expiry_leaf",
			Severity: sev,
			Title:    title,
			Detail:   fmt.Sprintf("叶子证书到期时间 %s（%s）。", leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), expiryLabel(in.Now, leaf.NotAfter)),
			Action:   "在到期前完成签发和部署，并连同中间证书一起安装。部署后立即重新检测。",
		})
	}

	var chainBits []string
	chainSev := ""
	var future []string
	for _, c := range certs[1:] {
		src := findCert(in, c.SHA256)
		if src == nil {
			continue
		}
		if src.NotBefore.After(in.Now) {
			future = append(future, fmt.Sprintf("%s（%s）要到 %s 才生效", c.Role, c.SubjectCN, src.NotBefore.UTC().Format("2006-01-02")))
		}
		sev := expirySeverity(in.Now, src.NotAfter, warnDays, critDays)
		if sev == "" {
			continue
		}
		chainSev = worse(chainSev, sev)
		chainBits = append(chainBits, fmt.Sprintf("%s %s 到期 %s（%s）", c.Role, c.SubjectCN, src.NotAfter.UTC().Format("2006-01-02"), expiryLabel(in.Now, src.NotAfter)))
	}
	if len(future) > 0 {
		out = append(out, Finding{
			Code:     "not_yet_valid",
			Severity: sevCrit,
			Title:    "链上的 CA 证书尚未生效",
			Detail:   strings.Join(future, "；") + "。",
			Action:   "检查是否装错了证书，以及服务器时间是否超前。",
		})
	}
	if len(chainBits) > 0 {
		out = append(out, Finding{
			Code:     "expiry_chain",
			Severity: chainSev,
			Title:    "中间证书或根证书到期风险",
			Detail:   strings.Join(chainBits, "；") + "。叶子证书尚未到期时，链上的 CA 过期一样会导致握手失败。",
			Action:   "向 CA 索取仍在有效期内的中间证书并重新安装。根证书过期则需要换到仍被信任的根。",
		})
	}

	out = append(out, p256Findings(in, certs)...)
	out = append(out, keyFindings(certs)...)
	out = append(out, sigFindings(in)...)

	if selfIssued(leaf) {
		out = append(out, Finding{
			Code:     "self_signed",
			Severity: sevCrit,
			Title:    "叶子证书是自签名",
			Detail:   "服务器把一张自己签发的证书当作站点证书。公开浏览器不会信任它。",
			Action:   "换成由公开 CA 签发的证书。仅供内网使用时，把对应的根安装到客户端信任库。",
		})
	}

	if in.VerifyError != "" {
		detail := "系统信任库拒绝了这条链：" + limitRunes(in.VerifyError, 300)
		if len(in.Presented) == 1 {
			detail += " 服务器只发送了叶子证书。"
		}
		out = append(out, Finding{
			Code:     "untrusted",
			Severity: sevCrit,
			Title:    "证书链未通过系统信任库验证",
			Detail:   detail,
			Action:   "装齐中间证书后重试。私有 CA 不会出现在公开浏览器的信任库里。若错误是域名或有效期，先处理对应项目。",
		})
	} else if in.AIARecovered {
		out = append(out, Finding{
			Code:     "chain_incomplete",
			Severity: sevWarn,
			Title:    "服务器没有发送完整中间链",
			Detail:   "系统信任库在通过 AIA 下载缺失的颁发者证书后才验证通过。不少客户端不会自己去下载中间证书。",
			Action:   "在 Web 服务器或负载均衡上安装叶子证书和全部中间证书，不要只装叶子。然后重新检测，确认不再出现这一项。",
		})
	}

	switch in.TLSVersion {
	case "TLS 1.0", "TLS 1.1":
		out = append(out, Finding{
			Code:     "tls_old",
			Severity: sevCrit,
			Title:    "协商到已淘汰的 TLS 版本",
			Detail:   "本次握手是 " + in.TLSVersion + "。TLS 1.0 和 1.1 已被主流浏览器停用。",
			Action:   "在服务器上只保留 TLS 1.2 和 TLS 1.3。优先让 TLS 1.3 可用。",
		})
	case "TLS 1.2":
		out = append(out, Finding{
			Code:     "tls_12",
			Severity: sevInfo,
			Title:    "握手停在 TLS 1.2",
			Detail:   "本次协商到 TLS 1.2。混合 ML-KEM 密钥交换只在 TLS 1.3 中使用。",
			Action:   "为站点启用 TLS 1.3。保留 TLS 1.2 作为兼容即可。",
		})
	}

	if weakCipher(in.Cipher) {
		out = append(out, Finding{
			Code:     "cipher_weak",
			Severity: sevWarn,
			Title:    "协商到强度不足的密码套件",
			Detail:   "本次密码套件是 " + in.Cipher + "。",
			Action:   "停用 CBC、3DES、RC4。TLS 1.3 的 AES-GCM 或 ChaCha20-Poly1305 即可。",
		})
	}

	out = append(out, kexFinding(in))
	if !in.OCSP {
		out = append(out, Finding{
			Code:     "ocsp",
			Severity: sevInfo,
			Title:    "本次握手没有 OCSP Stapling",
			Detail:   "服务器没有附带 OCSP 响应。短有效期证书可以不依赖 OCSP。",
			Action:   "如果 CA 仍提供 OCSP，建议在服务器上开启 OCSP Stapling，减少客户端回源查询。",
		})
	}
	if !hasSCT(leaf) {
		out = append(out, Finding{
			Code:     "sct",
			Severity: sevInfo,
			Title:    "叶子证书里没有嵌入 SCT",
			Detail:   "证书透明度的 SCT 也可以通过 TLS 扩展或 OCSP 传递，缺少嵌入不能单独判定为不合规。",
			Action:   "向 CA 确认证书已被提交到公开 CT 日志。",
		})
	}
	return out
}

func p256Findings(in Input, certs []StoredCert) []Finding {
	var cas []StoredCert
	var leafP256 bool
	rootSeen := false
	rootP256 := false
	for i, c := range certs {
		if i == 0 && c.Role != "根" {
			leafP256 = c.P256
			continue
		}
		if c.Role == "根" || c.SelfSigned {
			rootSeen = true
			if c.P256 {
				rootP256 = true
			}
		}
		if c.P256 && (c.Role == "中间 CA" || c.Role == "根" || c.IsCA) {
			cas = append(cas, c)
		}
	}
	var out []Finding
	if len(cas) > 0 {
		names := make([]string, 0, len(cas))
		for _, c := range cas {
			names = append(names, c.Role+" "+emptyDash(c.SubjectCN)+"（"+c.KeyDetail+"）")
		}
		extra := ""
		if in.Now.Before(chromeP256CADeadline) && len(certs) > 0 {
			leafEnd := certs[0].NotAfter
			if leafEnd.After(chromeP256CADeadline) {
				extra = "当前叶子证书的到期日晚于 2027-03-15，浏览器会在证书仍然有效时开始全页警告。按截止日期更换，不要按到期日更换。"
			}
		}
		if !in.Now.Before(chromeP256CADeadline) {
			extra = "该截止日期已到。仍使用这条链的站点，Chrome 和 Edge 会显示全页警告。"
		}
		rootNote := ""
		if rootP256 {
			rootNote = "根证书本身就是 P-256。微软可信根计划已宣布移除这类根的信任，公开报道中的日期是 2027-02-23，早于 Edge 对整条链的 2027-03-15，且报道中的范围是根证书。部署前核对微软公告原文。"
		} else if !rootSeen {
			rootNote = "这次没有看到根证书，无法判断根是不是 P-256。"
		}
		detail := fmt.Sprintf("这些 CA 证书使用 ECDSA P-256（secp256r1）：%s。Chrome 计划于 2027-03-15 00:00 UTC 起不再信任使用该曲线的 CA 密钥，并显示全页警告。Edge 的截止时间同为 2027-03-15，范围包含根和中间证书，也包含 WebView2。触发条件是 CA 的密钥，不是站点叶子证书的密钥。%s%s",
			strings.Join(names, "、"), extra, rootNote)
		sev := sevWarn
		if daysUntil(in.Now, chromeP256CADeadline) <= 120 {
			sev = sevCrit
		}
		out = append(out, Finding{
			Code:     "p256_ca",
			Severity: sev,
			Title:    "证书链里有 ECDSA P-256 的 CA",
			Detail:   detail,
			Action:   "向签发方或托管商申请新证书，要求中间证书和根证书都不要使用 ECDSA P-256，优先符合 CNSA 1.0 的 ECDSA P-384 或 RSA 3072 及以上。叶子和中间证书一起安装后再检测。只续签叶子、仍挂在原来的 P-256 中间证书下，不能避免这次拦截。",
		})
	}
	if leafP256 {
		out = append(out, Finding{
			Code:     "p256_leaf",
			Severity: sevInfo,
			Title:    "站点证书的公钥是 ECDSA P-256",
			Detail:   "叶子密钥使用 P-256。这不是 2027-03-15 Chrome 和 Edge 取消 CA 信任的触发条件。两家厂商另外建议把站点自己的密钥也迁离 P-256。",
			Action:   "下次签发时改用 ECDSA P-384 或 RSA 3072 及以上。更换叶子密钥不能代替更换 P-256 的 CA 链。密钥交换请在 TLS 终端启用混合 X25519MLKEM768。",
		})
	}
	return out
}

func keyFindings(certs []StoredCert) []Finding {
	var weak []string
	var rsa2048 []string
	for _, c := range certs {
		if strings.HasPrefix(c.KeyDetail, "RSA ") && c.Bits > 0 && c.Bits < 2048 {
			weak = append(weak, fmt.Sprintf("%s %s 是 %s", c.Role, emptyDash(c.SubjectCN), c.KeyDetail))
		}
		if strings.HasPrefix(c.KeyDetail, "RSA ") && c.Bits >= 2048 && c.Bits < 3072 {
			rsa2048 = append(rsa2048, fmt.Sprintf("%s %s 是 %s", c.Role, emptyDash(c.SubjectCN), c.KeyDetail))
		}
		if c.KeyDetail == "Ed25519" {
			weak = append(weak, fmt.Sprintf("%s %s 使用 Ed25519，公开 WebPKI 不接受这种站点证书算法", c.Role, emptyDash(c.SubjectCN)))
		}
	}
	var out []Finding
	if len(weak) > 0 {
		out = append(out, Finding{
			Code:     "weak_key",
			Severity: sevCrit,
			Title:    "公钥强度不足",
			Detail:   strings.Join(weak, "；") + "。",
			Action:   "立即更换。RSA 不要低于 2048，新证书优先 ECDSA P-384 或 RSA 3072 及以上。",
		})
	}
	if len(rsa2048) > 0 {
		out = append(out, Finding{
			Code:     "rsa_2048",
			Severity: sevInfo,
			Title:    "RSA 2048 仍可用，但低于 CNSA 1.0",
			Detail:   strings.Join(rsa2048, "；") + "。公开网站目前仍普遍信任 RSA 2048。CNSA 1.0 要求的 RSA 长度是 3072。这不是本次 P-256 CA 截止日期的条件。",
			Action:   "下次计划内更换时可以升到 RSA 3072 或改用 ECDSA P-384。不必为了这一项单独提前作废一张仍被浏览器信任的证书。",
		})
	}
	return out
}

func sigFindings(in Input) []Finding {
	var bad []string
	chain := in.VerifiedChain
	if len(chain) == 0 {
		chain = in.Presented
	}
	for i, c := range chain {
		// 根证书的自签名不参与 TLS 校验。不少仍被信任的旧根用 SHA-1 自签，不能据此要求站点更换。
		if i > 0 && selfIssued(c) {
			continue
		}
		if !weakSignature(c.SignatureAlgorithm) {
			continue
		}
		role := "叶子证书的"
		if i > 0 {
			role = "中间证书的"
		}
		bad = append(bad, fmt.Sprintf("%s签名算法是 %s", role, c.SignatureAlgorithm.String()))
	}
	if len(bad) == 0 {
		return nil
	}
	return []Finding{{
		Code:     "weak_sig",
		Severity: sevCrit,
		Title:    "签名算法已过时",
		Detail:   strings.Join(bad, "；") + "。SHA-1 和 MD5 不应再出现在公开 TLS 链上。",
		Action:   "让 CA 用 SHA-256 或更强的哈希重新签发。优先 SHA-384。",
	}}
}

func kexFinding(in Input) Finding {
	switch {
	case in.Group == "":
		return Finding{Code: "kex", Severity: sevInfo, Title: "没有观察到混合密钥交换", Detail: "本次握手没有椭圆曲线或混合组信息，常见于 TLS 1.2 的 RSA 密钥交换。", Action: "启用 TLS 1.3，并在服务器上打开 X25519MLKEM768。"}
	case in.Hybrid && in.Group == "X25519MLKEM768":
		return Finding{Code: "kex", Severity: sevInfo, Title: "已协商混合 ML-KEM", Detail: "本次握手使用 X25519MLKEM768，与 Chrome 建议的混合密钥交换一致。", Action: "继续保留该配置。它保护的是会话密钥，不能代替证书链上的 CA 密钥更换。"}
	case in.Hybrid:
		return Finding{Code: "kex", Severity: sevInfo, Title: "已协商后量子密钥交换", Detail: "本次握手使用 " + in.Group + "。这是后量子或混合密钥交换。", Action: "可以保留。Chrome 点名建议的混合组是 X25519MLKEM768。它同样不能代替更换 P-256 CA。"}
	default:
		return Finding{Code: "kex", Severity: sevInfo, Title: "本次没有协商到混合 ML-KEM", Detail: "密钥交换是 " + in.Group + "。探测客户端会优先提供混合组；没有选中通常表示服务器未启用，或握手停在 TLS 1.2。", Action: "在 TLS 1.3 终端启用 X25519MLKEM768。这是握手配置，不是重新签发一张证书就能完成的。"}
	}
}

func describeCert(c *x509.Certificate, index int) StoredCert {
	keyDetail, curve, bits, p256 := keyInfo(c.PublicKey)
	self := selfIssued(c)
	role := certRole(index, self)
	ips := make([]string, 0, len(c.IPAddresses))
	for _, ip := range c.IPAddresses {
		ips = append(ips, ip.String())
	}
	return StoredCert{
		Role:       role,
		Subject:    c.Subject.String(),
		SubjectCN:  cnOf(c.Subject),
		Issuer:     c.Issuer.String(),
		IssuerCN:   cnOf(c.Issuer),
		Serial:     hex.EncodeToString(c.SerialNumber.Bytes()),
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
		SigAlgo:    c.SignatureAlgorithm.String(),
		KeyDetail:  keyDetail,
		Curve:      curve,
		Bits:       bits,
		IsCA:       c.IsCA,
		SelfSigned: self,
		P256:       p256,
		SHA256:     fp(c),
		DNSNames:   append([]string(nil), c.DNSNames...),
		IPs:        ips,
	}
}

func keyInfo(pub crypto.PublicKey) (detail, curve string, bits int, p256 bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		curve = k.Curve.Params().Name
		bits = k.Curve.Params().BitSize
		p256 = k.Curve == elliptic.P256()
		if curve == "" {
			curve = fmt.Sprintf("%d-bit", bits)
		}
		return "ECDSA " + curve, curve, bits, p256
	case *rsa.PublicKey:
		bits = k.N.BitLen()
		return fmt.Sprintf("RSA %d", bits), "", bits, false
	case ed25519.PublicKey:
		return "Ed25519", "Ed25519", 256, false
	default:
		return fmt.Sprintf("%T", pub), "", 0, false
	}
}

func weakSignature(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

func weakCipher(name string) bool {
	n := strings.ToUpper(name)
	if n == "" {
		return false
	}
	return strings.Contains(n, "RC4") || strings.Contains(n, "3DES") || strings.Contains(n, "_CBC_") || strings.Contains(n, "NULL") || strings.Contains(n, "EXPORT")
}

func selfIssued(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer)
}

func fp(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func findCert(in Input, sum string) *x509.Certificate {
	for _, c := range in.VerifiedChain {
		if fp(c) == sum {
			return c
		}
	}
	for _, c := range in.Presented {
		if fp(c) == sum {
			return c
		}
	}
	return nil
}

var sctOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

func hasSCT(c *x509.Certificate) bool {
	for _, ext := range c.Extensions {
		if ext.Id.Equal(sctOID) {
			return true
		}
	}
	return false
}

func certRole(index int, self bool) string {
	if index == 0 {
		if self {
			return "自签名"
		}
		return "叶子"
	}
	if self {
		return "根"
	}
	return "中间 CA"
}

func cnOf(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if s := n.String(); s != "" {
		return s
	}
	return "(无名)"
}

func expirySeverity(now, end time.Time, warnDays, critDays int) string {
	if !end.After(now) {
		return sevCrit
	}
	if !end.After(now.Add(time.Duration(critDays) * 24 * time.Hour)) {
		return sevCrit
	}
	if !end.After(now.Add(time.Duration(warnDays) * 24 * time.Hour)) {
		return sevWarn
	}
	return ""
}

func daysUntil(now, t time.Time) int {
	if t.Before(now) {
		d := now.Sub(t)
		days := int(d / (24 * time.Hour))
		if d%(24*time.Hour) != 0 {
			days++
		}
		if days == 0 {
			days = 1
		}
		return -days
	}
	return int(t.Sub(now) / (24 * time.Hour))
}

func expiryLabel(now, t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	d := t.Sub(now)
	if d < 0 {
		hours := int((-d).Hours())
		if hours < 24 {
			return "已过期"
		}
		return fmt.Sprintf("已过期 %d 天", hours/24)
	}
	hours := int(d.Hours())
	if hours < 24 {
		return "不足 1 天"
	}
	return fmt.Sprintf("剩余 %d 天", hours/24)
}

func worse(a, b string) string {
	rank := map[string]int{"": 0, sevInfo: 1, sevWarn: 2, sevCrit: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func rollup(findings []Finding) string {
	sev := statusOK
	for _, f := range findings {
		switch f.Severity {
		case sevCrit:
			return statusCrit
		case sevWarn:
			sev = statusWarn
		}
	}
	return sev
}

func sortFindings(fs []Finding) {
	rankSev := map[string]int{sevCrit: 0, sevWarn: 1, sevInfo: 2}
	rankCode := map[string]int{
		"hostname": 1, "expiry_leaf": 2, "not_yet_valid": 3, "expiry_chain": 4,
		"p256_ca": 5, "untrusted": 6, "self_signed": 7, "weak_sig": 8, "weak_key": 9,
		"chain_incomplete": 10, "tls_old": 11, "cipher_weak": 12, "replaced": 13,
		"p256_leaf": 20, "rsa_2048": 21, "tls_12": 22, "kex": 23, "ocsp": 24, "sct": 25,
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if rankSev[fs[i].Severity] != rankSev[fs[j].Severity] {
			return rankSev[fs[i].Severity] < rankSev[fs[j].Severity]
		}
		return rankCode[fs[i].Code] < rankCode[fs[j].Code]
	})
}

func limitRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(无名)"
	}
	return s
}
