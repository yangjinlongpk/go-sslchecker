package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testSerial atomic.Int64

func TestP256CAIsTheBrowserTrigger(t *testing.T) {
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	leafKey := ecdsaKey(t, elliptic.P384())
	midKey := ecdsaKey(t, elliptic.P256())
	rootKey := ecdsaKey(t, elliptic.P384())
	root := issue(t, caTemplate("Test Root", now, 800), nil, rootKey, rootKey)
	mid := issue(t, caTemplate("P256 Intermediate", now, 400), root, midKey, rootKey)
	leaf := issue(t, leafTemplate("www.example.com", now, 120), mid, leafKey, midKey)
	res := Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14,
		HostnameOK: true, VerifiedChain: []*x509.Certificate{leaf, mid, root},
		TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Hybrid: true,
	})
	if res.Status != statusCrit {
		t.Fatalf("status %s, want crit", res.Status)
	}
	f := mustFinding(t, res, "p256_ca")
	if f.Severity != sevCrit {
		t.Fatalf("severity %s", f.Severity)
	}
	if !strings.Contains(f.Detail, "2027-03-15") || !strings.Contains(f.Detail, "不是站点叶子证书的密钥") {
		t.Fatalf("detail lost the distinction: %s", f.Detail)
	}
	if !strings.Contains(f.Detail, "按截止日期更换") {
		t.Fatalf("leaf outlives the deadline and the finding should say so: %s", f.Detail)
	}
	if hasCode(res, "p256_leaf") {
		t.Fatal("P-384 leaf was marked as P-256")
	}
	if res.Certs[0].Role != "叶子" || res.Certs[1].Role != "中间 CA" || res.Certs[2].Role != "根" {
		t.Fatalf("roles %s %s %s", res.Certs[0].Role, res.Certs[1].Role, res.Certs[2].Role)
	}
	if !res.Certs[1].P256 || res.Certs[0].P256 || res.Certs[2].P256 {
		t.Fatal("P-256 flag is on the wrong certificate")
	}
}

func TestLeafP256DoesNotChangeStatus(t *testing.T) {
	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	leafKey := ecdsaKey(t, elliptic.P256())
	midKey := ecdsaKey(t, elliptic.P384())
	rootKey := ecdsaKey(t, elliptic.P384())
	root := issue(t, caTemplate("Root", now, 800), nil, rootKey, rootKey)
	mid := issue(t, caTemplate("P384 Intermediate", now, 400), root, midKey, rootKey)
	leaf := issue(t, leafTemplate("www.example.com", now, 40), mid, leafKey, midKey)
	res := Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14,
		HostnameOK: true, VerifiedChain: []*x509.Certificate{leaf, mid, root},
		TLSVersion: "TLS 1.3", Group: "X25519", Hybrid: false,
	})
	if hasCode(res, "p256_ca") {
		t.Fatal("leaf P-256 was treated as a CA distrust")
	}
	f := mustFinding(t, res, "p256_leaf")
	if f.Severity != sevInfo {
		t.Fatalf("leaf finding severity %s", f.Severity)
	}
	if res.Status != statusOK {
		t.Fatalf("status %s, want ok; findings %#v", res.Status, codes(res))
	}
}

func TestP256CAFarFromDeadlineIsWarn(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leafKey := ecdsaKey(t, elliptic.P384())
	midKey := ecdsaKey(t, elliptic.P256())
	rootKey := ecdsaKey(t, elliptic.P384())
	root := issue(t, caTemplate("Root", now, 900), nil, rootKey, rootKey)
	mid := issue(t, caTemplate("P256 Intermediate", now, 500), root, midKey, rootKey)
	leaf := issue(t, leafTemplate("www.example.com", now, 30), mid, leafKey, midKey)
	res := Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14, HostnameOK: true,
		VerifiedChain: []*x509.Certificate{leaf, mid, root}, TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Hybrid: true,
	})
	f := mustFinding(t, res, "p256_ca")
	if f.Severity != sevWarn {
		t.Fatalf("severity %s, want warn", f.Severity)
	}
}

func TestExpiryHostnameAndWeakKey(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	key := rsaKey(t, 1024)
	parentKey := ecdsaKey(t, elliptic.P384())
	root := issue(t, caTemplate("Root", now, 400), nil, parentKey, parentKey)
	leafTmpl := leafTemplate("other.example", now.Add(-10*24*time.Hour), 5)
	leaf := issue(t, leafTmpl, root, key, parentKey)
	res := Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14, HostnameOK: false,
		VerifiedChain: []*x509.Certificate{leaf, root}, TLSVersion: "TLS 1.0", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	})
	if res.Status != statusCrit {
		t.Fatalf("status %s", res.Status)
	}
	for _, code := range []string{"hostname", "expiry_leaf", "weak_key", "tls_old", "cipher_weak"} {
		if !hasCode(res, code) {
			t.Fatalf("missing %s in %#v", code, codes(res))
		}
	}
}

func TestRootSHA1SelfSignatureIsNotAnOutage(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	leafKey := ecdsaKey(t, elliptic.P384())
	rootKey := ecdsaKey(t, elliptic.P384())
	root := issue(t, caTemplate("Legacy Root", now, 800), nil, rootKey, rootKey)
	leaf := issue(t, leafTemplate("www.example.com", now, 40), root, leafKey, rootKey)
	root.SignatureAlgorithm = x509.SHA1WithRSA
	res := Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14, HostnameOK: true,
		VerifiedChain: []*x509.Certificate{leaf, root}, TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Hybrid: true,
	})
	if hasCode(res, "weak_sig") {
		t.Fatal("trust anchor self-signature was treated as a site outage")
	}
	if res.Certs[1].Role != "根" {
		t.Fatalf("role %s", res.Certs[1].Role)
	}
	root.SignatureAlgorithm = x509.SHA256WithRSA
	midKey := ecdsaKey(t, elliptic.P384())
	mid := issue(t, caTemplate("SHA1 Intermediate", now, 400), root, midKey, rootKey)
	mid.SignatureAlgorithm = x509.SHA1WithRSA
	leaf2 := issue(t, leafTemplate("www.example.com", now, 40), mid, leafKey, midKey)
	res = Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14, HostnameOK: true,
		VerifiedChain: []*x509.Certificate{leaf2, mid, root}, TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Hybrid: true,
	})
	if !hasCode(res, "weak_sig") {
		t.Fatal("SHA-1 on an intermediate was ignored")
	}
}

func TestReplacedFingerprintIsInfo(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	key := ecdsaKey(t, elliptic.P384())
	rootKey := ecdsaKey(t, elliptic.P384())
	root := issue(t, caTemplate("Root", now, 400), nil, rootKey, rootKey)
	leaf := issue(t, leafTemplate("www.example.com", now, 40), root, key, rootKey)
	res := Analyze(Input{
		Host: "www.example.com", Now: now, WarnDays: 30, CritDays: 14, HostnameOK: true,
		PrevFingerprint: "abc", VerifiedChain: []*x509.Certificate{leaf, root},
		TLSVersion: "TLS 1.3", Group: "X25519MLKEM768", Hybrid: true,
	})
	f := mustFinding(t, res, "replaced")
	if f.Severity != sevInfo || res.Status != statusOK {
		t.Fatalf("status %s severity %s", res.Status, f.Severity)
	}
}

func ecdsaKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func caTemplate(cn string, now time.Time, days int) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(testSerial.Add(1)),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func leafTemplate(dns string, notBefore time.Time, days int) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(testSerial.Add(1)),
		Subject:      pkix.Name{CommonName: dns},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(time.Duration(days) * 24 * time.Hour),
		DNSNames:     []string{dns},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func issue(t *testing.T, tmpl, parent *x509.Certificate, subjectKey, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
		issuerKey = subjectKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, subjectKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustFinding(t *testing.T, res Result, code string) Finding {
	t.Helper()
	for _, f := range res.Findings {
		if f.Code == code {
			return f
		}
	}
	t.Fatalf("missing finding %s in %#v", code, codes(res))
	return Finding{}
}

func hasCode(res Result, code string) bool {
	for _, f := range res.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func codes(res Result) []string {
	out := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		out = append(out, f.Severity+":"+f.Code)
	}
	return out
}
