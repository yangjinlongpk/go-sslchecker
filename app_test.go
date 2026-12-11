package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTargets(t *testing.T) {
	item, err := parseTarget("Example.COM", 443)
	if err != nil || item.Host != "example.com" || item.Port != 443 {
		t.Fatalf("%+v %v", item, err)
	}
	item, err = parseTarget("example.com:8443", 443)
	if err != nil || item.Port != 8443 {
		t.Fatalf("%+v %v", item, err)
	}
	if _, err := parseTarget("*.example.com", 443); err == nil {
		t.Fatal("wildcard accepted")
	}
	if _, err := parseTarget("https://example.com", 443); err == nil {
		t.Fatal("url accepted")
	}
	item, err = parseTarget("[::1]:443", 80)
	if err != nil || item.Host != "::1" || item.Port != 443 {
		t.Fatalf("%+v %v", item, err)
	}
	items, errs := parseLines("# c\nexample.com\nexample.com\n", 443)
	if len(errs) != 0 || len(items) != 1 {
		t.Fatalf("items %#v errs %#v", items, errs)
	}
}

func TestBackupRestore(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddDomain("one.example", 443, ""); err != nil {
		t.Fatal(err)
	}
	path, err := store.Backup(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddDomain("two.example", 443, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.Restore(path); err != nil {
		t.Fatal(err)
	}
	list, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Host != "one.example" {
		t.Fatalf("after restore: %#v", list)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestListOrdersByRemainingDays(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ids := map[string]int64{}
	for _, host := range []string{"later.example", "none.example", "soon.example", "expired.example"} {
		id, err := store.AddDomain(host, 443, "")
		if err != nil {
			t.Fatal(err)
		}
		ids[host] = id
	}
	save := func(host string, after time.Time) {
		t.Helper()
		res := Result{
			Status: statusOK, CheckedAt: now, HasLeaf: true, NotAfter: after,
			Issuer: "CA", Subject: host, Fingerprint: "fp", TLSVersion: "TLS 1.3", DaysLeft: 1,
		}
		if err := store.CommitCheck(ids[host], host+":443", res, nil); err != nil {
			t.Fatal(err)
		}
	}
	save("expired.example", now.Add(-48*time.Hour))
	save("soon.example", now.Add(48*time.Hour))
	save("later.example", now.Add(40*24*time.Hour))
	list, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range list {
		got = append(got, d.Host)
	}
	want := []string{"expired.example", "soon.example", "later.example", "none.example"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order %v", got)
	}
}

func TestListenRequiresPassword(t *testing.T) {
	if err := listenAllowed("127.0.0.1:8787", false); err != nil {
		t.Fatal(err)
	}
	if err := listenAllowed("0.0.0.0:8787", false); err == nil {
		t.Fatal("public listen without a password was allowed")
	}
	if err := listenAllowed("0.0.0.0:8787", true); err != nil {
		t.Fatal(err)
	}
}

func TestWebFlow(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	initial, err := store.EnsureInitialPassword()
	if err != nil || initial == "" {
		t.Fatal(err)
	}
	app, err := newApp(store, "127.0.0.1:8787", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	client := newClient(t)
	finishInitialLogin(t, app, client, srv.URL, initial, "correct-horse")
	body := getOK(t, client, srv.URL+"/")
	if !strings.Contains(body, "go-sslchecker") || !strings.Contains(body, "2027-03-15") {
		t.Fatalf("dashboard missing policy text: %.200s", body)
	}
	advice := getOK(t, client, srv.URL+"/advice")
	for _, s := range []string{"不是站点自己那张叶子证书", "Mozilla", "Apple", "X25519MLKEM768"} {
		if !strings.Contains(advice, s) {
			t.Fatalf("advice missing %s", s)
		}
	}
	if strings.Contains(advice, "Apple 将于") {
		t.Fatal("advice invented an Apple deadline")
	}

	addr, closeTLS := testP256Server(t)
	defer closeTLS()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	newPage := getOK(t, client, srv.URL+"/domains/new")
	token := csrfToken(t, newPage)
	resp, err := client.PostForm(srv.URL+"/domains", map[string][]string{
		"csrf": {token}, "hosts": {host}, "port": {port},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create status %d", resp.StatusCode)
	}
	home := getOK(t, client, srv.URL+"/")
	if !strings.Contains(home, "<th>解析 IP</th>") {
		t.Fatal("overview is missing the resolved IP column")
	}
	id := regexp.MustCompile(`/domains/(\d+)`).FindStringSubmatch(home)
	if id == nil {
		t.Fatalf("domain was not listed: %s", home)
	}
	detail := getOK(t, client, srv.URL+"/domains/"+id[1])
	token = csrfToken(t, detail)
	resp, err = client.PostForm(srv.URL+"/domains/"+id[1]+"/check", map[string][]string{"csrf": {token}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	detail = getOK(t, client, srv.URL+"/domains/"+id[1])
	if !strings.Contains(detail, "P-256") || !strings.Contains(detail, "证书链里有 ECDSA P-256 的 CA") {
		t.Fatalf("detail did not report the P-256 CA:\n%s", detail)
	}
	if !strings.Contains(detail, `class="mono ips">127.0.0.1</b>`) {
		t.Fatalf("detail did not show the resolved IP:\n%s", detail)
	}

	before := getOK(t, client, srv.URL+"/")
	saved := regexp.MustCompile(`href="/domains/[0-9]+"`).FindAllString(before, -1)
	if len(saved) != 1 {
		t.Fatalf("expected one saved domain before a one-off check: %s", before)
	}
	if !strings.Contains(before, `class="wide"`) || !strings.Contains(before, `action="/domains/`+id[1]+`/check"`) || !strings.Contains(before, `name="next" value="/"`) {
		t.Fatal("overview list is missing a per-row check or full-width layout")
	}
	if !strings.Contains(before, `class="mono ips">127.0.0.1</td>`) {
		t.Fatal("overview did not show the resolved IP")
	}
	token = csrfToken(t, before)
	resp, err = client.PostForm(srv.URL+"/domains/"+id[1]+"/check", map[string][]string{
		"csrf": {token}, "next": {"/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("row check redirect %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, err = client.PostForm(srv.URL+"/domains/"+id[1]+"/check", map[string][]string{
		"csrf": {token}, "next": {"https://evil.example/phish"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/domains/"+id[1] {
		t.Fatalf("row check followed an external next: %s", resp.Header.Get("Location"))
	}
	probePage := getOK(t, client, srv.URL+"/check")
	if !strings.Contains(probePage, "不写入监控列表") || !strings.Contains(before, "检测一个域名") {
		t.Fatal("one-off check page or dashboard link missing")
	}
	token = csrfToken(t, probePage)
	resp, err = client.PostForm(srv.URL+"/check", map[string][]string{
		"csrf": {token}, "host": {host}, "port": {port},
	})
	if err != nil {
		t.Fatal(err)
	}
	probeBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(probeBody), "证书链里有 ECDSA P-256 的 CA") || !strings.Contains(string(probeBody), "没有保存") {
		t.Fatalf("one-off check %d\n%s", resp.StatusCode, probeBody)
	}
	if !strings.Contains(string(probeBody), `class="mono ips">127.0.0.1</b>`) {
		t.Fatal("one-off check did not show the resolved IP")
	}
	if !strings.Contains(string(probeBody), "加入监控") {
		t.Fatal("one-off result cannot be saved")
	}
	after := getOK(t, client, srv.URL+"/")
	if len(regexp.MustCompile(`href="/domains/[0-9]+"`).FindAllString(after, -1)) != 1 {
		t.Fatalf("one-off check wrote a domain: %s", after)
	}
	token = csrfToken(t, getOK(t, client, srv.URL+"/check"))
	resp, err = client.PostForm(srv.URL+"/check", map[string][]string{
		"csrf": {token}, "host": {"https://example.com"}, "port": {"443"},
	})
	if err != nil {
		t.Fatal(err)
	}
	badBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(badBody), "不要写协议") {
		t.Fatalf("bad target %d\n%s", resp.StatusCode, badBody)
	}
	resp, err = client.PostForm(srv.URL+"/check", map[string][]string{
		"csrf": {token}, "host": {"one.example\ntwo.example"}, "port": {"443"},
	})
	if err != nil {
		t.Fatal(err)
	}
	multiBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(multiBody), "只接受一个域名") {
		t.Fatalf("multi target %d\n%s", resp.StatusCode, multiBody)
	}

	backups := getOK(t, client, srv.URL+"/backups")
	token = csrfToken(t, backups)
	resp, err = client.PostForm(srv.URL+"/backups", map[string][]string{"csrf": {token}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	backups = getOK(t, client, srv.URL+"/backups")
	name := regexp.MustCompile(`sslchecker-\d{8}-\d{6}\.db`).FindString(backups)
	if name == "" {
		t.Fatalf("backup not listed: %s", backups)
	}
	resp, err = client.Get(srv.URL + "/backups/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("download %d", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(got), "SQLite format 3") {
		t.Fatal("download is not a sqlite file")
	}

	settings := getOK(t, client, srv.URL+"/settings")
	token = csrfToken(t, settings)
	resp, err = client.PostForm(srv.URL+"/settings/password", map[string][]string{
		"csrf": {token}, "current": {"correct-horse"}, "password": {"correct-horse-2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	locked, _ := cookiejar.New(nil)
	other := &http.Client{Jar: locked, CheckRedirect: client.CheckRedirect}
	resp, err = other.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/login") {
		t.Fatalf("expected login redirect, got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func testP256Server(t *testing.T) (string, func()) {
	t.Helper()
	now := time.Now().Add(-time.Hour)
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	midKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := issue(t, caTemplate("Test Root", now, 400), nil, rootKey, rootKey)
	mid := issue(t, caTemplate("Test P256 CA", now, 200), root, midKey, rootKey)
	leafTmpl := leafTemplate("127.0.0.1", now, 30)
	leafTmpl.DNSNames = nil
	leafTmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	leaf := issue(t, leafTmpl, mid, leafKey, midKey)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leaf.Raw, mid.Raw},
			PrivateKey:  leafKey,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func captchaAnswer(t *testing.T, app *App, jar http.CookieJar, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range jar.Cookies(u) {
		req.AddCookie(c)
	}
	s, ok := app.readSession(req)
	if !ok || s.CaptchaID == "" {
		t.Fatal("no captcha session")
	}
	app.captchaMu.Lock()
	slot, found := app.captchas[s.CaptchaID]
	app.captchaMu.Unlock()
	if !found {
		t.Fatal("captcha missing")
	}
	return slot.answer
}

func finishInitialLogin(t *testing.T, app *App, client *http.Client, base, current, next string) {
	t.Helper()
	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/login") {
		t.Fatalf("unauthenticated home: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	loc := postLogin(t, app, client, base, current, "")
	if !strings.Contains(loc, "/account/password") {
		t.Fatalf("expected forced password change, got %s", loc)
	}
	page := getOK(t, client, base+"/account/password")
	resp, err = client.PostForm(base+"/account/password", map[string][]string{
		"csrf": {csrfToken(t, page)}, "current": {current}, "password": {next}, "confirm": {next},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("password change: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func postLogin(t *testing.T, app *App, client *http.Client, base, password, otp string) string {
	t.Helper()
	page := getOK(t, client, base+"/login")
	resp, err := client.Get(base + "/login/captcha")
	if err != nil {
		t.Fatal(err)
	}
	png, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("captcha image %d", resp.StatusCode)
	}
	answer := captchaAnswer(t, app, client.Jar, base+"/login")
	for _, c := range resp.Cookies() {
		payload, _, ok := strings.Cut(c.Value, ".")
		if !ok {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			continue
		}
		var fields map[string]any
		if json.Unmarshal(raw, &fields) != nil {
			continue
		}
		for _, v := range fields {
			if v == answer {
				t.Fatal("captcha answer leaked into the cookie")
			}
		}
	}
	form := map[string][]string{
		"csrf": {csrfToken(t, page)}, "password": {password}, "captcha": {answer},
	}
	if otp != "" {
		form["otp"] = []string{otp}
	}
	resp, err = client.PostForm(base+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func getOK(t *testing.T, client *http.Client, url string) string {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s -> %d\n%s", url, resp.StatusCode, b)
	}
	return string(b)
}

func csrfToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("csrf missing in %.300s", body)
	}
	return m[1]
}

func TestDialFindsP256CA(t *testing.T) {
	addr, done := testP256Server(t)
	defer done()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := CheckHost(ctx, host, port, time.Now(), 30, 14, "")
	if !hasCode(res, "p256_ca") {
		t.Fatalf("live check missed p256 CA: %s %#v", res.Error, codes(res))
	}
	if res.Status != statusCrit {
		t.Fatalf("status %s", res.Status)
	}
	if formatResolved(res.ResolvedIPs, res.PeerIP) != "127.0.0.1" {
		t.Fatalf("resolved %v peer %q", res.ResolvedIPs, res.PeerIP)
	}
}

func TestResolveHostSortsAndDedupes(t *testing.T) {
	orig := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = orig })
	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host != "sorted.example" {
			t.Fatalf("lookup %s", host)
		}
		return []net.IPAddr{
			{IP: net.ParseIP("2001:db8::10")},
			{IP: net.ParseIP("192.0.2.10")},
			{IP: net.ParseIP("192.0.2.2")},
			{IP: net.ParseIP("192.0.2.10")},
		}, nil
	}
	got := resolveHostIPs(context.Background(), "sorted.example")
	if strings.Join(got, ",") != "192.0.2.2,192.0.2.10,2001:db8::10" {
		t.Fatalf("%v", got)
	}
	if strings.Join(resolveHostIPs(context.Background(), "192.0.2.8"), ",") != "192.0.2.8" {
		t.Fatal("literal host was looked up or rewritten")
	}
	if formatResolved(got, "192.0.2.10") != "192.0.2.10（最近）\n192.0.2.2\n2001:db8::10" {
		t.Fatalf("%q", formatResolved(got, "192.0.2.10"))
	}
	if formatResolved(nil, "") != "—" || formatResolved([]string{"192.0.2.8"}, "192.0.2.8") != "192.0.2.8" {
		t.Fatal("single address was annotated")
	}
}

func TestIPLiteralRecordedWhenDialFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := CheckHost(ctx, host, port, time.Now(), 30, 14, "")
	if res.Status != statusError {
		t.Fatalf("status %s %s", res.Status, res.Error)
	}
	if strings.Join(res.ResolvedIPs, ",") != "127.0.0.1" {
		t.Fatalf("%v", res.ResolvedIPs)
	}
}

func TestResolvedIPsFollowLatestLookup(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	id, err := store.AddDomain("ips.example", 443, "")
	if err != nil {
		t.Fatal(err)
	}
	okRes := Result{
		Status: statusOK, CheckedAt: time.Now(), HasLeaf: true, Fingerprint: "fp",
		Issuer: "Kept CA", Subject: "ips.example", NotAfter: time.Now().Add(time.Hour), DaysLeft: 1,
		TLSVersion: "TLS 1.3", ResolvedIPs: []string{"192.0.2.10", "2001:db8::5"}, PeerIP: "2001:db8::5",
	}
	if err := store.CommitCheck(id, "ips.example:443", okRes, nil); err != nil {
		t.Fatal(err)
	}
	app, err := newApp(store, "127.0.0.1:8787", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.Domain(id)
	if err != nil {
		t.Fatal(err)
	}
	if d.LastIPs != "192.0.2.10,2001:db8::5" || d.LastPeer != "2001:db8::5" {
		t.Fatalf("%+v", d)
	}
	want := "2001:db8::5（最近）\n192.0.2.10"
	body, err := app.detailBody(d)
	if err != nil || body.IPs != want || body.Issuer != "Kept CA" {
		t.Fatalf("%v %+v", err, body)
	}
	dash, err := app.dashBody()
	if err != nil || len(dash.Rows) != 1 || dash.Rows[0].IPs != want {
		t.Fatalf("%v %+v", err, dash.Rows)
	}
	errRes := Result{Status: statusError, Error: "超时", CheckedAt: time.Now().Add(time.Second)}
	if err := store.CommitCheck(id, "ips.example:443", errRes, nil); err != nil {
		t.Fatal(err)
	}
	d, err = store.Domain(id)
	if err != nil || d.LastStatus != statusOK || d.LastIssuer != "Kept CA" || d.LastIPs != "192.0.2.10,2001:db8::5" {
		t.Fatalf("%v %+v", err, d)
	}
	errRes.ResolvedIPs = []string{"192.0.2.20"}
	errRes.PeerIP = "192.0.2.20"
	errRes.CheckedAt = time.Now().Add(2 * time.Second)
	if err := store.CommitCheck(id, "ips.example:443", errRes, nil); err != nil {
		t.Fatal(err)
	}
	d, err = store.Domain(id)
	if err != nil || d.LastStatus != statusOK || d.LastIssuer != "Kept CA" || d.LastIPs != "192.0.2.20" || d.LastPeer != "192.0.2.20" {
		t.Fatalf("%v %+v", err, d)
	}
	latest, ok, err := store.LatestCheck(id)
	if err != nil || !ok || latest.Status != statusError || strings.Join(latest.ResolvedIPs, ",") != "192.0.2.20" || latest.PeerIP != "192.0.2.20" {
		t.Fatalf("%v %v %+v", ok, err, latest)
	}
	prev, ok, err := store.LatestSuccess(id)
	if err != nil || !ok || strings.Join(prev.ResolvedIPs, ",") != "192.0.2.10,2001:db8::5" {
		t.Fatalf("%v %v %+v", ok, err, prev)
	}
	body, err = app.detailBody(d)
	if err != nil || !body.Kept || body.Issuer != "Kept CA" || body.IPs != "192.0.2.20" {
		t.Fatalf("%v %+v", err, body)
	}
	dash, err = app.dashBody()
	if err != nil || dash.Rows[0].IPs != "192.0.2.20" {
		t.Fatalf("%v %+v", err, dash.Rows)
	}
	rec := httptest.NewRecorder()
	app.render(rec, "domain.html", page{Title: "ips.example", Body: body})
	html := rec.Body.String()
	if !strings.Contains(html, "解析 IP") || !strings.Contains(html, "192.0.2.20") {
		t.Fatalf("detail page:\n%s", html)
	}
	rec = httptest.NewRecorder()
	dashBody, err := app.dashBody()
	if err != nil {
		t.Fatal(err)
	}
	app.render(rec, "dashboard.html", page{Title: "总览", Nav: "home", Body: dashBody})
	html = rec.Body.String()
	if !strings.Contains(html, "<th>解析 IP</th>") || !strings.Contains(html, "192.0.2.20") {
		t.Fatalf("overview:\n%s", html)
	}
}

func TestOldDatabaseGainsResolvedIPs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sslchecker.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	schema := `
CREATE TABLE domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 443,
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_status TEXT NOT NULL DEFAULT '',
  last_checked_at TEXT NOT NULL DEFAULT '',
  last_not_after TEXT NOT NULL DEFAULT '',
  last_days_left INTEGER,
  last_fingerprint TEXT NOT NULL DEFAULT '',
  last_issuer TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT '',
  last_flags TEXT NOT NULL DEFAULT '',
  last_tls TEXT NOT NULL DEFAULT '',
  last_group TEXT NOT NULL DEFAULT '',
  last_notify_at TEXT NOT NULL DEFAULT '',
  last_notify_sig TEXT NOT NULL DEFAULT '',
  UNIQUE(host, port)
);
CREATE TABLE checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  checked_at TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  tls_version TEXT NOT NULL DEFAULT '',
  cipher TEXT NOT NULL DEFAULT '',
  alpn TEXT NOT NULL DEFAULT '',
  group_name TEXT NOT NULL DEFAULT '',
  hybrid INTEGER NOT NULL DEFAULT 0,
  ocsp_stapled INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  verify_error TEXT NOT NULL DEFAULT '',
  days_left INTEGER,
  not_after TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  issuer TEXT NOT NULL DEFAULT '',
  chain_json TEXT NOT NULL DEFAULT '[]',
  findings_json TEXT NOT NULL DEFAULT '[]'
);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	id, err := store.AddDomain("old.example", 443, "")
	if err != nil {
		t.Fatal(err)
	}
	res := Result{
		Status: statusOK, CheckedAt: time.Now(), HasLeaf: true, ResolvedIPs: []string{"198.51.100.8"}, PeerIP: "198.51.100.8",
	}
	if err := store.CommitCheck(id, "old.example:443", res, nil); err != nil {
		t.Fatal(err)
	}
	d, err := store.Domain(id)
	if err != nil || d.LastIPs != "198.51.100.8" || d.LastPeer != "198.51.100.8" {
		t.Fatalf("%v %+v", err, d)
	}
}

func TestScanOrderRetryAndKeep(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	app, err := newApp(store, "127.0.0.1:8787", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	badID, err := store.AddDomain("bad.example", 443, "")
	if err != nil {
		t.Fatal(err)
	}
	goodID, err := store.AddDomain("good.example", 443, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetWebhook("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"); err != nil {
		t.Fatal(err)
	}
	origCheck, origSend := checkHostFn, sendNotifyFn
	t.Cleanup(func() {
		checkHostFn = origCheck
		sendNotifyFn = origSend
	})
	mode := "split"
	var calls []string
	checkHostFn = func(ctx context.Context, host string, port int, now time.Time, warnDays, critDays int, prev string) Result {
		calls = append(calls, host)
		if mode == "down" || host == "bad.example" {
			return Result{Status: statusError, Error: "连接被拒绝", CheckedAt: now}
		}
		return Result{
			Status: statusOK, Fingerprint: "fp-good", Subject: "good.example", Issuer: "Test CA",
			HasLeaf: true, NotAfter: now.Add(90 * 24 * time.Hour), CheckedAt: now, TLSVersion: "TLS 1.3", DaysLeft: 90,
		}
	}
	var sent []string
	sendNotifyFn = func(ctx context.Context, webhook, content string) (string, error) {
		sent = append(sent, content)
		return "ok", nil
	}

	app.scan(context.Background())
	if strings.Join(calls, ",") != "bad.example,bad.example,good.example" {
		t.Fatalf("order %v", calls)
	}
	bad, err := store.Domain(badID)
	if err != nil {
		t.Fatal(err)
	}
	if bad.FailStreak != 1 || bad.LastStatus != statusError {
		t.Fatalf("after one round %+v", bad)
	}
	good, err := store.Domain(goodID)
	if err != nil {
		t.Fatal(err)
	}
	if good.LastStatus != statusOK || good.LastIssuer != "Test CA" || good.FailStreak != 0 {
		t.Fatalf("good %+v", good)
	}
	if len(sent) != 0 {
		t.Fatalf("notified too early: %v", sent)
	}

	calls = nil
	app.scan(context.Background())
	bad, _ = store.Domain(badID)
	if bad.FailStreak != 2 || len(sent) != 0 || strings.Join(calls, ",") != "good.example,bad.example,bad.example" {
		t.Fatalf("second round streak %d sent %d calls %v", bad.FailStreak, len(sent), calls)
	}

	app.scan(context.Background())
	bad, _ = store.Domain(badID)
	if bad.FailStreak != 3 || len(sent) != 1 || !strings.Contains(sent[0], "bad.example") || !strings.Contains(sent[0], "检测连续失败") {
		t.Fatalf("third round streak %d sent %v", bad.FailStreak, sent)
	}

	mode = "down"
	app.scan(context.Background())
	good, _ = store.Domain(goodID)
	if good.LastStatus != statusOK || good.LastIssuer != "Test CA" || good.LastFingerprint != "fp-good" || good.FailStreak != 1 || good.LastError != "连接被拒绝" {
		t.Fatalf("kept success %+v", good)
	}
	bad, _ = store.Domain(badID)
	if bad.FailStreak != 4 || len(sent) != 1 {
		t.Fatalf("quiet repeat streak %d sent %d", bad.FailStreak, len(sent))
	}
	body, err := app.detailBody(good)
	if err != nil {
		t.Fatal(err)
	}
	if !body.Kept || body.Issuer != "Test CA" || body.KeptError != "连接被拒绝" || body.FailStreak != 1 {
		t.Fatalf("detail %+v", body)
	}
	rec := httptest.NewRecorder()
	app.render(rec, "domain.html", page{Title: "good.example", Body: body})
	if !strings.Contains(rec.Body.String(), "下面仍是") || !strings.Contains(rec.Body.String(), "Test CA") {
		t.Fatalf("page did not keep the last success:\n%s", rec.Body.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	calls = nil
	checkHostFn = func(ctx context.Context, host string, port int, now time.Time, warnDays, critDays int, prev string) Result {
		calls = append(calls, host)
		cancel()
		return Result{Status: statusError, Error: "中断", CheckedAt: now}
	}
	app.scan(ctx)
	if len(calls) != 1 {
		t.Fatalf("interrupted scan retried or continued: %v", calls)
	}
	bad, _ = store.Domain(badID)
	if bad.FailStreak != 4 || bad.LastError == "中断" {
		t.Fatalf("interrupt was recorded %+v", bad)
	}
}

func TestFailureKeepsLastSuccess(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	id, err := store.AddDomain("keep.example", 443, "")
	if err != nil {
		t.Fatal(err)
	}
	okRes := Result{
		Status: statusOK, CheckedAt: time.Now(), HasLeaf: true, Fingerprint: "abc",
		Issuer: "Kept CA", Subject: "keep.example", NotAfter: time.Now().Add(time.Hour), DaysLeft: 1, TLSVersion: "TLS 1.3",
	}
	if err := store.CommitCheck(id, "keep.example:443", okRes, nil); err != nil {
		t.Fatal(err)
	}
	errRes := Result{Status: statusError, Error: "超时", CheckedAt: time.Now()}
	for i := 0; i < 95; i++ {
		errRes.CheckedAt = time.Now().Add(time.Duration(i) * time.Millisecond)
		if err := store.CommitCheck(id, "keep.example:443", errRes, nil); err != nil {
			t.Fatal(err)
		}
	}
	d, err := store.Domain(id)
	if err != nil {
		t.Fatal(err)
	}
	if d.LastStatus != statusOK || d.LastIssuer != "Kept CA" || d.FailStreak != 95 || d.LastError != "超时" {
		t.Fatalf("%+v", d)
	}
	prev, ok, err := store.LatestSuccess(id)
	if err != nil || !ok || prev.Issuer != "Kept CA" {
		t.Fatalf("success %v %+v %v", ok, prev, err)
	}
	latest, ok, err := store.LatestCheck(id)
	if err != nil || !ok || latest.Status != statusError {
		t.Fatalf("latest %v %+v %v", ok, latest, err)
	}
}

func TestAsyncPostStaysOnPage(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	initial, err := store.EnsureInitialPassword()
	if err != nil || initial == "" {
		t.Fatal(err)
	}
	app, err := newApp(store, "127.0.0.1:8787", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	client := newClient(t)

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/scan", strings.NewReader("csrf=x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-SSL-Async", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
		t.Fatalf("anonymous async %d %s %s", resp.StatusCode, resp.Header.Get("Location"), raw)
	}
	var denied asyncBody
	if json.Unmarshal(raw, &denied) != nil || denied.Location != "/login" || denied.OK {
		t.Fatalf("anonymous payload %s", raw)
	}

	finishInitialLogin(t, app, client, srv.URL, initial, "correct-horse")
	home := getOK(t, client, srv.URL+"/")
	if !strings.Contains(home, `src="/static/app.js"`) {
		t.Fatal("page is missing the async script")
	}
	status, payload := postAsync(t, client, srv.URL+"/scan", url.Values{"csrf": {csrfToken(t, home)}})
	if status != 200 || payload.Location != "/" || !strings.Contains(payload.Message, "已开始检测") {
		t.Fatalf("scan async %d %+v", status, payload)
	}
	partial := getPartial(t, client, srv.URL+"/")
	if strings.Contains(partial, "<html") || strings.Contains(partial, "<!DOCTYPE") || !strings.Contains(partial, payload.Message) {
		t.Fatalf("partial home:\n%s", partial)
	}

	checkPage := getOK(t, client, srv.URL+"/check")
	status, payload = postAsync(t, client, srv.URL+"/check", url.Values{
		"csrf": {csrfToken(t, checkPage)}, "host": {"https://example.com"}, "port": {"443"},
	})
	if status != 200 || payload.Location != "/check" || !strings.Contains(payload.HTML, "不要写协议") || strings.Contains(payload.HTML, "<html") {
		t.Fatalf("probe validation %d %+v", status, payload)
	}

	addr, closeTLS := testP256Server(t)
	defer closeTLS()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	status, payload = postAsync(t, client, srv.URL+"/check", url.Values{
		"csrf": {csrfToken(t, checkPage)}, "host": {host}, "port": {portStr},
	})
	if status != 200 || !strings.Contains(payload.HTML, `class="mono ips">`+host) {
		t.Fatalf("probe result %d %s", status, payload.HTML)
	}

	settings := getOK(t, client, srv.URL+"/settings")
	status, payload = postAsync(t, client, srv.URL+"/settings", url.Values{
		"csrf": {csrfToken(t, settings)}, "interval": {"360"}, "warn": {"30"}, "crit": {"14"},
		"remind": {"24"}, "hour": {"3"}, "keep": {"14"},
	})
	if status != 200 || payload.Location != "/settings" || payload.Message != "设置已保存" {
		t.Fatalf("settings async %d %+v", status, payload)
	}
	partial = getPartial(t, client, srv.URL+"/settings")
	if strings.Contains(partial, "<html") || !strings.Contains(partial, "设置已保存") {
		t.Fatalf("partial settings:\n%s", partial)
	}

	resp, err = client.PostForm(srv.URL+"/domains", url.Values{
		"csrf": {csrfToken(t, getOK(t, client, srv.URL+"/domains/new"))}, "hosts": {host}, "port": {portStr},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create still navigates, got %d", resp.StatusCode)
	}
	home = getOK(t, client, srv.URL+"/")
	id := regexp.MustCompile(`/domains/(\d+)`).FindStringSubmatch(home)
	if id == nil {
		t.Fatalf("domain missing: %s", home)
	}
	status, payload = postAsync(t, client, srv.URL+"/domains/"+id[1]+"/check", url.Values{
		"csrf": {csrfToken(t, home)}, "next": {"/"},
	})
	if status != 200 || payload.Location != "/" || !strings.Contains(payload.Message, "检测完成") {
		t.Fatalf("row check %d %+v", status, payload)
	}
	partial = getPartial(t, client, srv.URL+"/")
	if !strings.Contains(partial, payload.Message) || !strings.Contains(partial, `class="mono ips">`+host) {
		t.Fatalf("overview was not updated in place:\n%s", partial)
	}
	detail := getOK(t, client, srv.URL+"/domains/"+id[1])
	status, payload = postAsync(t, client, srv.URL+"/domains/"+id[1]+"/check", url.Values{"csrf": {csrfToken(t, detail)}})
	if status != 200 || payload.Location != "/domains/"+id[1] {
		t.Fatalf("detail check %d %+v", status, payload)
	}
	partial = getPartial(t, client, srv.URL+"/domains/"+id[1])
	if strings.Contains(partial, "<html") || !strings.Contains(partial, "解析 IP") || !strings.Contains(partial, host) {
		t.Fatalf("detail partial:\n%s", partial)
	}
}

func TestBrowserFormDataPassesCSRF(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	initial, err := store.EnsureInitialPassword()
	if err != nil || initial == "" {
		t.Fatal(err)
	}
	app, err := newApp(store, "127.0.0.1:8787", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	client := newClient(t)
	finishInitialLogin(t, app, client, srv.URL, initial, "correct-horse")

	checkPage := getOK(t, client, srv.URL+"/check")
	status, raw := postMultipart(t, client, srv.URL+"/check", map[string]string{
		"csrf": csrfToken(t, checkPage),
		"host": "https://example.com",
		"port": "443",
	})
	if status != 200 {
		t.Fatalf("multipart check %d %s", status, raw)
	}
	var payload asyncBody
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("payload %s", raw)
	}
	if !strings.Contains(payload.HTML, "不要写协议") {
		t.Fatalf("host was not read from the multipart body: %s", payload.HTML)
	}

	home := getOK(t, client, srv.URL+"/")
	status, raw = postMultipart(t, client, srv.URL+"/scan", map[string]string{
		"csrf": csrfToken(t, home),
	})
	if status != 200 {
		t.Fatalf("multipart scan %d %s", status, raw)
	}
	if err := json.Unmarshal(raw, &payload); err != nil || !strings.Contains(payload.Message, "已开始检测") {
		t.Fatalf("scan payload %s", raw)
	}

	status, raw = postMultipart(t, client, srv.URL+"/scan", map[string]string{"csrf": "stale"})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "表单已过期") {
		t.Fatalf("stale multipart csrf %d %s", status, raw)
	}
}

func postMultipart(t *testing.T, client *http.Client, rawURL string, fields map[string]string) (int, []byte) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, rawURL, &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("X-SSL-Async", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func postAsync(t *testing.T, client *http.Client, rawURL string, form url.Values) (int, asyncBody) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-SSL-Async", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusSeeOther {
		t.Fatalf("async %s redirected to %s", rawURL, resp.Header.Get("Location"))
	}
	var payload asyncBody
	if err := json.Unmarshal(b, &payload); err != nil {
		t.Fatalf("async %s %d: %s", rawURL, resp.StatusCode, b)
	}
	return resp.StatusCode, payload
}

func getPartial(t *testing.T, client *http.Client, rawURL string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-SSL-Partial", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("partial %s -> %d\n%s", rawURL, resp.StatusCode, b)
	}
	return string(b)
}
