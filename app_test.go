package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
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

	before := getOK(t, client, srv.URL+"/")
	saved := regexp.MustCompile(`href="/domains/[0-9]+"`).FindAllString(before, -1)
	if len(saved) != 1 {
		t.Fatalf("expected one saved domain before a one-off check: %s", before)
	}
	if !strings.Contains(before, `class="wide"`) || !strings.Contains(before, `action="/domains/`+id[1]+`/check"`) || !strings.Contains(before, `name="next" value="/"`) {
		t.Fatal("overview list is missing a per-row check or full-width layout")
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
