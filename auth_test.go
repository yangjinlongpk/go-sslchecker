package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	cases := []struct {
		at   int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tc := range cases {
		got := totpAt(secret, time.Unix(tc.at, 0))
		if got != tc.code {
			t.Fatalf("at %d got %s want %s", tc.at, got, tc.code)
		}
		if !totpMatch(secret, tc.code, time.Unix(tc.at, 0)) {
			t.Fatalf("match failed at %d", tc.at)
		}
	}
	if totpMatch(secret, "000000", time.Unix(59, 0)) {
		t.Fatal("wrong code matched")
	}
}

func TestInitialPasswordIsHashOnly(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	plain, err := store.EnsureInitialPassword()
	if err != nil || !strings.Contains(plain, "-") || len(plain) < 16 {
		t.Fatalf("password %q err %v", plain, err)
	}
	again, err := store.EnsureInitialPassword()
	if err != nil || again != "" {
		t.Fatalf("second generate = %q %v", again, err)
	}
	st, err := store.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if !st.PasswordMustChange || !checkPassword(st.PasswordHash, plain) || strings.Contains(st.PasswordHash, plain) {
		t.Fatalf("stored %#v", st.PasswordHash)
	}
	for _, p := range []string{store.path, store.path + "-wal"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte(plain)) {
			t.Fatalf("plaintext password stored in %s", p)
		}
	}
}

func TestLoginCaptchaMFAAndCLIReset(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	initial, err := store.EnsureInitialPassword()
	if err != nil {
		t.Fatal(err)
	}
	app, err := newApp(store, "127.0.0.1:8787", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	client := newClient(t)

	page := getOK(t, client, srv.URL+"/login")
	if _, err := client.Get(srv.URL + "/login/captcha"); err != nil {
		t.Fatal(err)
	}
	answer := captchaAnswer(t, app, client.Jar, srv.URL+"/login")
	bad := "AAAAA"
	if answer == bad {
		bad = "BBBBB"
	}
	resp, err := client.PostForm(srv.URL+"/login", map[string][]string{
		"csrf": {csrfToken(t, page)}, "password": {initial}, "captcha": {bad},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Location"), "/login") {
		t.Fatalf("bad captcha location %s", resp.Header.Get("Location"))
	}
	if body := getOK(t, client, srv.URL+"/login"); !strings.Contains(body, "验证码不正确") {
		t.Fatalf("missing captcha flash: %.200s", body)
	}

	page = getOK(t, client, srv.URL+"/login")
	if _, err := client.Get(srv.URL + "/login/captcha"); err != nil {
		t.Fatal(err)
	}
	answer = captchaAnswer(t, app, client.Jar, srv.URL+"/login")
	resp, err = client.PostForm(srv.URL+"/login", map[string][]string{
		"csrf": {csrfToken(t, page)}, "password": {"not-the-password"}, "captcha": {answer},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.PostForm(srv.URL+"/login", map[string][]string{
		"csrf": {csrfToken(t, page)}, "password": {initial}, "captcha": {answer},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if body := getOK(t, client, srv.URL+"/login"); !strings.Contains(body, "验证码不正确") {
		t.Fatalf("replayed captcha was accepted: %.200s", body)
	}

	loc := postLogin(t, app, client, srv.URL, initial, "")
	if !strings.Contains(loc, "/account/password") {
		t.Fatal(loc)
	}
	resp, err = client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Location"), "/account/password") {
		t.Fatalf("must-change session reached the app via %s", resp.Header.Get("Location"))
	}
	page = getOK(t, client, srv.URL+"/account/password")
	resp, err = client.PostForm(srv.URL+"/account/password", map[string][]string{
		"csrf": {csrfToken(t, page)}, "current": {initial}, "password": {initial}, "confirm": {initial},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if body := getOK(t, client, srv.URL+"/account/password"); !strings.Contains(body, "不能与初始口令相同") {
		t.Fatalf("same password accepted: %.200s", body)
	}
	page = getOK(t, client, srv.URL+"/account/password")
	resp, err = client.PostForm(srv.URL+"/account/password", map[string][]string{
		"csrf": {csrfToken(t, page)}, "current": {initial}, "password": {"correct-horse"}, "confirm": {"correct-horse"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/" {
		t.Fatal(resp.Header.Get("Location"))
	}
	home := getOK(t, client, srv.URL+"/")
	if !strings.Contains(home, "总览") && !strings.Contains(home, "go-sslchecker") {
		t.Fatalf("home after change: %.200s", home)
	}

	settings := getOK(t, client, srv.URL+"/settings")
	resp, err = client.PostForm(srv.URL+"/settings/mfa/begin", map[string][]string{"csrf": {csrfToken(t, settings)}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	settings = getOK(t, client, srv.URL+"/settings")
	m := regexp.MustCompile(`class="mfa-secret">([^<]+)<`).FindStringSubmatch(settings)
	if m == nil {
		t.Fatalf("pending secret missing: %.400s", settings)
	}
	raw, err := decodeMFASecret(m[1])
	if err != nil {
		t.Fatal(err)
	}
	code := totpAt(raw, time.Now())
	resp, err = client.PostForm(srv.URL+"/settings/mfa/enable", map[string][]string{
		"csrf": {csrfToken(t, settings)}, "otp": {code},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if body := getOK(t, client, srv.URL+"/settings"); !strings.Contains(body, "MFA 已开启") {
		t.Fatalf("mfa not enabled: %.300s", body)
	}

	other := newClient(t)
	loc = postLogin(t, app, other, srv.URL, "correct-horse", "")
	if !strings.Contains(loc, "/login") {
		t.Fatalf("missing otp still entered: %s", loc)
	}
	if body := getOK(t, other, srv.URL+"/login"); !strings.Contains(body, "动态验证码不正确") || !strings.Contains(body, `name="otp"`) {
		t.Fatalf("otp prompt missing: %.300s", body)
	}
	loc = postLogin(t, app, other, srv.URL, "correct-horse", totpAt(raw, time.Now()))
	if loc != "/" {
		t.Fatalf("mfa login -> %s", loc)
	}

	if err := store.ClearMFA(); err != nil {
		t.Fatal(err)
	}
	reset := newClient(t)
	loc = postLogin(t, app, reset, srv.URL, "correct-horse", "")
	if loc != "/" {
		t.Fatalf("after CLI mfa reset -> %s", loc)
	}

	hash, err := hashPassword("replacement-pass")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPassword(hash); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMustChange(false); err != nil {
		t.Fatal(err)
	}
	replaced := newClient(t)
	loc = postLogin(t, app, replaced, srv.URL, "correct-horse", "")
	if !strings.Contains(loc, "/login") {
		t.Fatal(loc)
	}
	loc = postLogin(t, app, replaced, srv.URL, "replacement-pass", "")
	if loc != "/" {
		t.Fatalf("cli password -> %s", loc)
	}
}
