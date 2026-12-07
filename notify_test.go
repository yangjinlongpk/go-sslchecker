package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestShouldNotify(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	crit := Result{Status: statusCrit, Fingerprint: "aa", Findings: []Finding{{Code: "p256_ca", Severity: sevCrit}}}
	okRes := Result{Status: statusOK, Fingerprint: "aa"}
	failed := Result{Status: statusError, Error: "连接被拒绝"}
	replaced := Result{Status: statusOK, Fingerprint: "bb"}
	cases := []struct {
		name   string
		prev   notifyPrev
		res    Result
		on     bool
		rec    bool
		want   bool
		kind   string
		streak int
	}{
		{"first ok", notifyPrev{}, okRes, true, true, false, "", 0},
		{"first crit", notifyPrev{}, crit, true, true, true, "alert", 0},
		{"same within window", notifyPrev{Status: statusCrit, Fingerprint: "aa", NotifySig: notifySig(crit), NotifyAt: now.Add(-time.Hour)}, crit, true, true, false, "", 0},
		{"same after window", notifyPrev{Status: statusCrit, Fingerprint: "aa", NotifySig: notifySig(crit), NotifyAt: now.Add(-25 * time.Hour)}, crit, true, true, true, "remind", 0},
		{"fingerprint", notifyPrev{Status: statusOK, Fingerprint: "aa", NotifySig: notifySig(okRes), NotifyAt: now}, replaced, true, true, true, "replaced", 0},
		{"recovery", notifyPrev{Status: statusCrit, Fingerprint: "aa"}, okRes, true, true, true, "recovery", 0},
		{"recovery off", notifyPrev{Status: statusCrit, Fingerprint: "aa"}, okRes, true, false, false, "", 0},
		{"webhook off", notifyPrev{}, crit, false, true, false, "", 0},
		{"error once", notifyPrev{Status: statusOK, Fingerprint: "aa"}, failed, true, true, false, "", 1},
		{"error twice", notifyPrev{Status: statusOK, Fingerprint: "aa"}, failed, true, true, false, "", 2},
		{"error third", notifyPrev{Status: statusOK, Fingerprint: "aa"}, failed, true, true, true, "alert", 3},
		{"error remind", notifyPrev{Status: statusOK, Fingerprint: "aa", NotifySig: notifySig(failed), NotifyAt: now.Add(-25 * time.Hour)}, failed, true, true, true, "remind", 4},
		{"error quiet", notifyPrev{Status: statusOK, Fingerprint: "aa", NotifySig: notifySig(failed), NotifyAt: now.Add(-time.Hour)}, failed, true, true, false, "", 4},
		{"detect recovered", notifyPrev{Status: statusOK, Fingerprint: "aa", NotifySig: notifySig(failed)}, okRes, true, true, true, "recovery", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			streak := tc.streak
			if streak == 0 && tc.res.Status == statusError {
				streak = notifyFailStreak
			}
			got, kind := shouldNotify(tc.prev, tc.res, now, 24*time.Hour, tc.rec, tc.on, streak)
			if got != tc.want || kind != tc.kind {
				t.Fatalf("got %v %s, want %v %s", got, kind, tc.want, tc.kind)
			}
		})
	}
}

func TestWebhookAllowlist(t *testing.T) {
	_, err := parseWebhook("https://example.com/cgi-bin/webhook/send?key=abc")
	if err == nil {
		t.Fatal("foreign host was accepted")
	}
	_, err = parseWebhook("http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc")
	if err == nil {
		t.Fatal("plain http was accepted")
	}
	u, err := parseWebhook("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc")
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("key") != "abc" {
		t.Fatal(u)
	}
	if _, err := sendWeCom(context.Background(), "https://127.0.0.1/cgi-bin/webhook/send?key=abc", "x"); err == nil {
		t.Fatal("sendWeCom accepted a non-WeCom host")
	}
}

func TestPostMarkdown(t *testing.T) {
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()
	msg, err := postMarkdown(context.Background(), srv.URL, "hello")
	if err != nil {
		t.Fatal(err)
	}
	if msg != "ok" || !strings.Contains(seen, "hello") || !strings.Contains(seen, `"msgtype":"markdown"`) {
		t.Fatalf("msg %s body %s", msg, seen)
	}
}

func TestMarkdownStaysWithinLimit(t *testing.T) {
	res := Result{Status: statusCrit, HasLeaf: true, Issuer: "CA", NotAfter: time.Now().Add(48 * time.Hour), CheckedAt: time.Now(), Error: strings.Repeat("错", 800)}
	for i := 0; i < 10; i++ {
		res.Findings = append(res.Findings, Finding{Code: "p256_ca", Severity: sevCrit, Title: "标题", Detail: strings.Repeat("说明", 200), Action: strings.Repeat("处理", 100)})
	}
	_, body := buildMarkdown("alert", "example.com", 443, res)
	if len(body) > 4096 {
		t.Fatalf("body length %d", len(body))
	}
	if strings.Contains(body, "<font") && strings.Contains(res.Error, "<") {
		t.Fatal("raw angle brackets from the error leaked into markdown")
	}
}

func TestBlockedIP(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.5", "169.254.1.1", "100.64.0.1", "::1", "fd00::1"} {
		if !blockedIP(net.ParseIP(raw)) {
			t.Fatalf("%s should be blocked", raw)
		}
	}
	if blockedIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public address was blocked")
	}
}
