package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

type notifyPrev struct {
	Status      string
	Fingerprint string
	NotifySig   string
	NotifyAt    time.Time
}

func nextFailStreak(prev int, status string) int {
	if status != statusError {
		return 0
	}
	if prev < 0 {
		return 1
	}
	return prev + 1
}

func shouldNotify(prev notifyPrev, res Result, now time.Time, remind time.Duration, recovery bool, webhookOn bool, failStreak int) (bool, string) {
	if !webhookOn {
		return false, ""
	}
	if remind <= 0 {
		remind = 24 * time.Hour
	}
	if res.Status == statusError && failStreak < notifyFailStreak {
		return false, ""
	}
	if prev.Fingerprint != "" && res.Fingerprint != "" && prev.Fingerprint != res.Fingerprint {
		return true, "replaced"
	}
	if res.Status == statusOK {
		if recovery && ((prev.Status != "" && prev.Status != statusOK) || strings.HasPrefix(prev.NotifySig, statusError+"|")) {
			return true, "recovery"
		}
		return false, ""
	}
	sig := notifySig(res)
	if sig != prev.NotifySig {
		return true, "alert"
	}
	if prev.NotifyAt.IsZero() || now.Sub(prev.NotifyAt) >= remind {
		return true, "remind"
	}
	return false, ""
}

func notifySig(res Result) string {
	codes := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		if f.Severity == sevInfo {
			continue
		}
		codes = append(codes, f.Code)
	}
	sort.Strings(codes)
	return res.Status + "|" + res.Fingerprint + "|" + strings.Join(codes, ",")
}

func buildMarkdown(kind, host string, port int, res Result) (string, string) {
	title := "证书需要处理"
	switch kind {
	case "replaced":
		title = "证书已更换"
	case "recovery":
		title = "证书已恢复正常"
	case "remind":
		title = "证书问题仍未解除"
	case "test":
		title = "通知测试"
	}
	if res.Status == statusError {
		switch kind {
		case "alert":
			title = "检测连续失败"
		case "remind":
			title = "检测仍然失败"
		}
	}
	color := "comment"
	switch res.Status {
	case statusOK:
		color = "info"
	case statusWarn, statusCrit, statusError:
		color = "warning"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n", title)
	fmt.Fprintf(&b, "**站点** `%s`\n", plain(net.JoinHostPort(host, fmt.Sprintf("%d", port))))
	fmt.Fprintf(&b, "**状态** <font color=\"%s\">%s</font>\n", color, statusText(res.Status))
	if res.HasLeaf {
		fmt.Fprintf(&b, "**颁发者** %s\n", plain(res.Issuer))
		when := res.CheckedAt
		if when.IsZero() {
			when = time.Now()
		}
		fmt.Fprintf(&b, "**到期** %s（%s）\n", res.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), expiryLabel(when, res.NotAfter))
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "**错误** %s\n", plain(res.Error))
	}
	if kind == "test" {
		b.WriteString("\n这是 go-sslchecker 的测试消息。之后证书异常、检测失败和证书更换会发到这个群。\n")
	}
	n := 0
	for _, f := range res.Findings {
		if f.Severity == sevInfo && f.Code != "replaced" {
			continue
		}
		if n >= 6 {
			b.WriteString("\n> 还有更多问题，请打开管理页面查看。\n")
			break
		}
		n++
		fmt.Fprintf(&b, "\n> **%s**\n> %s\n", plain(f.Title), plain(limitRunes(f.Detail, 180)))
		if f.Action != "" {
			fmt.Fprintf(&b, "> 处理：%s\n", plain(limitRunes(f.Action, 160)))
		}
	}
	return title, limitBytes(b.String(), 3800)
}

func plain(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "<", "＜")
	s = strings.ReplaceAll(s, ">", "＞")
	return s
}

func limitBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.ValidString(s[:cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func parseWebhook(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "qyapi.weixin.qq.com") || u.EscapedPath() != "/cgi-bin/webhook/send" || u.Query().Get("key") == "" {
		return nil, fmt.Errorf("企业微信机器人地址应为 https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...")
	}
	if u.Port() != "" && u.Port() != "443" {
		return nil, fmt.Errorf("企业微信机器人地址端口不正确")
	}
	return u, nil
}

func sendWeCom(ctx context.Context, webhook, content string) (string, error) {
	u, err := parseWebhook(webhook)
	if err != nil {
		return "", err
	}
	return postMarkdown(ctx, u.String(), content)
}

func postMarkdown(ctx context.Context, endpoint, content string) (string, error) {
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": content,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "go-sslchecker/"+version)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return string(raw), fmt.Errorf("企业微信返回 HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return string(raw), fmt.Errorf("企业微信返回无法解析")
	}
	if parsed.ErrCode != 0 {
		return parsed.ErrMsg, fmt.Errorf("企业微信错误 %d: %s", parsed.ErrCode, parsed.ErrMsg)
	}
	if parsed.ErrMsg == "" {
		return "ok", nil
	}
	return parsed.ErrMsg, nil
}

var keyRedact = regexp.MustCompile(`(?i)(key=)[^&\s]+`)

func redact(s string) string {
	return keyRedact.ReplaceAllString(s, "${1}***")
}

func maskWebhook(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	key := u.Query().Get("key")
	if len(key) > 4 {
		key = key[:2] + "…" + key[len(key)-4:]
	}
	return u.Scheme + "://" + u.Host + u.Path + "?key=" + key
}

func statusText(status string) string {
	switch status {
	case statusOK:
		return "正常"
	case statusWarn:
		return "警告"
	case statusCrit:
		return "严重"
	case statusError:
		return "检测失败"
	default:
		return "未检测"
	}
}
