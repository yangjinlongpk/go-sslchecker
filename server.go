package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

//go:embed templates/*.html static/app.css static/app.js
var assetFS embed.FS

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /static/app.css", a.handleCSS)
	mux.HandleFunc("GET /static/app.js", a.handleJS)
	mux.HandleFunc("GET /login", a.handleLogin)
	mux.HandleFunc("GET /login/captcha", a.handleCaptcha)
	mux.HandleFunc("POST /login", a.handleLoginPost)
	mux.HandleFunc("GET /account/password", a.handleAccountPassword)
	mux.HandleFunc("POST /account/password", a.handleAccountPasswordPost)
	mux.HandleFunc("POST /logout", a.handleLogout)
	mux.HandleFunc("GET /{$}", a.guard(a.handleDash))
	mux.HandleFunc("GET /check", a.guard(a.handleProbe))
	mux.HandleFunc("POST /check", a.guard(a.handleProbePost))
	mux.HandleFunc("GET /domains/new", a.guard(a.handleNew))
	mux.HandleFunc("POST /domains", a.guard(a.handleCreate))
	mux.HandleFunc("GET /domains/{id}", a.guard(a.handleDomain))
	mux.HandleFunc("POST /domains/{id}", a.guard(a.handleUpdate))
	mux.HandleFunc("POST /domains/{id}/delete", a.guard(a.handleDelete))
	mux.HandleFunc("POST /domains/{id}/check", a.guard(a.handleCheck))
	mux.HandleFunc("POST /scan", a.guard(a.handleScan))
	mux.HandleFunc("GET /advice", a.guard(a.handleAdvice))
	mux.HandleFunc("GET /notifications", a.guard(a.handleNotes))
	mux.HandleFunc("GET /settings", a.guard(a.handleSettings))
	mux.HandleFunc("POST /settings", a.guard(a.handleSettingsPost))
	mux.HandleFunc("POST /settings/password", a.guard(a.handlePassword))
	mux.HandleFunc("POST /settings/mfa/begin", a.guard(a.handleMFABegin))
	mux.HandleFunc("POST /settings/mfa/enable", a.guard(a.handleMFAEnable))
	mux.HandleFunc("POST /settings/mfa/cancel", a.guard(a.handleMFACancel))
	mux.HandleFunc("POST /settings/mfa/disable", a.guard(a.handleMFADisable))
	mux.HandleFunc("POST /settings/webhook-test", a.guard(a.handleWebhookTest))
	mux.HandleFunc("POST /settings/webhook-clear", a.guard(a.handleWebhookClear))
	mux.HandleFunc("GET /backups", a.guard(a.handleBackups))
	mux.HandleFunc("POST /backups", a.guard(a.handleBackupNow))
	mux.HandleFunc("GET /backups/{name}", a.guard(a.handleBackupDownload))
	mux.HandleFunc("POST /backups/restore", a.guard(a.handleRestore))
	return secureHeaders(mux)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

func (a *App) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
		}
		s := a.loadSession(w, r)
		if !a.authorized(s) {
			dest := "/login"
			if s.Must {
				dest = "/account/password"
			}
			if wantsAsync(r) || partialRequest(r) {
				writeJSON(w, http.StatusUnauthorized, asyncBody{OK: false, Message: "请重新登录", Location: dest})
				return
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	}
}

func sessionFrom(r *http.Request) session {
	s, _ := r.Context().Value(ctxKey{}).(session)
	return s
}

func (a *App) view(w http.ResponseWriter, r *http.Request, title, nav string) page {
	s := sessionFrom(r)
	return page{
		Title:       title,
		Nav:         nav,
		CSRF:        s.CSRF,
		Flash:       takeFlash(w, r),
		Version:     version,
		Banner:      policyBanner(time.Now(), a.loc),
		Open:        a.passwordHashNow() == "",
		Authed:      true,
		HasPassword: a.passwordHashNow() != "",
		Partial:     partialRequest(r),
	}
}

func (a *App) render(w http.ResponseWriter, name string, p page) {
	var buf bytes.Buffer
	if err := a.execute(&buf, name, p); err != nil {
		log.Printf("渲染 %s: %v", name, err)
		http.Error(w, "页面无法显示", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (a *App) execute(w io.Writer, name string, p page) error {
	t, err := template.New(name).ParseFS(assetFS, "templates/layout.html", "templates/result.html", "templates/"+name)
	if err != nil {
		return err
	}
	return t.ExecuteTemplate(w, "layout", p)
}

func (a *App) postOK(w http.ResponseWriter, r *http.Request) bool {
	if !csrfOK(r, sessionFrom(r)) {
		http.Error(w, "表单已过期，请刷新页面后重试", http.StatusBadRequest)
		return false
	}
	return true
}

func (a *App) redirect(w http.ResponseWriter, r *http.Request, path, flash string) {
	a.redirectCSRF(w, r, path, flash, "")
}

func (a *App) redirectCSRF(w http.ResponseWriter, r *http.Request, path, flash, csrf string) {
	if wantsAsync(r) {
		a.writeAsync(w, r, path, flash, csrf, "")
		return
	}
	setFlash(w, flash)
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func setFlash(w http.ResponseWriter, flash string) {
	if flash == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "sslchecker_flash",
		Value:    url.QueryEscape(flash),
		Path:     "/",
		MaxAge:   120,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

type asyncBody struct {
	OK       bool   `json:"ok"`
	Message  string `json:"message,omitempty"`
	Location string `json:"location,omitempty"`
	CSRF     string `json:"csrf,omitempty"`
	HTML     string `json:"html,omitempty"`
}

func wantsAsync(r *http.Request) bool {
	return r.Header.Get("X-SSL-Async") == "1"
}

func partialRequest(r *http.Request) bool {
	return r.Header.Get("X-SSL-Partial") == "1"
}

func (a *App) writeAsync(w http.ResponseWriter, r *http.Request, path, flash, csrf, html string) {
	if csrf == "" {
		csrf = sessionFrom(r).CSRF
	}
	// 跟随后续整页跳转或局部刷新时再显示。局部 HTML 已经包含提示时不再写 cookie。
	if html == "" {
		setFlash(w, flash)
	}
	writeJSON(w, http.StatusOK, asyncBody{
		OK:       true,
		Message:  flash,
		Location: path,
		CSRF:     csrf,
		HTML:     html,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func takeFlash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie("sslchecker_flash")
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: "sslchecker_flash", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	v, err := url.QueryUnescape(c.Value)
	if err != nil {
		return ""
	}
	return v
}

func (a *App) handleCSS(w http.ResponseWriter, r *http.Request) {
	b, err := assetFS.ReadFile("static/app.css")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(b)
}

func (a *App) handleJS(w http.ResponseWriter, r *http.Request) {
	b, err := assetFS.ReadFile("static/app.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	s := a.loadSession(w, r)
	if s.Must {
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	if a.authorized(s) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	st, err := a.store.Settings()
	mfa := err == nil && st.MFAEnabled && st.MFASecret != ""
	p := page{
		Title:   "登录",
		CSRF:    s.CSRF,
		Flash:   takeFlash(w, r),
		Version: version,
		Banner:  policyBanner(time.Now(), a.loc),
		Partial: partialRequest(r),
		Body:    loginView{MFA: mfa},
	}
	a.render(w, "login.html", p)
}

func (a *App) handleCaptcha(w http.ResponseWriter, r *http.Request) {
	s := a.loadSession(w, r)
	a.dropCaptcha(s.CaptchaID)
	id, text, err := a.issueCaptcha()
	if err != nil {
		http.Error(w, "验证码无法生成", http.StatusInternalServerError)
		return
	}
	s.CaptchaID = id
	a.writeSession(w, s)
	png, err := captchaPNG(text)
	if err != nil {
		http.Error(w, "验证码无法生成", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

func (a *App) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	ip := clientIP(r)
	if a.tooManyFails(ip) {
		http.Error(w, "尝试过多，请十分钟后再试", http.StatusTooManyRequests)
		return
	}
	s := a.loadSession(w, r)
	if !csrfOK(r, s) {
		http.Error(w, "表单已过期，请刷新页面后重试", http.StatusBadRequest)
		return
	}
	captchaID := s.CaptchaID
	s.CaptchaID = ""
	if !a.takeCaptcha(captchaID, r.FormValue("captcha")) {
		a.markFail(ip)
		a.writeSession(w, s)
		a.redirect(w, r, "/login", "验证码不正确")
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/login", "无法读取登录设置")
		return
	}
	a.setPasswordHash(st.PasswordHash)
	if st.PasswordHash == "" || !checkPassword(st.PasswordHash, r.FormValue("password")) {
		a.markFail(ip)
		a.writeSession(w, s)
		a.redirect(w, r, "/login", "口令不正确")
		return
	}
	if st.MFAEnabled && st.MFASecret != "" {
		secret, err := decodeMFASecret(st.MFASecret)
		if err != nil || !totpMatch(secret, r.FormValue("otp"), time.Now()) {
			a.markFail(ip)
			a.writeSession(w, s)
			a.redirect(w, r, "/login", "动态验证码不正确")
			return
		}
	}
	a.clearFails(ip)
	s.CSRF = randHex(16)
	s.Exp = time.Now().Add(7 * 24 * time.Hour).Unix()
	s.CaptchaID = ""
	if st.PasswordMustChange {
		s.Auth = false
		s.Must = true
		a.writeSession(w, s)
		a.redirect(w, r, "/account/password", "请先修改初始口令")
		return
	}
	s.Auth = true
	s.Must = false
	a.writeSession(w, s)
	a.redirect(w, r, "/", "已登录")
}

func (a *App) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	s := a.loadSession(w, r)
	if !s.Must {
		if a.authorized(s) {
			http.Redirect(w, r, "/settings", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p := page{
		Title:   "修改初始口令",
		CSRF:    s.CSRF,
		Flash:   takeFlash(w, r),
		Version: version,
		Banner:  policyBanner(time.Now(), a.loc),
		Partial: partialRequest(r),
	}
	a.render(w, "password.html", p)
}

func (a *App) handleAccountPasswordPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	s := a.loadSession(w, r)
	if !s.Must {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !csrfOK(r, s) {
		http.Error(w, "表单已过期，请刷新页面后重试", http.StatusBadRequest)
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/account/password", "无法读取口令")
		return
	}
	if !checkPassword(st.PasswordHash, r.FormValue("current")) {
		a.redirect(w, r, "/account/password", "当前口令不正确")
		return
	}
	next := r.FormValue("password")
	if next == r.FormValue("current") {
		a.redirect(w, r, "/account/password", "新口令不能与初始口令相同")
		return
	}
	if next != r.FormValue("confirm") {
		a.redirect(w, r, "/account/password", "两次输入的新口令不一致")
		return
	}
	hash, err := hashPassword(next)
	if err != nil {
		a.redirect(w, r, "/account/password", err.Error())
		return
	}
	if err := a.store.SetPassword(hash); err != nil {
		a.redirect(w, r, "/account/password", err.Error())
		return
	}
	if err := a.store.SetMustChange(false); err != nil {
		a.redirect(w, r, "/account/password", err.Error())
		return
	}
	a.setPasswordHash(hash)
	s.Auth = true
	s.Must = false
	s.CSRF = randHex(16)
	s.Exp = time.Now().Add(7 * 24 * time.Hour).Unix()
	a.writeSession(w, s)
	a.redirect(w, r, "/", "口令已更新")
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	s := a.loadSession(w, r)
	if !csrfOK(r, s) {
		http.Error(w, "表单已过期，请刷新页面后重试", http.StatusBadRequest)
		return
	}
	a.dropCaptcha(s.CaptchaID)
	http.SetCookie(w, &http.Cookie{Name: "sslchecker_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	if a.passwordHashNow() == "" {
		a.redirect(w, r, "/", "当前没有设置口令")
		return
	}
	a.redirect(w, r, "/login", "已退出")
}

func (a *App) handleDash(w http.ResponseWriter, r *http.Request) {
	body, err := a.dashBody()
	if err != nil {
		http.Error(w, "读取数据失败", http.StatusInternalServerError)
		return
	}
	p := a.view(w, r, "总览", "home")
	p.Body = body
	a.render(w, "dashboard.html", p)
}

func (a *App) handleProbe(w http.ResponseWriter, r *http.Request) {
	p := a.view(w, r, "单次检测", "check")
	p.Body = probePage{Port: 443}
	a.render(w, "check.html", p)
}

func (a *App) handleProbePost(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	rawHost := strings.TrimSpace(r.FormValue("host"))
	rawPort := strings.TrimSpace(r.FormValue("port"))
	body := probePage{Host: rawHost, Port: 443}
	if rawPort != "" {
		n, err := strconv.Atoi(rawPort)
		if err != nil {
			body.Message = "端口无效"
			a.renderProbe(w, r, body)
			return
		}
		body.Port = n
	}
	if strings.ContainsAny(rawHost, "\r\n") || strings.Contains(rawHost, " ") {
		body.Message = "单次检测只接受一个域名"
		a.renderProbe(w, r, body)
		return
	}
	item, err := parseTarget(rawHost, body.Port)
	if err != nil {
		if err == errSkip {
			body.Message = "请填写域名"
		} else {
			body.Message = err.Error()
		}
		a.renderProbe(w, r, body)
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		http.Error(w, "读取设置失败", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res := CheckHost(ctx, item.Host, item.Port, time.Now(), st.WarnDays, st.CritDays, "")
	log.Printf("单次检测 %s:%d -> %s", item.Host, item.Port, res.Status)
	body.Host = item.Host
	body.Port = item.Port
	body.Show = true
	body.Result = a.probeResult(item.Host, item.Port, res)
	a.renderProbe(w, r, body)
}

func (a *App) renderProbe(w http.ResponseWriter, r *http.Request, body probePage) {
	p := a.view(w, r, "单次检测", "check")
	p.Body = body
	if !wantsAsync(r) {
		a.render(w, "check.html", p)
		return
	}
	p.Partial = true
	var buf bytes.Buffer
	if err := a.execute(&buf, "check.html", p); err != nil {
		log.Printf("渲染单次检测: %v", err)
		http.Error(w, "页面无法显示", http.StatusInternalServerError)
		return
	}
	a.writeAsync(w, r, "/check", "", p.CSRF, buf.String())
}

func (a *App) handleNew(w http.ResponseWriter, r *http.Request) {
	p := a.view(w, r, "添加域名", "new")
	p.Body = 443
	a.render(w, "domain_new.html", p)
}

func (a *App) handleCreate(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if port == 0 {
		port = 443
	}
	items, errs := parseLines(r.FormValue("hosts"), port)
	if len(items) == 0 {
		msg := "没有可添加的域名"
		if len(errs) > 0 {
			msg = strings.Join(errs, "；")
		}
		a.redirect(w, r, "/domains/new", msg)
		return
	}
	note := r.FormValue("note")
	var ids []int64
	var msgs []string
	msgs = append(msgs, errs...)
	for _, item := range items {
		id, err := a.store.AddDomain(item.Host, item.Port, note)
		if err == errExists {
			msgs = append(msgs, net.JoinHostPort(item.Host, strconv.Itoa(item.Port))+" 已存在")
			continue
		}
		if err != nil {
			msgs = append(msgs, err.Error())
			continue
		}
		ids = append(ids, id)
	}
	for _, id := range ids {
		go func(id int64) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := a.checkDomain(ctx, id); err != nil {
				log.Printf("新增域名检测失败 %d: %v", id, err)
			}
		}(id)
	}
	flash := fmt.Sprintf("已添加 %d 个，正在检测", len(ids))
	if len(msgs) > 0 {
		flash += "。" + strings.Join(msgs, "；")
	}
	a.redirect(w, r, "/", flash)
}

func (a *App) handleDomain(w http.ResponseWriter, r *http.Request) {
	d, ok := a.domainOr404(w, r)
	if !ok {
		return
	}
	body, err := a.detailBody(d)
	if err != nil {
		http.Error(w, "读取检测记录失败", http.StatusInternalServerError)
		return
	}
	p := a.view(w, r, d.Host, "home")
	p.Body = body
	a.render(w, "domain.html", p)
}

func (a *App) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := a.store.UpdateDomain(id, r.FormValue("note"), r.FormValue("enabled") == "1"); err != nil {
		a.redirect(w, r, "/", err.Error())
		return
	}
	a.redirect(w, r, fmt.Sprintf("/domains/%d", id), "已保存")
}

func (a *App) handleDelete(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := a.store.DeleteDomain(id); err != nil {
		a.redirect(w, r, "/", err.Error())
		return
	}
	a.redirect(w, r, "/", "已删除")
}

func (a *App) handleCheck(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := a.checkDomain(ctx, id)
	dest := fmt.Sprintf("/domains/%d", id)
	if r.FormValue("next") == "/" {
		dest = "/"
	}
	if err != nil {
		a.redirect(w, r, dest, "检测没有写入："+err.Error())
		return
	}
	a.redirect(w, r, dest, "检测完成："+statusText(res.Status))
}

func (a *App) handleScan(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	ctx := a.root
	if ctx == nil {
		ctx = context.Background()
	}
	go a.scan(ctx)
	a.redirect(w, r, "/", "已开始检测全部启用的域名")
}

func (a *App) handleAdvice(w http.ResponseWriter, r *http.Request) {
	p := a.view(w, r, "安全建议", "advice")
	p.Body = a.adviceBody(time.Now())
	a.render(w, "advice.html", p)
}

func (a *App) handleNotes(w http.ResponseWriter, r *http.Request) {
	body, err := a.notesBody()
	if err != nil {
		http.Error(w, "读取通知失败", http.StatusInternalServerError)
		return
	}
	p := a.view(w, r, "通知", "notes")
	p.Body = body
	a.render(w, "notifications.html", p)
}

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	st, err := a.store.Settings()
	if err != nil {
		http.Error(w, "读取设置失败", http.StatusInternalServerError)
		return
	}
	p := a.view(w, r, "设置", "settings")
	p.Body = settingsView{
		Interval:    st.IntervalMin,
		Warn:        st.WarnDays,
		Crit:        st.CritDays,
		Remind:      st.RemindHours,
		Keep:        st.BackupKeep,
		Hour:        st.BackupHour,
		WebhookMask: maskWebhook(st.Webhook),
		HasWebhook:  st.Webhook != "",
		HasPassword: st.PasswordHash != "",
		Recovery:    st.NotifyRecovery,
		Addr:        a.addr,
		MFAEnabled:  st.MFAEnabled && st.MFASecret != "",
		MFAPending:  st.MFAPending,
		OTPAuth:     otpauthURI(st.MFAPending),
	}
	a.render(w, "settings.html", p)
}

func (a *App) handleSettingsPost(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	st.IntervalMin = formInt(r, "interval", st.IntervalMin)
	st.WarnDays = formInt(r, "warn", st.WarnDays)
	st.CritDays = formInt(r, "crit", st.CritDays)
	st.RemindHours = formInt(r, "remind", st.RemindHours)
	st.BackupKeep = formInt(r, "keep", st.BackupKeep)
	st.BackupHour = formInt(r, "hour", st.BackupHour)
	st.NotifyRecovery = r.FormValue("recovery") == "1"
	if err := a.store.SaveSettings(st); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	if wh := strings.TrimSpace(r.FormValue("webhook")); wh != "" {
		if err := a.store.SetWebhook(wh); err != nil {
			a.redirect(w, r, "/settings", err.Error())
			return
		}
	}
	a.redirect(w, r, "/settings", "设置已保存")
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	if a.passwordHashNow() != "" && !checkPassword(a.passwordHashNow(), r.FormValue("current")) {
		a.redirect(w, r, "/settings", "当前口令不正确")
		return
	}
	hash, err := hashPassword(r.FormValue("password"))
	if err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	if err := a.store.SetPassword(hash); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	if err := a.store.SetMustChange(false); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	a.setPasswordHash(hash)
	s := sessionFrom(r)
	s.Auth = true
	s.CSRF = randHex(16)
	s.Exp = time.Now().Add(7 * 24 * time.Hour).Unix()
	a.writeSession(w, s)
	a.redirectCSRF(w, r, "/settings", "口令已更新", s.CSRF)
}

func (a *App) handleMFABegin(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	if st.MFAEnabled && st.MFASecret != "" {
		a.redirect(w, r, "/settings", "MFA 已经开启")
		return
	}
	secret, err := newMFASecret()
	if err != nil {
		a.redirect(w, r, "/settings", "无法生成 MFA 密钥")
		return
	}
	if err := a.store.SetMFAPending(secret); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	a.redirect(w, r, "/settings", "请用验证器添加密钥，再输入动态码确认")
}

func (a *App) handleMFAEnable(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	ip := clientIP(r)
	if a.tooManyFails(ip) {
		http.Error(w, "尝试过多，请十分钟后再试", http.StatusTooManyRequests)
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	secret, err := decodeMFASecret(st.MFAPending)
	if err != nil {
		a.redirect(w, r, "/settings", "请先准备开启 MFA")
		return
	}
	if !totpMatch(secret, r.FormValue("otp"), time.Now()) {
		a.markFail(ip)
		a.redirect(w, r, "/settings", "动态验证码不正确")
		return
	}
	if err := a.store.EnableMFA(st.MFAPending); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	a.clearFails(ip)
	a.redirect(w, r, "/settings", "MFA 已开启")
}

func (a *App) handleMFACancel(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	if err := a.store.SetMFAPending(""); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	a.redirect(w, r, "/settings", "已取消 MFA 准备")
}

func (a *App) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	ip := clientIP(r)
	if a.tooManyFails(ip) {
		http.Error(w, "尝试过多，请十分钟后再试", http.StatusTooManyRequests)
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	if !checkPassword(st.PasswordHash, r.FormValue("current")) {
		a.markFail(ip)
		a.redirect(w, r, "/settings", "当前口令不正确")
		return
	}
	secret, err := decodeMFASecret(st.MFASecret)
	if err != nil || !totpMatch(secret, r.FormValue("otp"), time.Now()) {
		a.markFail(ip)
		a.redirect(w, r, "/settings", "动态验证码不正确")
		return
	}
	if err := a.store.ClearMFA(); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	a.clearFails(ip)
	a.redirect(w, r, "/settings", "MFA 已关闭")
}

func (a *App) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	st, err := a.store.Settings()
	if err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	if strings.TrimSpace(st.Webhook) == "" {
		a.redirect(w, r, "/settings", "请先保存企业微信机器人地址")
		return
	}
	title, body := buildMarkdown("test", "go-sslchecker", 443, Result{Status: statusOK, CheckedAt: time.Now()})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	resp, err := sendWeCom(ctx, st.Webhook, body)
	ok := err == nil
	msg := resp
	if err != nil {
		msg = err.Error()
	}
	_ = a.store.AddNotification(Notification{
		SentAt: time.Now(), Kind: "test", Title: title, Body: body, OK: ok, Response: limitRunes(msg, 500), Host: "测试",
	})
	if !ok {
		a.redirect(w, r, "/settings", "测试发送失败："+limitRunes(msg, 180))
		return
	}
	a.redirect(w, r, "/settings", "测试消息已发送")
}

func (a *App) handleWebhookClear(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	if err := a.store.SetWebhook(""); err != nil {
		a.redirect(w, r, "/settings", err.Error())
		return
	}
	a.redirect(w, r, "/settings", "已清除机器人地址")
}

func (a *App) handleBackups(w http.ResponseWriter, r *http.Request) {
	st, err := a.store.Settings()
	if err != nil {
		http.Error(w, "读取设置失败", http.StatusInternalServerError)
		return
	}
	body, err := a.backupBody(st.BackupKeep)
	if err != nil {
		http.Error(w, "读取备份失败", http.StatusInternalServerError)
		return
	}
	p := a.view(w, r, "备份", "backups")
	p.Body = body
	a.render(w, "backups.html", p)
}

func (a *App) handleBackupNow(w http.ResponseWriter, r *http.Request) {
	if !a.postOK(w, r) {
		return
	}
	path, err := a.store.Backup(time.Now())
	if err != nil {
		a.redirect(w, r, "/backups", err.Error())
		return
	}
	st, _ := a.store.Settings()
	keep := 14
	if st.BackupKeep > 0 {
		keep = st.BackupKeep
	}
	_ = a.store.PruneBackups(keep)
	a.redirect(w, r, "/backups", "已创建备份 "+path)
}

func (a *App) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	path, err := a.store.BackupPath(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func (a *App) handleRestore(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		a.redirect(w, r, "/backups", "上传失败，文件需小于 32MB")
		return
	}
	s := sessionFrom(r)
	if !hmac.Equal([]byte(r.FormValue("csrf")), []byte(s.CSRF)) || s.CSRF == "" {
		http.Error(w, "表单已过期，请刷新页面后重试", http.StatusBadRequest)
		return
	}
	if r.FormValue("confirm") != "RESTORE" {
		a.redirect(w, r, "/backups", "请在确认框输入 RESTORE")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		a.redirect(w, r, "/backups", "请选择数据库文件")
		return
	}
	defer file.Close()
	tmp, err := os.CreateTemp("", "sslchecker-restore-*.db")
	if err != nil {
		a.redirect(w, r, "/backups", "无法保存上传文件")
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, io.LimitReader(file, 32<<20)); err != nil {
		tmp.Close()
		a.redirect(w, r, "/backups", "读取上传文件失败")
		return
	}
	if err := tmp.Close(); err != nil {
		a.redirect(w, r, "/backups", "读取上传文件失败")
		return
	}
	if err := a.store.Restore(tmpName); err != nil {
		a.redirect(w, r, "/backups", "恢复失败："+err.Error())
		return
	}
	if err := a.reloadAuth(); err != nil {
		log.Printf("恢复后重新加载口令失败: %v", err)
	}
	http.SetCookie(w, &http.Cookie{Name: "sslchecker_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	if a.passwordHashNow() == "" && a.loopback {
		a.redirect(w, r, "/", "数据库已恢复")
		return
	}
	a.redirect(w, r, "/login", "数据库已恢复，请重新登录")
}

func (a *App) domainOr404(w http.ResponseWriter, r *http.Request) (Domain, bool) {
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return Domain{}, false
	}
	d, err := a.store.Domain(id)
	if err != nil {
		http.NotFound(w, r)
		return Domain{}, false
	}
	return d, true
}

func pathID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func formInt(r *http.Request, name string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
	if err != nil {
		return def
	}
	return n
}
