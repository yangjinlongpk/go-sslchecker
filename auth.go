package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type session struct {
	Exp       int64  `json:"e"`
	CSRF      string `json:"c"`
	Auth      bool   `json:"a"`
	Must      bool   `json:"m,omitempty"`
	CaptchaID string `json:"k,omitempty"`
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", fmt.Errorf("口令至少 8 位")
	}
	if len(password) > 200 {
		return "", fmt.Errorf("口令过长")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	const iter = 200000
	sum := pbkdf2Key([]byte(password), salt, iter, 32)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", iter, hex.EncodeToString(salt), hex.EncodeToString(sum)), nil
}

func checkPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 2000000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) < 16 {
		return false
	}
	got := pbkdf2Key([]byte(password), salt, iter, len(want))
	return hmac.Equal(got, want)
}

func pbkdf2Key(password, salt []byte, iter, keyLen int) []byte {
	prf := func() hash.Hash { return hmac.New(sha256.New, password) }
	hLen := sha256.Size
	num := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, num*hLen)
	for block := 1; block <= num; block++ {
		mac := prf()
		mac.Write(salt)
		var ib [4]byte
		ib[0] = byte(block >> 24)
		ib[1] = byte(block >> 16)
		ib[2] = byte(block >> 8)
		ib[3] = byte(block)
		mac.Write(ib[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac = prf()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func (a *App) writeSession(w http.ResponseWriter, s session) {
	raw, _ := json.Marshal(s)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, a.sessionSecret())
	_, _ = mac.Write([]byte(payload))
	val := payload + "." + hex.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{
		Name:     "sslchecker_session",
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
}

func (a *App) readSession(r *http.Request) (session, bool) {
	c, err := r.Cookie("sslchecker_session")
	secret := a.sessionSecret()
	if err != nil || secret == nil {
		return session{}, false
	}
	payload, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return session{}, false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	got, err := hex.DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac.Sum(nil)) {
		return session{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return session{}, false
	}
	var s session
	if err := json.Unmarshal(raw, &s); err != nil || s.CSRF == "" || s.Exp < time.Now().Unix() {
		return session{}, false
	}
	return s, true
}

func (a *App) loadSession(w http.ResponseWriter, r *http.Request) session {
	if s, ok := a.readSession(r); ok {
		return s
	}
	s := session{Exp: time.Now().Add(7 * 24 * time.Hour).Unix(), CSRF: randHex(16)}
	a.writeSession(w, s)
	return s
}

func (a *App) authorized(s session) bool {
	if s.Must || !s.Auth {
		if a.passwordHashNow() == "" && a.loopback && !s.Must {
			return true
		}
		return false
	}
	return true
}

func csrfOK(r *http.Request, s session) bool {
	if s.CSRF == "" {
		return false
	}
	if err := readPostedForm(r); err != nil {
		return false
	}
	return hmac.Equal([]byte(r.FormValue("csrf")), []byte(s.CSRF))
}

// readPostedForm reads urlencoded bodies and the multipart bodies sent by
// static/app.js. ParseForm leaves a multipart body unread, and FormValue
// will not parse it once r.Form is already set.
func readPostedForm(r *http.Request) error {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err == nil && media == "multipart/form-data" {
		return r.ParseMultipartForm(32 << 20)
	}
	return r.ParseForm()
}

func (a *App) tooManyFails(ip string) bool {
	a.limitMu.Lock()
	defer a.limitMu.Unlock()
	if a.fails == nil {
		a.fails = map[string][]time.Time{}
	}
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range a.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	a.fails[ip] = keep
	return len(keep) >= 8
}

func (a *App) markFail(ip string) {
	a.limitMu.Lock()
	defer a.limitMu.Unlock()
	if a.fails == nil {
		a.fails = map[string][]time.Time{}
	}
	a.fails[ip] = append(a.fails[ip], time.Now())
}

func (a *App) clearFails(ip string) {
	a.limitMu.Lock()
	defer a.limitMu.Unlock()
	delete(a.fails, ip)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
