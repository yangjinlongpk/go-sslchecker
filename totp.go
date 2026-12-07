package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func newMFASecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return enc.EncodeToString(buf), nil
}

func decodeMFASecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(s, " ", "")))
	if s == "" {
		return nil, fmt.Errorf("缺少 MFA 密钥")
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	b, err := enc.DecodeString(s)
	if err != nil || len(b) < 10 {
		return nil, fmt.Errorf("MFA 密钥无效")
	}
	return b, nil
}

func otpauthURI(secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", "go-sslchecker")
	v.Set("period", "30")
	v.Set("digits", "6")
	return "otpauth://totp/" + url.PathEscape("go-sslchecker:admin") + "?" + v.Encode()
}

func hotp(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000)
}

func totpAt(secret []byte, now time.Time) string {
	return hotp(secret, uint64(now.Unix()/30))
}

func totpMatch(secret []byte, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	counter := now.Unix() / 30
	for _, delta := range []int64{-1, 0, 1} {
		want := hotp(secret, uint64(counter+delta))
		if hmac.Equal([]byte(want), []byte(code)) {
			return true
		}
	}
	return false
}
