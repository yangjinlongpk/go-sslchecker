package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/big"
	mathrand "math/rand/v2"
	"strings"
	"time"
)

type captchaSlot struct {
	answer string
	exp    time.Time
}

func randInt(n int) (int, error) {
	if n <= 0 {
		return 0, fmt.Errorf("范围无效")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func randomPassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	parts := make([]string, 4)
	for i := range parts {
		buf := make([]byte, 4)
		for j := range buf {
			n, err := randInt(len(alphabet))
			if err != nil {
				return "", err
			}
			buf[j] = alphabet[n]
		}
		parts[i] = string(buf)
	}
	return strings.Join(parts, "-"), nil
}

func newCaptchaText() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	buf := make([]byte, 5)
	for i := range buf {
		n, err := randInt(len(alphabet))
		if err != nil {
			return "", err
		}
		buf[i] = alphabet[n]
	}
	return string(buf), nil
}

func normalizeCaptcha(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

func (a *App) issueCaptcha() (string, string, error) {
	answer, err := newCaptchaText()
	if err != nil {
		return "", "", err
	}
	id := randHex(16)
	a.captchaMu.Lock()
	defer a.captchaMu.Unlock()
	if a.captchas == nil {
		a.captchas = map[string]captchaSlot{}
	}
	now := time.Now()
	if len(a.captchas) > 1000 {
		for k, v := range a.captchas {
			if now.After(v.exp) {
				delete(a.captchas, k)
			}
		}
	}
	a.captchas[id] = captchaSlot{answer: answer, exp: now.Add(5 * time.Minute)}
	return id, answer, nil
}

func (a *App) dropCaptcha(id string) {
	if id == "" {
		return
	}
	a.captchaMu.Lock()
	delete(a.captchas, id)
	a.captchaMu.Unlock()
}

func (a *App) takeCaptcha(id, answer string) bool {
	if id == "" {
		return false
	}
	a.captchaMu.Lock()
	slot, ok := a.captchas[id]
	delete(a.captchas, id)
	a.captchaMu.Unlock()
	if !ok || time.Now().After(slot.exp) {
		return false
	}
	got := normalizeCaptcha(answer)
	if len(got) != len(slot.answer) || got == "" {
		return false
	}
	return hmacEqual(got, slot.answer)
}

func hmacEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range len(a) {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func captchaPNG(code string) ([]byte, error) {
	const w, h = 168, 56
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	bg := color.RGBA{246, 241, 231, 255}
	ink := color.RGBA{36, 48, 38, 255}
	noise := color.RGBA{168, 146, 114, 255}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, bg)
		}
	}
	var seed [16]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	rng := mathrand.New(mathrand.NewPCG(
		uint64(seed[0])|uint64(seed[1])<<8|uint64(seed[2])<<16|uint64(seed[3])<<24|uint64(seed[4])<<32|uint64(seed[5])<<40|uint64(seed[6])<<48|uint64(seed[7])<<56,
		uint64(seed[8])|uint64(seed[9])<<8|uint64(seed[10])<<16|uint64(seed[11])<<24|uint64(seed[12])<<32|uint64(seed[13])<<40|uint64(seed[14])<<48|uint64(seed[15])<<56,
	))
	for i := 0; i < 7; i++ {
		drawLine(img, rng.IntN(w), rng.IntN(h), rng.IntN(w), rng.IntN(h), noise)
	}
	for i, ch := range code {
		glyph, ok := font5x7[byte(ch)]
		if !ok {
			continue
		}
		x0 := 10 + i*32 + rng.IntN(4)
		y0 := 6 + rng.IntN(8)
		for row := 0; row < 7; row++ {
			bits := glyph[row]
			for col := 0; col < 5; col++ {
				if bits&(1<<uint(4-col)) == 0 {
					continue
				}
				px := x0 + col*3
				py := y0 + row*3
				for dy := 0; dy < 3; dy++ {
					for dx := 0; dx < 3; dx++ {
						if px+dx < w && py+dy < h {
							img.SetRGBA(px+dx, py+dy, ink)
						}
					}
				}
			}
		}
	}
	for i := 0; i < 50; i++ {
		img.SetRGBA(rng.IntN(w), rng.IntN(h), noise)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func drawLine(img *image.RGBA, x0, y0, x1, y1 int, c color.RGBA) {
	dx := x1 - x0
	dy := y1 - y0
	if dx < 0 {
		dx = -dx
	}
	if dy < 0 {
		dy = -dy
	}
	sx, sy := 1, 1
	if x0 > x1 {
		sx = -1
	}
	if y0 > y1 {
		sy = -1
	}
	err := dx - dy
	b := img.Bounds()
	for {
		if x0 >= b.Min.X && x0 < b.Max.X && y0 >= b.Min.Y && y0 < b.Max.Y {
			img.SetRGBA(x0, y0, c)
		}
		if x0 == x1 && y0 == y1 {
			return
		}
		e2 := 2 * err
		if e2 > -dy {
			err -= dy
			x0 += sx
		}
		if e2 < dx {
			err += dx
			y0 += sy
		}
	}
}

// 5x7 glyphs, each row is the low 5 bits, bit 4 is the leftmost pixel.
var font5x7 = map[byte][7]byte{
	'A': {0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001},
	'B': {0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110},
	'C': {0b01111, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b01111},
	'D': {0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110},
	'E': {0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111},
	'F': {0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000},
	'G': {0b01111, 0b10000, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111},
	'H': {0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001},
	'J': {0b00111, 0b00001, 0b00001, 0b00001, 0b10001, 0b10001, 0b01110},
	'K': {0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001},
	'L': {0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111},
	'M': {0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001},
	'N': {0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001},
	'P': {0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000},
	'Q': {0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101},
	'R': {0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001},
	'S': {0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110},
	'T': {0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100},
	'U': {0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110},
	'V': {0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100},
	'W': {0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b10101, 0b01010},
	'X': {0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001},
	'Y': {0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100},
	'Z': {0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111},
	'2': {0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111},
	'3': {0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110},
	'4': {0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010},
	'5': {0b11111, 0b10000, 0b10000, 0b11110, 0b00001, 0b00001, 0b11110},
	'6': {0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110},
	'7': {0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000},
	'8': {0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110},
	'9': {0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110},
}
