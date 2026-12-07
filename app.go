package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type App struct {
	store    *Store
	addr     string
	loopback bool
	loc      *time.Location
	root     context.Context

	scanMu sync.Mutex
	lockMu sync.Mutex
	locks  map[int64]*sync.Mutex

	stateMu  sync.Mutex
	lastScan time.Time

	limitMu sync.Mutex
	fails   map[string][]time.Time

	authMu       sync.RWMutex
	secret       []byte
	passwordHash string

	captchaMu sync.Mutex
	captchas  map[string]captchaSlot
}

func newApp(store *Store, addr string, loc *time.Location) (*App, error) {
	a := &App{store: store, addr: addr, loc: loc, loopback: isLoopbackAddr(addr), locks: map[int64]*sync.Mutex{}}
	if err := a.reloadAuth(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *App) reloadAuth() error {
	st, err := a.store.Settings()
	if err != nil {
		return err
	}
	secret, err := hex.DecodeString(st.SessionSecret)
	if err != nil || len(secret) < 16 {
		return fmt.Errorf("会话密钥无效")
	}
	a.authMu.Lock()
	a.secret = secret
	a.passwordHash = st.PasswordHash
	a.authMu.Unlock()
	return nil
}

func (a *App) passwordHashNow() string {
	a.authMu.RLock()
	defer a.authMu.RUnlock()
	return a.passwordHash
}

func (a *App) setPasswordHash(hash string) {
	a.authMu.Lock()
	a.passwordHash = hash
	a.authMu.Unlock()
}

func (a *App) sessionSecret() []byte {
	a.authMu.RLock()
	defer a.authMu.RUnlock()
	if len(a.secret) == 0 {
		return nil
	}
	out := make([]byte, len(a.secret))
	copy(out, a.secret)
	return out
}

func (a *App) domainLock(id int64) *sync.Mutex {
	a.lockMu.Lock()
	defer a.lockMu.Unlock()
	if a.locks == nil {
		a.locks = map[int64]*sync.Mutex{}
	}
	l := a.locks[id]
	if l == nil {
		l = &sync.Mutex{}
		a.locks[id] = l
	}
	return l
}

var (
	checkHostFn  = CheckHost
	sendNotifyFn = sendWeCom
)

func (a *App) checkDomain(ctx context.Context, id int64) (Result, error) {
	return a.checkSaved(ctx, id, false)
}

func (a *App) checkSaved(ctx context.Context, id int64, retry bool) (Result, error) {
	l := a.domainLock(id)
	l.Lock()
	defer l.Unlock()
	d, err := a.store.Domain(id)
	if err != nil {
		return Result{}, err
	}
	if retry && !d.Enabled {
		return Result{}, nil
	}
	st, err := a.store.Settings()
	if err != nil {
		return Result{}, err
	}
	res := a.probe(ctx, d, st, retry)
	if retry && res.Status == statusError && ctx.Err() == nil {
		log.Printf("检测 %s:%d 失败，重试一次", d.Host, d.Port)
		res = a.probe(ctx, d, st, true)
	}
	if retry && ctx.Err() != nil && res.Status == statusError {
		log.Printf("检测 %s:%d 被中断，不记入连续失败", d.Host, d.Port)
		return res, nil
	}
	streak := nextFailStreak(d.FailStreak, res.Status)
	meta := a.prepareNotify(d, res, st, time.Now(), streak)
	if err := a.store.CommitCheck(d.ID, net.JoinHostPort(d.Host, strconv.Itoa(d.Port)), res, meta); err != nil {
		return res, err
	}
	if res.Status == statusError {
		log.Printf("检测 %s:%d -> %s，连续 %d 次", d.Host, d.Port, res.Status, streak)
	} else {
		log.Printf("检测 %s:%d -> %s", d.Host, d.Port, res.Status)
	}
	return res, nil
}

func (a *App) probe(ctx context.Context, d Domain, st Settings, limit bool) Result {
	if limit {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
	}
	return checkHostFn(ctx, d.Host, d.Port, time.Now(), st.WarnDays, st.CritDays, d.LastFingerprint)
}

func (a *App) prepareNotify(d Domain, res Result, st Settings, now time.Time, failStreak int) *notifyMeta {
	prev := notifyPrev{
		Status:      d.LastStatus,
		Fingerprint: d.LastFingerprint,
		NotifySig:   d.LastNotifySig,
		NotifyAt:    d.LastNotifyAt,
	}
	ok, kind := shouldNotify(prev, res, now, time.Duration(st.RemindHours)*time.Hour, st.NotifyRecovery, strings.TrimSpace(st.Webhook) != "", failStreak)
	if !ok {
		return nil
	}
	title, body := buildMarkdown(kind, d.Host, d.Port, res)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	resp, err := sendNotifyFn(ctx, st.Webhook, body)
	success := err == nil
	msg := resp
	if err != nil {
		msg = err.Error()
		log.Printf("企业微信通知失败 %s:%d: %s", d.Host, d.Port, redact(msg))
	}
	return &notifyMeta{
		Kind: kind, Title: title, Body: body, Response: limitRunes(msg, 500),
		OK: success, At: now, Sig: notifySig(res),
	}
}

func (a *App) scan(ctx context.Context) {
	if !a.scanMu.TryLock() {
		log.Printf("已有全量检测在进行，跳过本轮")
		return
	}
	defer a.scanMu.Unlock()
	domains, err := a.store.ListDomains()
	if err != nil {
		log.Printf("读取域名失败: %v", err)
		return
	}
	for _, d := range domains {
		if ctx.Err() != nil {
			log.Printf("全量检测被中断")
			return
		}
		if !d.Enabled {
			continue
		}
		if _, err := a.checkSaved(ctx, d.ID, true); err != nil {
			log.Printf("检测 %d: %v", d.ID, err)
		}
	}
	a.stateMu.Lock()
	a.lastScan = time.Now()
	a.stateMu.Unlock()
}

func (a *App) loop(ctx context.Context) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a.maybeBackup(time.Now())
		a.scan(ctx)
		interval := 6 * time.Hour
		if st, err := a.store.Settings(); err == nil && st.IntervalMin >= 5 {
			interval = time.Duration(st.IntervalMin) * time.Minute
		}
		timer.Reset(interval)
	}
}

func (a *App) maybeBackup(now time.Time) {
	st, err := a.store.Settings()
	if err != nil {
		log.Printf("读取设置失败: %v", err)
		return
	}
	today := now.In(a.loc).Format("2006-01-02")
	last, err := a.store.Setting("last_backup_date")
	if err != nil {
		return
	}
	if last == today {
		return
	}
	if last != "" && now.In(a.loc).Hour() < st.BackupHour {
		return
	}
	path, err := a.store.Backup(now)
	if err != nil {
		log.Printf("自动备份失败: %v", err)
		return
	}
	if err := a.store.PruneBackups(st.BackupKeep); err != nil {
		log.Printf("清理旧备份失败: %v", err)
	}
	if err := a.store.SetSetting("last_backup_date", today); err != nil {
		log.Printf("记录备份日期失败: %v", err)
	}
	log.Printf("已备份数据库: %s", path)
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	switch strings.Trim(strings.ToLower(host), "[]") {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func listenAllowed(addr string, hasPassword bool) error {
	if hasPassword || isLoopbackAddr(addr) {
		return nil
	}
	return fmt.Errorf("监听非本机地址时必须先设置口令：-password 或环境变量 SSLCHECKER_PASSWORD")
}
