package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var errExists = errors.New("该域名和端口已在监控列表中")
var errNotFound = errors.New("域名不存在")

type notifyMeta struct {
	Kind     string
	Title    string
	Body     string
	Response string
	OK       bool
	At       time.Time
	Sig      string
}

type Store struct {
	mu        sync.Mutex
	db        *sql.DB
	dir       string
	path      string
	backupDir string
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	backupDir := filepath.Join(dir, "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "sslchecker.db")
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, dir: dir, path: path, backupDir: backupDir}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return s, nil
}

func openDB(path string) (*sql.DB, error) {
	dsn := "file:" + filepath.ToSlash(path) + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domains (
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
  fail_streak INTEGER NOT NULL DEFAULT 0,
  last_ips TEXT NOT NULL DEFAULT '',
  last_peer TEXT NOT NULL DEFAULT '',
  UNIQUE(host, port)
);
CREATE TABLE IF NOT EXISTS checks (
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
  findings_json TEXT NOT NULL DEFAULT '[]',
  resolved_ips TEXT NOT NULL DEFAULT '',
  peer_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_checks_domain ON checks(domain_id, id DESC);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER REFERENCES domains(id) ON DELETE SET NULL,
  host TEXT NOT NULL DEFAULT '',
  sent_at TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  ok INTEGER NOT NULL,
  response TEXT NOT NULL DEFAULT ''
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	if err := s.ensureColumn("domains", "fail_streak", `ALTER TABLE domains ADD COLUMN fail_streak INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := s.ensureColumn("domains", "last_ips", `ALTER TABLE domains ADD COLUMN last_ips TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := s.ensureColumn("domains", "last_peer", `ALTER TABLE domains ADD COLUMN last_peer TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := s.ensureColumn("checks", "resolved_ips", `ALTER TABLE checks ADD COLUMN resolved_ips TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := s.ensureColumn("checks", "peer_ip", `ALTER TABLE checks ADD COLUMN peer_ip TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	def := defaultSettings()
	pairs := map[string]string{
		"interval_min":         fmt.Sprintf("%d", def.IntervalMin),
		"warn_days":            fmt.Sprintf("%d", def.WarnDays),
		"crit_days":            fmt.Sprintf("%d", def.CritDays),
		"remind_hours":         fmt.Sprintf("%d", def.RemindHours),
		"notify_recovery":      "1",
		"webhook":              "",
		"backup_keep":          fmt.Sprintf("%d", def.BackupKeep),
		"backup_hour":          fmt.Sprintf("%d", def.BackupHour),
		"password_hash":        "",
		"password_must_change": "0",
		"session_secret":       "",
		"mfa_secret":           "",
		"mfa_enabled":          "0",
		"mfa_pending":          "",
		"last_backup_date":     "",
	}
	for k, v := range pairs {
		if _, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING`, k, v); err != nil {
			return err
		}
	}
	var secret string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key='session_secret'`).Scan(&secret); err != nil {
		return err
	}
	if secret == "" {
		secret = randHex(32)
		if _, err := s.db.Exec(`UPDATE settings SET value=? WHERE key='session_secret'`, secret); err != nil {
			return err
		}
	}
	return nil
}

// table is a fixed identifier from migrate, never request data.
func (s *Store) ensureColumn(table, name, alter string) error {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var col, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &col, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if col == name {
			found = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil || found {
		return err
	}
	_, err = s.db.Exec(alter)
	return err
}

func (s *Store) Settings() (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settingsLocked()
}

func (s *Store) settingsLocked() (Settings, error) {
	st := defaultSettings()
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return st, err
		}
		switch k {
		case "interval_min":
			st.IntervalMin = atoiDefault(v, st.IntervalMin)
		case "warn_days":
			st.WarnDays = atoiDefault(v, st.WarnDays)
		case "crit_days":
			st.CritDays = atoiDefault(v, st.CritDays)
		case "remind_hours":
			st.RemindHours = atoiDefault(v, st.RemindHours)
		case "notify_recovery":
			st.NotifyRecovery = v != "0"
		case "webhook":
			st.Webhook = v
		case "backup_keep":
			st.BackupKeep = atoiDefault(v, st.BackupKeep)
		case "backup_hour":
			st.BackupHour = atoiDefault(v, st.BackupHour)
		case "password_hash":
			st.PasswordHash = v
		case "password_must_change":
			st.PasswordMustChange = v == "1"
		case "session_secret":
			st.SessionSecret = v
		case "mfa_secret":
			st.MFASecret = v
		case "mfa_enabled":
			st.MFAEnabled = v == "1"
		case "mfa_pending":
			st.MFAPending = v
		}
	}
	return st, rows.Err()
}

func (s *Store) SaveSettings(st Settings) error {
	st, err := cleanSettings(st)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	pairs := map[string]string{
		"interval_min":    fmt.Sprintf("%d", st.IntervalMin),
		"warn_days":       fmt.Sprintf("%d", st.WarnDays),
		"crit_days":       fmt.Sprintf("%d", st.CritDays),
		"remind_hours":    fmt.Sprintf("%d", st.RemindHours),
		"notify_recovery": boolText(st.NotifyRecovery),
		"backup_keep":     fmt.Sprintf("%d", st.BackupKeep),
		"backup_hour":     fmt.Sprintf("%d", st.BackupHour),
	}
	for k, v := range pairs {
		if _, err := tx.Exec(`UPDATE settings SET value=? WHERE key=?`, v, k); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func cleanSettings(st Settings) (Settings, error) {
	if st.IntervalMin < 5 || st.IntervalMin > 10080 {
		return st, fmt.Errorf("检测间隔需在 5 分钟到 7 天之间")
	}
	if st.CritDays < 1 || st.WarnDays < 1 || st.CritDays > 365 || st.WarnDays > 365 || st.CritDays >= st.WarnDays {
		return st, fmt.Errorf("严重天数要小于警告天数，且都在 1 到 365 之间")
	}
	if st.RemindHours < 1 || st.RemindHours > 168 {
		return st, fmt.Errorf("重复提醒间隔需在 1 到 168 小时之间")
	}
	if st.BackupKeep < 1 || st.BackupKeep > 90 {
		return st, fmt.Errorf("备份保留份数需在 1 到 90 之间")
	}
	if st.BackupHour < 0 || st.BackupHour > 23 {
		return st, fmt.Errorf("每日备份小时需在 0 到 23 之间")
	}
	return st, nil
}

func (s *Store) SetWebhook(webhook string) error {
	if webhook != "" {
		if _, err := parseWebhook(webhook); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE settings SET value=? WHERE key='webhook'`, webhook)
	return err
}

func (s *Store) SetPassword(hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE settings SET value=? WHERE key='password_hash'`, hash)
	return err
}

// EnsureInitialPassword hashes a new random password when none is stored.
// The plaintext is returned only in that case and is never written to the database.
func (s *Store) EnsureInitialPassword() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var hash string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key='password_hash'`).Scan(&hash); err != nil {
		return "", err
	}
	if hash != "" {
		return "", nil
	}
	plain, err := randomPassword()
	if err != nil {
		return "", err
	}
	hashed, err := hashPassword(plain)
	if err != nil {
		return "", err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE settings SET value=? WHERE key='password_hash'`, hashed); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE settings SET value='1' WHERE key='password_must_change'`); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return plain, nil
}

func (s *Store) SetMustChange(must bool) error {
	v := "0"
	if must {
		v = "1"
	}
	return s.SetSetting("password_must_change", v)
}

func (s *Store) SetMFAPending(secret string) error {
	return s.SetSetting("mfa_pending", secret)
}

func (s *Store) EnableMFA(secret string) error {
	if secret == "" {
		return fmt.Errorf("缺少 MFA 密钥")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE settings SET value=? WHERE key='mfa_secret'`, secret); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE settings SET value='1' WHERE key='mfa_enabled'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE settings SET value='' WHERE key='mfa_pending'`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ClearMFA() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE settings SET value='' WHERE key='mfa_secret'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE settings SET value='0' WHERE key='mfa_enabled'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE settings SET value='' WHERE key='mfa_pending'`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Setting(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) ListDomains() ([]Domain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT ` + domainCols + ` FROM domains ORDER BY
		CASE WHEN last_not_after = '' THEN 1 ELSE 0 END,
		last_not_after,
		host, port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) Domain(id int64) (Domain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow(`SELECT `+domainCols+` FROM domains WHERE id=?`, id)
	d, err := scanDomain(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, errNotFound
	}
	return d, err
}

func (s *Store) AddDomain(host string, port int, note string) (int64, error) {
	note = limitRunes(strings.TrimSpace(note), 200)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT INTO domains(host, port, enabled, note, created_at, updated_at) VALUES(?, ?, 1, ?, ?, ?)`,
		host, port, note, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, errExists
		}
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateDomain(id int64, note string, enabled bool) error {
	note = limitRunes(strings.TrimSpace(note), 200)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE domains SET note=?, enabled=?, updated_at=? WHERE id=?`, note, boolInt(enabled), now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errNotFound
	}
	return nil
}

func (s *Store) DeleteDomain(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM domains WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errNotFound
	}
	return nil
}

func (s *Store) CommitCheck(id int64, host string, res Result, meta *notifyMeta) error {
	chain, err := json.Marshal(res.Certs)
	if err != nil {
		return err
	}
	findings, err := json.Marshal(res.Findings)
	if err != nil {
		return err
	}
	checked := res.CheckedAt.UTC().Format(time.RFC3339Nano)
	notAfter := ""
	if !res.NotAfter.IsZero() {
		notAfter = res.NotAfter.UTC().Format(time.RFC3339Nano)
	}
	var days any
	if res.HasLeaf {
		days = res.DaysLeft
	}
	flags := flagList(res)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var prevStatus string
	var prevStreak int
	if err := tx.QueryRow(`SELECT last_status, fail_streak FROM domains WHERE id=?`, id).Scan(&prevStatus, &prevStreak); err != nil {
		return err
	}
	streak := nextFailStreak(prevStreak, res.Status)
	keepSuccess := res.Status == statusError && (prevStatus == statusOK || prevStatus == statusWarn || prevStatus == statusCrit)
	ips := joinIPs(res.ResolvedIPs)
	_, err = tx.Exec(`INSERT INTO checks(
		domain_id, checked_at, status, error, tls_version, cipher, alpn, group_name, hybrid, ocsp_stapled,
		verified, verify_error, days_left, not_after, fingerprint, subject, issuer, chain_json, findings_json,
		resolved_ips, peer_ip
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, checked, res.Status, res.Error, res.TLSVersion, res.Cipher, res.ALPN, res.Group, boolInt(res.Hybrid), boolInt(res.OCSPStapled),
		boolInt(res.Verified), res.VerifyError, days, notAfter, res.Fingerprint, res.Subject, res.Issuer, string(chain), string(findings),
		ips, res.PeerIP)
	if err != nil {
		return err
	}
	if keepSuccess {
		if ips != "" {
			_, err = tx.Exec(`UPDATE domains SET last_checked_at=?, last_error=?, fail_streak=?, last_ips=?, last_peer=?, updated_at=? WHERE id=?`,
				checked, res.Error, streak, ips, res.PeerIP, checked, id)
		} else {
			_, err = tx.Exec(`UPDATE domains SET last_checked_at=?, last_error=?, fail_streak=?, updated_at=? WHERE id=?`,
				checked, res.Error, streak, checked, id)
		}
	} else {
		_, err = tx.Exec(`UPDATE domains SET
			last_status=?, last_checked_at=?, last_not_after=?, last_days_left=?, last_fingerprint=?,
			last_issuer=?, last_error=?, last_flags=?, last_tls=?, last_group=?, fail_streak=?, last_ips=?, last_peer=?, updated_at=?
			WHERE id=?`,
			res.Status, checked, notAfter, days, res.Fingerprint, res.Issuer, res.Error, flags, res.TLSVersion, res.Group, streak, ips, res.PeerIP, checked, id)
	}
	if err != nil {
		return err
	}
	if meta != nil {
		_, err = tx.Exec(`INSERT INTO notifications(domain_id, host, sent_at, kind, title, body, ok, response) VALUES(?,?,?,?,?,?,?,?)`,
			id, host, meta.At.UTC().Format(time.RFC3339Nano), meta.Kind, meta.Title, meta.Body, boolInt(meta.OK), meta.Response)
		if err != nil {
			return err
		}
		if meta.OK {
			_, err = tx.Exec(`UPDATE domains SET last_notify_at=?, last_notify_sig=? WHERE id=?`,
				meta.At.UTC().Format(time.RFC3339Nano), meta.Sig, id)
			if err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`DELETE FROM checks WHERE domain_id=? AND id NOT IN (
		SELECT id FROM checks WHERE domain_id=? ORDER BY id DESC LIMIT 90)
		AND id NOT IN (
		SELECT id FROM checks WHERE domain_id=? AND status != ? ORDER BY id DESC LIMIT 1)`, id, id, id, statusError); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT 300)`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) LatestCheck(domainID int64) (CheckRow, bool, error) {
	return s.latestCheck(domainID, "")
}

func (s *Store) LatestSuccess(domainID int64) (CheckRow, bool, error) {
	return s.latestCheck(domainID, statusError)
}

func (s *Store) latestCheck(domainID int64, excludeStatus string) (CheckRow, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	query := `SELECT ` + checkCols + ` FROM checks WHERE domain_id=?`
	args := []any{domainID}
	if excludeStatus != "" {
		query += ` AND status != ?`
		args = append(args, excludeStatus)
	}
	query += ` ORDER BY id DESC LIMIT 1`
	row := s.db.QueryRow(query, args...)
	item, err := scanCheck(row)
	if errors.Is(err, sql.ErrNoRows) {
		return CheckRow{}, false, nil
	}
	if err != nil {
		return CheckRow{}, false, err
	}
	return item, true, nil
}

func (s *Store) History(domainID int64, limit int) ([]CheckRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT `+checkCols+` FROM checks WHERE domain_id=? ORDER BY id DESC LIMIT ?`, domainID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CheckRow
	for rows.Next() {
		item, err := scanCheck(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) Notifications(limit int) ([]Notification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, domain_id, host, sent_at, kind, title, body, ok, response
		FROM notifications ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notification
	for rows.Next() {
		var n Notification
		var domainID sql.NullInt64
		var sent string
		var okN int
		if err := rows.Scan(&n.ID, &domainID, &n.Host, &sent, &n.Kind, &n.Title, &n.Body, &okN, &n.Response); err != nil {
			return nil, err
		}
		if domainID.Valid {
			n.DomainID = domainID.Int64
		}
		n.SentAt = parseTime(sent)
		n.OK = okN == 1
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) AddNotification(n Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var domain any
	if n.DomainID > 0 {
		domain = n.DomainID
	}
	_, err := s.db.Exec(`INSERT INTO notifications(domain_id, host, sent_at, kind, title, body, ok, response) VALUES(?,?,?,?,?,?,?,?)`,
		domain, n.Host, n.SentAt.UTC().Format(time.RFC3339Nano), n.Kind, n.Title, n.Body, boolInt(n.OK), n.Response)
	return err
}

const domainCols = `id, host, port, enabled, note, created_at, updated_at, last_status, last_checked_at, last_not_after,
last_days_left, last_fingerprint, last_issuer, last_error, last_flags, last_tls, last_group, last_notify_at, last_notify_sig, fail_streak, last_ips, last_peer`

const checkCols = `id, checked_at, status, error, tls_version, cipher, alpn, group_name, hybrid, ocsp_stapled,
verified, verify_error, days_left, not_after, fingerprint, subject, issuer, chain_json, findings_json, resolved_ips, peer_ip`

type scanner interface {
	Scan(dest ...any) error
}

func scanDomain(row scanner) (Domain, error) {
	var d Domain
	var enabled int
	var created, updated, checked, notAfter, notify string
	var days sql.NullInt64
	err := row.Scan(&d.ID, &d.Host, &d.Port, &enabled, &d.Note, &created, &updated, &d.LastStatus, &checked, &notAfter,
		&days, &d.LastFingerprint, &d.LastIssuer, &d.LastError, &d.LastFlags, &d.LastTLS, &d.LastGroup, &notify, &d.LastNotifySig, &d.FailStreak, &d.LastIPs, &d.LastPeer)
	if err != nil {
		return Domain{}, err
	}
	d.Enabled = enabled == 1
	d.CreatedAt = parseTime(created)
	d.UpdatedAt = parseTime(updated)
	d.LastCheckedAt = parseTime(checked)
	d.LastNotAfter = parseTime(notAfter)
	d.LastNotifyAt = parseTime(notify)
	if days.Valid {
		v := int(days.Int64)
		d.LastDaysLeft = &v
	}
	return d, nil
}

func scanCheck(row scanner) (CheckRow, error) {
	var c CheckRow
	var checked, notAfter, chain, findings, resolved string
	var hybrid, ocsp, verified int
	var days sql.NullInt64
	err := row.Scan(&c.ID, &checked, &c.Status, &c.Error, &c.TLSVersion, &c.Cipher, &c.ALPN, &c.Group, &hybrid, &ocsp,
		&verified, &c.VerifyError, &days, &notAfter, &c.Fingerprint, &c.Subject, &c.Issuer, &chain, &findings, &resolved, &c.PeerIP)
	if err != nil {
		return CheckRow{}, err
	}
	c.CheckedAt = parseTime(checked)
	c.NotAfter = parseTime(notAfter)
	c.Hybrid = hybrid == 1
	c.OCSPStapled = ocsp == 1
	c.Verified = verified == 1
	if days.Valid {
		v := int(days.Int64)
		c.DaysLeft = &v
	}
	if chain != "" {
		_ = json.Unmarshal([]byte(chain), &c.Chain)
	}
	if findings != "" {
		_ = json.Unmarshal([]byte(findings), &c.Findings)
	}
	c.ResolvedIPs = splitIPs(resolved)
	return c, nil
}

func joinIPs(ips []string) string {
	if len(ips) > 32 {
		ips = ips[:32]
	}
	return strings.Join(ips, ",")
}

func splitIPs(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func flagList(res Result) string {
	seen := map[string]bool{}
	var xs []string
	for _, f := range res.Findings {
		if seen[f.Code] {
			continue
		}
		seen[f.Code] = true
		xs = append(xs, f.Code)
	}
	return strings.Join(xs, ",")
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}
		}
	}
	return t
}

func atoiDefault(s string, def int) int {
	var n int
	if _, err := fmt.Sscan(s, &n); err != nil {
		return def
	}
	return n
}

func boolText(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
