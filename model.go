package main

import "time"

const version = "1.0.0"

const (
	statusOK    = "ok"
	statusWarn  = "warn"
	statusCrit  = "crit"
	statusError = "error"

	// 自动批量检测里，同一域名连续这么多次检测失败才发企业微信。
	notifyFailStreak = 3

	sevInfo = "info"
	sevWarn = "warn"
	sevCrit = "crit"
)

// 厂商公告截止日期。页面会标明整理日期，避免把后续变化写成已经发生的事。
var (
	// Chrome Security Team, 2026-12-03: CA 密钥使用 ECDSA P-256 的链，自该时刻起不再默认信任。
	chromeP256CADeadline = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	// Microsoft Edge 博客, 2026-12-04: 同一时刻起，链上任意 P-256 CA（含根）不再信任，含 WebView2。
	edgeP256CADeadline = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	// 微软可信根计划同日宣布移除 ECDSA P-256 根证书信任。公开技术报道中的日期是这一天，范围是根证书。
	windowsP256RootDeadline = time.Date(2027, 2, 23, 0, 0, 0, 0, time.UTC)
	policyAsOf              = "2026-12-07"
)

type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Action   string `json:"action"`
}

type StoredCert struct {
	Role         string    `json:"role"`
	Subject      string    `json:"subject"`
	SubjectCN    string    `json:"subject_cn"`
	Issuer       string    `json:"issuer"`
	IssuerCN     string    `json:"issuer_cn"`
	Serial       string    `json:"serial"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	SigAlgo      string    `json:"sig_algo"`
	KeyDetail    string    `json:"key_detail"`
	Curve        string    `json:"curve"`
	Bits         int       `json:"bits"`
	IsCA         bool      `json:"is_ca"`
	SelfSigned   bool      `json:"self_signed"`
	P256         bool      `json:"p256"`
	SHA256       string    `json:"sha256"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IPs          []string  `json:"ips,omitempty"`
	SentByServer bool      `json:"sent_by_server"`
	FromStore    bool      `json:"from_store"`
}

type Result struct {
	Status       string       `json:"status"`
	Error        string       `json:"error,omitempty"`
	TLSVersion   string       `json:"tls_version,omitempty"`
	Cipher       string       `json:"cipher,omitempty"`
	ALPN         string       `json:"alpn,omitempty"`
	Group        string       `json:"group,omitempty"`
	Hybrid       bool         `json:"hybrid"`
	OCSPStapled  bool         `json:"ocsp_stapled"`
	Verified     bool         `json:"verified"`
	VerifyError  string       `json:"verify_error,omitempty"`
	HostnameOK   bool         `json:"hostname_ok"`
	DaysLeft     int          `json:"days_left"`
	HasLeaf      bool         `json:"has_leaf"`
	NotAfter     time.Time    `json:"not_after,omitempty"`
	NotBefore    time.Time    `json:"not_before,omitempty"`
	Fingerprint  string       `json:"fingerprint,omitempty"`
	Subject      string       `json:"subject,omitempty"`
	Issuer       string       `json:"issuer,omitempty"`
	Certs        []StoredCert `json:"certs,omitempty"`
	Findings     []Finding    `json:"findings,omitempty"`
	CheckedAt    time.Time    `json:"checked_at"`
	AIARecovered bool         `json:"aia_recovered"`
	ResolvedIPs  []string     `json:"resolved_ips,omitempty"`
	PeerIP       string       `json:"peer_ip,omitempty"`
}

type Domain struct {
	ID              int64
	Host            string
	Port            int
	Enabled         bool
	Note            string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	LastStatus      string
	LastCheckedAt   time.Time
	LastNotAfter    time.Time
	LastDaysLeft    *int
	LastFingerprint string
	LastIssuer      string
	LastError       string
	LastFlags       string
	LastTLS         string
	LastGroup       string
	LastNotifyAt    time.Time
	LastNotifySig   string
	FailStreak      int
	LastIPs         string
	LastPeer        string
}

type Settings struct {
	IntervalMin        int
	WarnDays           int
	CritDays           int
	RemindHours        int
	NotifyRecovery     bool
	Webhook            string
	BackupKeep         int
	BackupHour         int
	PasswordHash       string
	PasswordMustChange bool
	SessionSecret      string
	MFASecret          string
	MFAEnabled         bool
	MFAPending         string
}

func defaultSettings() Settings {
	return Settings{
		IntervalMin:    360,
		WarnDays:       30,
		CritDays:       14,
		RemindHours:    24,
		NotifyRecovery: true,
		BackupKeep:     14,
		BackupHour:     3,
	}
}

type CheckRow struct {
	ID          int64
	CheckedAt   time.Time
	Status      string
	Error       string
	TLSVersion  string
	Cipher      string
	ALPN        string
	Group       string
	Hybrid      bool
	OCSPStapled bool
	Verified    bool
	VerifyError string
	DaysLeft    *int
	NotAfter    time.Time
	Fingerprint string
	Subject     string
	Issuer      string
	Chain       []StoredCert
	Findings    []Finding
	ResolvedIPs []string
	PeerIP      string
}

type Notification struct {
	ID       int64
	DomainID int64
	Host     string
	SentAt   time.Time
	Kind     string
	Title    string
	Body     string
	OK       bool
	Response string
}

type BackupFile struct {
	Name    string
	ModTime time.Time
	Size    int64
}
