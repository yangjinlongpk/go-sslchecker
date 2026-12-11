package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type page struct {
	Title       string
	Nav         string
	CSRF        string
	Flash       string
	Version     string
	Banner      string
	Open        bool
	Authed      bool
	HasPassword bool
	Partial     bool
	Body        any
}

type badgeView struct {
	Text  string
	Class string
}

type rowView struct {
	ID         int64
	Addr       string
	Note       string
	Status     string
	StatusText string
	Days       string
	Expiry     string
	Issuer     string
	Proto      string
	Checked    string
	Badges     []badgeView
	IPs        string
}

type dashView struct {
	Total    int
	OK       int
	Bad      int
	P256CA   int
	P256Leaf int
	Off      int
	LastScan string
	Rows     []rowView
}

type certView struct {
	Role    string
	Subject string
	Issuer  string
	Key     string
	Sig     string
	Window  string
	FP      string
	Names   string
	Source  string
	Class   string
}

type histView struct {
	When       string
	Status     string
	StatusText string
	Days       string
	Proto      string
	FP         string
	Error      string
}

type detailView struct {
	ID         int64
	Addr       string
	Note       string
	Enabled    bool
	Status     string
	StatusText string
	Checked    string
	TLS        string
	Cipher     string
	ALPN       string
	Group      string
	Verified   bool
	OCSP       bool
	Issuer     string
	Subject    string
	Expiry     string
	Days       string
	FP         string
	Error      string
	Verify     string
	Findings   []Finding
	Infos      []Finding
	Certs      []certView
	History    []histView
	HasCheck   bool
	Kept       bool
	KeptError  string
	KeptFrom   string
	FailAt     string
	FailStreak int
	IPs        string
}

type probePage struct {
	Host    string
	Port    int
	Message string
	Show    bool
	Result  detailView
}

type adviceView struct {
	AsOf        string
	ChromeUTC   string
	ChromeSH    string
	WindowsUTC  string
	WindowsSH   string
	DaysChrome  int
	DaysWindows int
	PastChrome  bool
	PastWindows bool
}

type settingsView struct {
	Interval    int
	Warn        int
	Crit        int
	Remind      int
	Keep        int
	Hour        int
	WebhookMask string
	HasWebhook  bool
	HasPassword bool
	Recovery    bool
	Addr        string
	MFAEnabled  bool
	MFAPending  string
	OTPAuth     string
}

type loginView struct {
	MFA bool
}

type fileView struct {
	Name string
	When string
	Size string
}

type backupView struct {
	Files []fileView
	Keep  int
}

type noteView struct {
	When   string
	Kind   string
	Title  string
	Body   string
	Result string
	Host   string
	OK     bool
}

type notesView struct {
	Items []noteView
}

func policyBanner(now time.Time, loc *time.Location) string {
	days := daysUntil(now, chromeP256CADeadline)
	local := chromeP256CADeadline.In(loc).Format("2006-01-02 15:04")
	if days < 0 {
		return fmt.Sprintf("Chrome 与 Edge 停止信任 ECDSA P-256 CA 的截止日期已过（2027-03-15 00:00 UTC，北京时间 %s）。", local)
	}
	return fmt.Sprintf("距离 Chrome 与 Edge 停止信任 ECDSA P-256 CA 还有 %d 天（2027-03-15 00:00 UTC，北京时间 %s）。", days, local)
}

func (a *App) sh(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.In(a.loc).Format("2006-01-02 15:04")
}

func (a *App) dashBody() (dashView, error) {
	domains, err := a.store.ListDomains()
	if err != nil {
		return dashView{}, err
	}
	view := dashView{}
	a.stateMu.Lock()
	view.LastScan = a.sh(a.lastScan)
	a.stateMu.Unlock()
	now := time.Now()
	for _, d := range domains {
		view.Total++
		if !d.Enabled {
			view.Off++
		} else {
			switch d.LastStatus {
			case statusOK:
				view.OK++
			case statusWarn, statusCrit, statusError:
				view.Bad++
			}
		}
		flags := splitFlags(d.LastFlags)
		if flags["p256_ca"] {
			view.P256CA++
		}
		if flags["p256_leaf"] {
			view.P256Leaf++
		}
		proto := d.LastTLS
		if d.LastGroup != "" {
			if proto != "" {
				proto += " · "
			}
			proto += d.LastGroup
		}
		if proto == "" {
			proto = "—"
		}
		expiry := "—"
		if !d.LastNotAfter.IsZero() {
			expiry = d.LastNotAfter.UTC().Format("2006-01-02")
		}
		text := statusText(d.LastStatus)
		if !d.Enabled {
			text = "已停用"
		}
		if d.Enabled && d.LastStatus == "" {
			text = "未检测"
		}
		view.Rows = append(view.Rows, rowView{
			ID:         d.ID,
			Addr:       net.JoinHostPort(d.Host, strconv.Itoa(d.Port)),
			Note:       d.Note,
			Status:     rowClass(d),
			StatusText: text,
			Days:       liveDays(now, d),
			Expiry:     expiry,
			Issuer:     emptyAs(d.LastIssuer, "—"),
			Proto:      proto,
			Checked:    a.sh(d.LastCheckedAt),
			Badges:     streakBadges(badges(flags), d.FailStreak),
			IPs:        formatResolved(splitIPs(d.LastIPs), d.LastPeer),
		})
	}
	return view, nil
}

func (a *App) detailBody(d Domain) (detailView, error) {
	latest, ok, err := a.store.LatestCheck(d.ID)
	if err != nil {
		return detailView{}, err
	}
	shown := latest
	kept := false
	if ok && latest.Status == statusError {
		prev, found, err := a.store.LatestSuccess(d.ID)
		if err != nil {
			return detailView{}, err
		}
		if found {
			shown = prev
			kept = true
		}
	}
	hist, err := a.store.History(d.ID, 15)
	if err != nil {
		return detailView{}, err
	}
	text := statusText(d.LastStatus)
	if !d.Enabled {
		text = "已停用"
	}
	if d.Enabled && d.LastStatus == "" {
		text = "未检测"
	}
	view := detailView{
		ID:         d.ID,
		Addr:       net.JoinHostPort(d.Host, strconv.Itoa(d.Port)),
		Note:       d.Note,
		Enabled:    d.Enabled,
		Status:     rowClass(d),
		StatusText: text,
		HasCheck:   ok,
		FailStreak: d.FailStreak,
	}
	if !ok {
		return view, nil
	}
	a.applyCheck(&view, shown)
	if d.LastIPs != "" || d.LastPeer != "" {
		view.IPs = formatResolved(splitIPs(d.LastIPs), d.LastPeer)
	}
	if kept {
		view.Kept = true
		view.KeptError = latest.Error
		view.KeptFrom = a.sh(shown.CheckedAt)
		view.FailAt = a.sh(latest.CheckedAt)
	}
	for _, h := range hist {
		view.History = append(view.History, histView{
			When:       a.sh(h.CheckedAt),
			Status:     h.Status,
			StatusText: statusText(h.Status),
			Days:       storedDays(h.DaysLeft),
			Proto:      strings.TrimSpace(h.TLSVersion + " " + h.Group),
			FP:         shortFP(h.Fingerprint),
			Error:      h.Error,
		})
	}
	return view, nil
}

func (a *App) probeResult(host string, port int, res Result) detailView {
	status := res.Status
	if status == "" {
		status = statusError
	}
	view := detailView{
		Addr:       net.JoinHostPort(host, strconv.Itoa(port)),
		Status:     status,
		StatusText: statusText(status),
		Enabled:    true,
	}
	a.applyCheck(&view, CheckRow{
		CheckedAt:   res.CheckedAt,
		Status:      res.Status,
		Error:       res.Error,
		TLSVersion:  res.TLSVersion,
		Cipher:      res.Cipher,
		ALPN:        res.ALPN,
		Group:       res.Group,
		OCSPStapled: res.OCSPStapled,
		Verified:    res.Verified,
		VerifyError: res.VerifyError,
		NotAfter:    res.NotAfter,
		Fingerprint: res.Fingerprint,
		Subject:     res.Subject,
		Issuer:      res.Issuer,
		Chain:       res.Certs,
		Findings:    res.Findings,
		ResolvedIPs: res.ResolvedIPs,
		PeerIP:      res.PeerIP,
	})
	return view
}

func (a *App) applyCheck(view *detailView, row CheckRow) {
	now := time.Now()
	view.HasCheck = true
	view.Checked = a.sh(row.CheckedAt)
	view.TLS = emptyAs(row.TLSVersion, "—")
	view.Cipher = emptyAs(row.Cipher, "—")
	view.ALPN = emptyAs(row.ALPN, "—")
	view.Group = emptyAs(row.Group, "—")
	view.Verified = row.Verified
	view.OCSP = row.OCSPStapled
	view.Issuer = emptyAs(row.Issuer, "—")
	view.Subject = emptyAs(row.Subject, "—")
	view.Error = row.Error
	view.Verify = row.VerifyError
	view.FP = row.Fingerprint
	view.IPs = formatResolved(row.ResolvedIPs, row.PeerIP)
	if !row.NotAfter.IsZero() {
		view.Expiry = row.NotAfter.UTC().Format("2006-01-02 15:04 UTC") + " / " + a.sh(row.NotAfter)
		view.Days = expiryLabel(now, row.NotAfter)
	} else {
		view.Expiry = "—"
		view.Days = "—"
	}
	for _, f := range row.Findings {
		if f.Severity == sevInfo {
			view.Infos = append(view.Infos, f)
		} else {
			view.Findings = append(view.Findings, f)
		}
	}
	for _, c := range row.Chain {
		names := append([]string{}, c.DNSNames...)
		names = append(names, c.IPs...)
		if len(names) > 12 {
			extra := len(names) - 12
			names = append(names[:12], fmt.Sprintf("另有 %d 个", extra))
		}
		source := "链上证书"
		if c.FromStore {
			source = "系统信任库"
		} else if c.SentByServer {
			source = "服务器发送"
		}
		class := ""
		if c.P256 && c.Role != "叶子" && c.Role != "自签名" {
			class = "bad"
		} else if c.Role == "叶子" && c.P256 {
			class = "info"
		}
		view.Certs = append(view.Certs, certView{
			Role:    c.Role,
			Subject: c.SubjectCN,
			Issuer:  c.IssuerCN,
			Key:     c.KeyDetail,
			Sig:     c.SigAlgo,
			Window:  a.sh(c.NotBefore) + " 至 " + a.sh(c.NotAfter),
			FP:      c.SHA256,
			Names:   strings.Join(names, "、"),
			Source:  source,
			Class:   class,
		})
	}
}

func (a *App) adviceBody(now time.Time) adviceView {
	return adviceView{
		AsOf:        policyAsOf,
		ChromeUTC:   chromeP256CADeadline.Format("2006-01-02 15:04 UTC"),
		ChromeSH:    chromeP256CADeadline.In(a.loc).Format("2006-01-02 15:04"),
		WindowsUTC:  windowsP256RootDeadline.Format("2006-01-02 15:04 UTC"),
		WindowsSH:   windowsP256RootDeadline.In(a.loc).Format("2006-01-02 15:04"),
		DaysChrome:  daysUntil(now, chromeP256CADeadline),
		DaysWindows: daysUntil(now, windowsP256RootDeadline),
		PastChrome:  !now.Before(chromeP256CADeadline),
		PastWindows: !now.Before(windowsP256RootDeadline),
	}
}

func (a *App) notesBody() (notesView, error) {
	items, err := a.store.Notifications(100)
	if err != nil {
		return notesView{}, err
	}
	view := notesView{}
	for _, n := range items {
		result := "已发送"
		if !n.OK {
			result = "失败"
		}
		view.Items = append(view.Items, noteView{
			When:   a.sh(n.SentAt),
			Kind:   kindText(n.Kind),
			Title:  n.Title,
			Body:   n.Body,
			Result: result,
			Host:   emptyAs(n.Host, "—"),
			OK:     n.OK,
		})
	}
	return view, nil
}

func (a *App) backupBody(keep int) (backupView, error) {
	files, err := a.store.ListBackups()
	if err != nil {
		return backupView{}, err
	}
	view := backupView{Keep: keep}
	for _, f := range files {
		view.Files = append(view.Files, fileView{
			Name: f.Name,
			When: a.sh(f.ModTime),
			Size: fmtBytes(f.Size),
		})
	}
	return view, nil
}

// formatResolved lists DNS answers, with the address used by the last connection first.
func formatResolved(ips []string, peer string) string {
	ordered := orderPeerFirst(ips, peer)
	if len(ordered) == 0 {
		return "—"
	}
	if peer != "" && len(ordered) > 1 && ordered[0] == peer {
		ordered[0] = peer + "（最近）"
	}
	return strings.Join(ordered, "\n")
}

func orderPeerFirst(ips []string, peer string) []string {
	rest := make([]string, 0, len(ips)+1)
	for _, ip := range ips {
		if peer != "" && ip == peer {
			continue
		}
		rest = append(rest, ip)
	}
	if peer == "" {
		return rest
	}
	return append([]string{peer}, rest...)
}

func splitFlags(s string) map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func streakBadges(out []badgeView, streak int) []badgeView {
	if streak > 0 {
		out = append(out, badgeView{Text: fmt.Sprintf("连续失败 %d 次", streak), Class: "warn"})
	}
	return out
}

func badges(flags map[string]bool) []badgeView {
	var out []badgeView
	if flags["p256_ca"] {
		out = append(out, badgeView{Text: "P-256 CA", Class: "bad"})
	}
	if flags["untrusted"] || flags["chain_incomplete"] || flags["self_signed"] {
		out = append(out, badgeView{Text: "链异常", Class: "bad"})
	}
	if flags["hostname"] {
		out = append(out, badgeView{Text: "域名不匹配", Class: "bad"})
	}
	if flags["expiry_leaf"] || flags["expiry_chain"] {
		out = append(out, badgeView{Text: "到期", Class: "warn"})
	}
	if flags["p256_leaf"] {
		out = append(out, badgeView{Text: "叶子 P-256", Class: "info"})
	}
	return out
}

func rowClass(d Domain) string {
	if !d.Enabled {
		return "off"
	}
	switch d.LastStatus {
	case statusOK, statusWarn, statusCrit, statusError:
		return d.LastStatus
	default:
		return "none"
	}
}

func liveDays(now time.Time, d Domain) string {
	if d.LastNotAfter.IsZero() {
		return "—"
	}
	return expiryLabel(now, d.LastNotAfter)
}

func storedDays(p *int) string {
	if p == nil {
		return "—"
	}
	if *p < 0 {
		return fmt.Sprintf("已过期 %d 天", -*p)
	}
	if *p == 0 {
		return "不足 1 天"
	}
	return fmt.Sprintf("%d 天", *p)
}

func shortFP(s string) string {
	if len(s) <= 12 {
		return emptyAs(s, "—")
	}
	return s[:12]
}

func emptyAs(s, alt string) string {
	if strings.TrimSpace(s) == "" {
		return alt
	}
	return s
}

func kindText(kind string) string {
	switch kind {
	case "alert":
		return "告警"
	case "remind":
		return "提醒"
	case "replaced":
		return "更换"
	case "recovery":
		return "恢复"
	case "test":
		return "测试"
	default:
		return kind
	}
}

func fmtBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
}

func shanghai() *time.Location {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		return time.FixedZone("CST", 8*3600)
	}
	return loc
}
