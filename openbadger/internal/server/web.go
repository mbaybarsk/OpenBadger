package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mbaybarsk/openbadger/internal/alerts"
	"github.com/mbaybarsk/openbadger/internal/auth/sso"
	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/oui"
	"github.com/mbaybarsk/openbadger/internal/profiles"
	protocolad "github.com/mbaybarsk/openbadger/internal/protocols/ad"
	"github.com/mbaybarsk/openbadger/internal/protocols/smb"
	"github.com/mbaybarsk/openbadger/internal/protocols/snmp"
	"github.com/mbaybarsk/openbadger/internal/protocols/ssh"
	"github.com/mbaybarsk/openbadger/internal/protocols/winrm"
	"github.com/mbaybarsk/openbadger/internal/schedules"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"github.com/mbaybarsk/openbadger/internal/targets"
	web "github.com/mbaybarsk/openbadger/internal/web"
)

const (
	pageLogin       = "login"
	pageDashboard   = "dashboard"
	pageJobs        = "jobs"
	pageJobDetail   = "job_detail"
	pageSchedules   = "schedules"
	pageAssets      = "assets"
	pageAssetDetail = "asset_detail"
	pageSettings    = "settings"
	webListLimit    = 200
	webAssetLimit   = 2000
	webRecentLimit  = 6
)

var (
	templateSetOnce sync.Once
	templateSetData *templateSet
	templateSetErr  error
)

type webUI struct {
	auth          *adminAuthService
	localUsers    *localUserService
	sso           *ssoService
	templates     *templateSet
	jobs          *jobService
	schedules     *scheduleService
	assets        *assetService
	alerts        *alertService
	sites         *siteService
	targetRanges  *targetRangeService
	credentials   *credentialProfileService
	scanProfiles  *scanProfileService
	apiTokens     *apiTokenService
	topology      *topologyService
	backup        *backupService
	authLimiter   *authRateLimiter
	enableDebug   bool
	metricsPublic bool
}

type templateSet struct {
	pages map[string]*template.Template
}

type basePageData struct {
	Title           string
	CurrentPath     string
	AdminUsername   string
	UserDisplayName string
	UserRole        string
	UserRoleLabel   string
	IsAdmin         bool
	FlashNotice     string
	FlashError      string
	ActiveJobCount  int
	UnackEventCount int
}

type loginPageData struct {
	basePageData
	Error          string
	Next           string
	SSOProviders   []sso.Provider
	ShowLocalLogin bool
}

type dashboardPageData struct {
	basePageData
	JobCount          int
	ActiveJobs        int
	ScheduleCount     int
	AssetCount        int
	VerifiedCount     int
	ProvisionalCount  int
	TargetRangeCount  int
	RecentJobs        []jobtypes.Record
	UpcomingSchedules []schedules.Record
	RecentAssets      []sqlite.AssetListItem
	DetectedSubnets   []targets.LocalSubnet
	SavedRanges       []targets.Record
	Credentials       []credentials.Profile
}

type jobsPageData struct {
	basePageData
	Jobs            []jobtypes.Record
	JobCounts       map[string]sqlite.JobSummaryCounts
	RunningCount    int
	QueuedCount     int
	SuccessCount    int
	FailedCount     int
	DetectedSubnets []targets.LocalSubnet
	SavedRanges     []targets.Record
	Credentials     []credentials.Profile
}

type jobDetailPageData struct {
	basePageData
	Detail  sqlite.JobDetail
	Targets string
}

type scheduleView struct {
	Record          schedules.Record
	TargetRangeName string
	TargetRangeCIDR string
	ScanProfileName string
	Capability      string
}

type schedulesPageData struct {
	basePageData
	Schedules       []scheduleView
	TargetRanges    []targets.Record
	ScanProfiles    []profiles.ScanProfile
	Credentials     []credentials.Profile
	DetectedSubnets []targets.LocalSubnet
}

type assetsPageData struct {
	basePageData
	Assets           []sqlite.AssetListItem
	VerifiedCount    int
	ProvisionalCount int
	UnreviewedCount  int
	IncludeArchived  bool
	Sites            []string
	AllTags          []string
}

type assetDetailPageData struct {
	basePageData
	Detail      sqlite.AssetDetail
	DisplayName string
	PrimaryIP   string
	PrimaryMAC  string
	Credentials []credentials.Profile
	OtherAssets []sqlite.AssetListItem
	PresetTags  []string
	SwitchPorts []SwitchPortBinding
}

type settingsPageData struct {
	basePageData
	Sites                []sqlite.Site
	TargetRanges         []targets.Record
	Credentials          []credentials.Profile
	ScanProfiles         []profiles.ScanProfile
	NotificationChannels []alerts.Channel
	DetectedSubnets      []targets.LocalSubnet
	APITokens            []sqlite.APIToken
	SSOProviders         []sso.Provider
	LocalUsers           []sqlite.LocalUser
	LocalLoginEnabled    bool
	RequireLocalMFA      bool
	EnabledSSOCount      int
	LocalMFACount        int
	CallbackBaseURL      string
	DisableLocalLogin    bool
	DatabaseInfo         DatabaseInfo
	DebugEnabled         bool
	MetricsPublic        bool
}

func newWebUI(options HandlerOptions) *webUI {
	templates := mustLoadTemplateSet()
	return &webUI{
		auth:          options.AdminAuthService,
		localUsers:    options.LocalUserService,
		sso:           options.SSOService,
		templates:     templates,
		jobs:          options.JobService,
		schedules:     options.ScheduleService,
		assets:        options.AssetService,
		alerts:        options.AlertService,
		sites:         options.SiteService,
		targetRanges:  options.TargetRangeService,
		credentials:   options.CredentialProfileService,
		scanProfiles:  options.ScanProfileService,
		apiTokens:     options.APITokenService,
		topology:      options.TopologyService,
		backup:        options.BackupService,
		authLimiter:   newAuthRateLimiter(defaultAuthRateLimitMax, defaultAuthRateLimitWindow, options.TrustProxyHeaders, nil),
		enableDebug:   options.EnableDebugEndpoints,
		metricsPublic: options.MetricsPublic,
	}
}

func mustLoadTemplateSet() *templateSet {
	templateSetOnce.Do(func() {
		templateSetData, templateSetErr = newTemplateSet()
	})
	if templateSetErr != nil {
		panic(templateSetErr)
	}

	return templateSetData
}

func newTemplateSet() (*templateSet, error) {
	funcs := template.FuncMap{
		"formatTime": func(value time.Time) string {
			if value.IsZero() {
				return "—"
			}
			return value.UTC().Format("2006-01-02 15:04:05 UTC")
		},
		"formatTimePtr": func(value *time.Time) string {
			if value == nil || value.IsZero() {
				return "—"
			}
			return value.UTC().Format("2006-01-02 15:04:05 UTC")
		},
		"isoTime": func(value time.Time) string {
			if value.IsZero() {
				return ""
			}
			return value.UTC().Format(time.RFC3339)
		},
		"isoTimePtr": func(value *time.Time) string {
			if value == nil || value.IsZero() {
				return ""
			}
			return value.UTC().Format(time.RFC3339)
		},
		"relativeTime": formatRelativeTime,
		"relativeTimePtr": func(value *time.Time) string {
			if value == nil || value.IsZero() {
				return "Never"
			}
			return formatRelativeTime(*value)
		},
		"join": func(values []string, separator string) string {
			if len(values) == 0 {
				return "—"
			}
			return strings.Join(values, separator)
		},
		"shortID": func(id string) string {
			id = strings.TrimSpace(id)
			if len(id) <= 8 {
				return id
			}
			return id[:8]
		},
		"upper": strings.ToUpper,
		"lower": strings.ToLower,
		"assetDisplayName": func(item sqlite.AssetListItem) string {
			return assetItemDisplayName(item)
		},
		"jobTargets": extractJobTargets,
		"statusClass": func(status jobtypes.Status) string {
			switch jobtypes.Status(strings.ToLower(strings.TrimSpace(string(status)))) {
			case jobtypes.StatusSuccess:
				return "badge-success"
			case jobtypes.StatusRunning:
				return "badge-running"
			case jobtypes.StatusQueued:
				return "badge-queued"
			case jobtypes.StatusFailed:
				return "badge-danger"
			default:
				return "badge-neutral"
			}
		},
		"isRunning": func(status jobtypes.Status) bool {
			return status == jobtypes.StatusRunning
		},
		"protocolLabel": func(capability string) string {
			switch strings.ToLower(strings.TrimSpace(capability)) {
			case "auto":
				return "Auto-Badger"
			case "icmp":
				return "ICMP Ping"
			case "arp":
				return "ARP & DNS"
			case "fingerprint":
				return "TCP Fingerprint"
			case "snmp":
				return "SNMP"
			case "ssh":
				return "SSH"
			case "winrm":
				return "WinRM"
			case "smb":
				return "SMB (Windows)"
			case "ad":
				return "Active Directory"
			default:
				if strings.TrimSpace(capability) == "" {
					return "Discovery"
				}
				return strings.ToUpper(capability)
			}
		},
		"identifierLabel": func(kind string) string {
			switch kind {
			case "hostname":
				return "Hostname"
			case "fqdn":
				return "FQDN"
			case "serial_number":
				return "Serial Number"
			case "system_uuid":
				return "System UUID"
			case "bios_uuid":
				return "BIOS UUID"
			case "snmp_engine_id":
				return "SNMP Engine ID"
			case "ssh_host_key_fingerprint":
				return "SSH Host Key"
			case "ad_object_guid":
				return "AD Object GUID"
			default:
				return kind
			}
		},
		"confidencePct": func(c float64) string {
			return fmt.Sprintf("%.0f%%", c*100)
		},
		"deviceTypeLabel": func(deviceType string) string {
			switch strings.ToLower(strings.TrimSpace(deviceType)) {
			case "network":
				return "Network"
			case "server":
				return "Server"
			case "workstation":
				return "Workstation"
			case "printer":
				return "Printer"
			case "vm":
				return "Virtual Machine"
			case "storage":
				return "Storage / NAS"
			case "camera":
				return "Camera / IoT"
			default:
				return ""
			}
		},
		"formFactorLabel": func(ff string) string {
			switch strings.ToLower(strings.TrimSpace(ff)) {
			case "laptop":
				return "Laptop"
			case "desktop":
				return "Desktop"
			case "workstation":
				return "Workstation"
			case "server":
				return "Server"
			case "mini-pc":
				return "Mini-PC"
			case "vm":
				return "Virtual Machine"
			case "container":
				return "Container"
			case "network":
				return "Network"
			case "printer":
				return "Printer"
			case "storage":
				return "Storage / NAS"
			case "camera":
				return "Camera / IoT"
			default:
				return ""
			}
		},
		"formatGB": func(gb float64) string {
			if gb <= 0 {
				return "—"
			}
			if gb >= 1024 {
				return fmt.Sprintf("%.1f TB", gb/1024)
			}
			if gb == float64(int64(gb)) {
				return fmt.Sprintf("%.0f GB", gb)
			}
			return fmt.Sprintf("%.1f GB", gb)
		},
		"formatPct": func(pct float64) string {
			return fmt.Sprintf("%.0f%%", pct)
		},
		"formatSpeedMbps": func(mbps int64) string {
			if mbps <= 0 {
				return "—"
			}
			if mbps >= 1000 {
				if mbps%1000 == 0 {
					return fmt.Sprintf("%d Gbps", mbps/1000)
				}
				return fmt.Sprintf("%.1f Gbps", float64(mbps)/1000)
			}
			return fmt.Sprintf("%d Mbps", mbps)
		},
		"encryptionLabel": func(status string) string {
			switch strings.ToLower(strings.TrimSpace(status)) {
			case "enabled":
				return "Encrypted"
			case "partial":
				return "Partially Encrypted"
			case "disabled":
				return "Unencrypted"
			default:
				return "Unknown"
			}
		},
		"encryptionBadgeClass": func(status string) string {
			switch strings.ToLower(strings.TrimSpace(status)) {
			case "enabled":
				return "badge-success"
			case "partial":
				return "badge-warning"
			case "disabled":
				return "badge-danger"
			default:
				return "badge-neutral"
			}
		},
		"diskHealthBadgeClass": func(health string) string {
			switch strings.ToLower(strings.TrimSpace(health)) {
			case "healthy":
				return "badge-success"
			case "warning":
				return "badge-warning"
			case "failing", "unhealthy":
				return "badge-danger"
			default:
				return "badge-neutral"
			}
		},
		"diskUsedBadgeClass": func(pct float64) string {
			switch {
			case pct >= 90:
				return "badge-danger"
			case pct >= 80:
				return "badge-warning"
			default:
				return "badge-success"
			}
		},
		"hasHardwareInfo": func(a correlation.Asset) bool {
			return a.FormFactor != "" ||
				a.IsVirtual ||
				a.Hypervisor != "" ||
				a.CPUModel != "" ||
				a.CPUCores > 0 ||
				a.RAMTotalGB > 0 ||
				a.DiskTotalGB > 0 ||
				a.BIOSVersion != "" ||
				a.BIOSReleaseDate != "" ||
				a.EncryptionStatus != "" ||
				a.TPMVersion != "" ||
				a.SecureBoot != "" ||
				a.BootMode != "" ||
				a.LastBootAt != nil ||
				a.LastLoggedOnUser != "" ||
				!a.HardwareDetails.IsEmpty()
		},
		"assetOSLabel": func(osName, osVersion string) string {
			osName = strings.TrimSpace(osName)
			osVersion = strings.TrimSpace(osVersion)
			if osName == "" {
				return ""
			}
			if osVersion != "" && !strings.Contains(strings.ToLower(osName), strings.ToLower(osVersion)) {
				return osName + " " + osVersion
			}
			return osName
		},
		"formatDuration": func(d time.Duration) string {
			if d <= 0 {
				return "—"
			}
			if d < time.Second {
				return fmt.Sprintf("%dms", d.Milliseconds())
			}
			if d < time.Minute {
				return fmt.Sprintf("%.1fs", d.Seconds())
			}
			return d.Truncate(time.Second).String()
		},
		"winrmSummary": func(p *credentials.WinRMProfile) string {
			if p == nil {
				return ""
			}
			useHTTPS := credentials.WinRMUsesHTTPS(p)
			port := credentials.DefaultWinRMPort(p.Port, useHTTPS)
			scheme := "HTTPS"
			if !useHTTPS {
				scheme = "HTTP"
			}
			summary := fmt.Sprintf("User: %s · %s :%d", p.Username, scheme, port)
			if useHTTPS && p.InsecureTLS {
				summary += " (Insecure TLS)"
			}
			return summary
		},
		"adSummary": func(p *credentials.ADProfile) string {
			if p == nil {
				return ""
			}
			sec := credentials.NormalizeADSecurity(p.Security)
			port := credentials.DefaultADPort(p.Port, sec)
			secLabel := "LDAPS"
			switch sec {
			case credentials.ADSecurityStartTLS:
				secLabel = "StartTLS"
			case credentials.ADSecurityNone:
				secLabel = "LDAP (plain)"
			}
			summary := fmt.Sprintf("User: %s · %s :%d", p.Username, secLabel, port)
			if s := strings.TrimSpace(p.Server); s != "" {
				summary += " · " + s
			}
			if bd := strings.TrimSpace(p.BaseDN); bd != "" {
				summary += " · " + bd
			}
			if sec != credentials.ADSecurityNone && p.InsecureTLS {
				summary += " (Insecure TLS)"
			}
			return summary
		},
		"lifecycleLabel": func(status string) string {
			switch strings.ToLower(strings.TrimSpace(status)) {
			case correlation.LifecycleStatusAuthorized:
				return "Authorized"
			case correlation.LifecycleStatusManaged:
				return "Managed"
			case correlation.LifecycleStatusRetired:
				return "Retired"
			default:
				return "Unreviewed"
			}
		},
		"lifecycleBadgeClass": func(status string) string {
			switch strings.ToLower(strings.TrimSpace(status)) {
			case correlation.LifecycleStatusAuthorized:
				return "badge-success"
			case correlation.LifecycleStatusManaged:
				return "badge-primary"
			case correlation.LifecycleStatusRetired:
				return "badge-neutral"
			default:
				return "badge-warning"
			}
		},
		"criticalityLabel": func(crit string) string {
			switch strings.ToLower(strings.TrimSpace(crit)) {
			case correlation.CriticalityCritical:
				return "Critical"
			case correlation.CriticalityHigh:
				return "High"
			case correlation.CriticalityLow:
				return "Low"
			default:
				return "Medium"
			}
		},
		"criticalityBadgeClass": func(crit string) string {
			switch strings.ToLower(strings.TrimSpace(crit)) {
			case correlation.CriticalityCritical:
				return "badge-danger"
			case correlation.CriticalityHigh:
				return "badge-warning"
			case correlation.CriticalityLow:
				return "badge-neutral"
			default:
				return "badge-info"
			}
		},
		"eventTypeLabel": func(t string) string {
			switch strings.ToLower(strings.TrimSpace(t)) {
			case correlation.EventTypeNewDevice:
				return "New Device"
			case correlation.EventTypeMACIPDrift:
				return "MAC/IP Drift"
			case correlation.EventTypeSSHHostKeyChanged:
				return "SSH Host Key Changed"
			case correlation.EventTypeCriticalAssetOffline:
				return "Critical Asset Offline"
			case correlation.EventTypeAssetMerged:
				return "Assets Merged"
			case correlation.EventTypeAssetStatusChanged:
				return "Status Changed"
			default:
				return t
			}
		},
		"severityBadgeClass": func(sev string) string {
			switch strings.ToLower(strings.TrimSpace(sev)) {
			case correlation.EventSeverityCritical:
				return "badge-danger"
			case correlation.EventSeverityWarning:
				return "badge-warning"
			default:
				return "badge-info"
			}
		},
		"channelTypeLabel": func(t string) string {
			switch strings.ToLower(strings.TrimSpace(t)) {
			case alerts.ChannelTypeSlack:
				return "Slack"
			case alerts.ChannelTypeDiscord:
				return "Discord"
			case alerts.ChannelTypeTeams:
				return "Microsoft Teams"
			case alerts.ChannelTypeEmail:
				return "SMTP Email"
			default:
				return "Webhook JSON"
			}
		},
		"joinPlain": func(values []string, sep string) string {
			return strings.Join(values, sep)
		},
		"tagPillClass": func(tag string) string {
			switch strings.ToLower(strings.TrimSpace(tag)) {
			case correlation.CriticalityCritical:
				return "tag-pill-critical"
			case correlation.CriticalityHigh:
				return "tag-pill-high"
			default:
				return ""
			}
		},
		"hasTag": func(tags []string, target string) bool {
			target = strings.ToLower(strings.TrimSpace(target))
			for _, t := range tags {
				if strings.ToLower(strings.TrimSpace(t)) == target {
					return true
				}
			}
			return false
		},
		"avatarInitial": func(s string) string {
			s = strings.TrimSpace(s)
			if s == "" {
				return "?"
			}
			for _, r := range s {
				return strings.ToUpper(string(r))
			}
			return "?"
		},
		"ssoProviderLabel": sso.ProviderTypeLabel,
	}

	pages := map[string]*template.Template{}
	for _, page := range []string{pageLogin, pageLoginMFA, pageDashboard, pageJobs, pageJobDetail, pageSchedules, pageAssets, pageAssetDetail, pageSettings, pageEvents, pageReports, pageIPAM, pageTopology} {
		tmpl, err := template.New("layout").Funcs(funcs).ParseFS(web.TemplatesFS, "templates/layout.tmpl", "templates/"+page+".tmpl")
		if err != nil {
			return nil, fmt.Errorf("parse template %q: %w", page, err)
		}
		pages[page] = tmpl
	}

	return &templateSet{pages: pages}, nil
}

func (s *templateSet) Render(w io.Writer, page string, data any) error {
	if s == nil {
		return fmt.Errorf("template set is required")
	}

	tmpl, ok := s.pages[page]
	if !ok {
		return fmt.Errorf("template %q is not configured", page)
	}

	return tmpl.ExecuteTemplate(w, "layout", data)
}

func (w *webUI) staticHandler() http.Handler {
	sub, err := fs.Sub(web.StaticFS, "static")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.StripPrefix("/static/", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "public, max-age=300")
		fileServer.ServeHTTP(rw, r)
	}))
}

func (w *webUI) requireAuth(next http.Handler) http.Handler {
	if w == nil || w.auth == nil || !w.auth.enabled() {
		return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			http.Error(rw, "admin auth unavailable", http.StatusServiceUnavailable)
		})
	}

	return w.auth.Require(next)
}

func (w *webUI) loginHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if w == nil || w.auth == nil || !w.auth.enabled() {
			http.Error(rw, "admin auth unavailable", http.StatusServiceUnavailable)
			return
		}

		switch r.Method {
		case http.MethodGet:
			if username, err := w.auth.authenticatedUsername(r); err == nil {
				_ = username
				http.Redirect(rw, r, "/", http.StatusSeeOther)
				return
			}

			w.render(rw, pageLogin, loginPageData{
				basePageData:   basePageData{Title: "Sign In", CurrentPath: "/login"},
				Error:          strings.TrimSpace(r.URL.Query().Get("error")),
				Next:           sanitizeNextPath(r.URL.Query().Get("next"), "/"),
				SSOProviders:   w.safeListEnabledSSOProviders(r.Context()),
				ShowLocalLogin: w.localLoginAllowed(r.Context()),
			})
		case http.MethodPost:
			if err := r.ParseForm(); err != nil {
				http.Error(rw, "invalid form", http.StatusBadRequest)
				return
			}

			next := sanitizeNextPath(r.FormValue("next"), "/")
			if !w.localLoginAllowed(r.Context()) {
				rw.WriteHeader(http.StatusForbidden)
				w.render(rw, pageLogin, loginPageData{
					basePageData:   basePageData{Title: "Sign In", CurrentPath: "/login"},
					Error:          "Local password sign-in is disabled; use an SSO provider.",
					Next:           next,
					SSOProviders:   w.safeListEnabledSSOProviders(r.Context()),
					ShowLocalLogin: false,
				})
				return
			}

			username := strings.TrimSpace(r.FormValue("username"))
			password := r.FormValue("password")
			loginIPKey := w.authLimiter.clientKey(r, "login")
			loginUserKey := ""
			if username != "" {
				loginUserKey = "login-user:" + strings.ToLower(username)
			}
			if ok, retryAfter := w.authLimiter.Allow(loginIPKey); !ok {
				rw.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
				rw.WriteHeader(http.StatusTooManyRequests)
				w.render(rw, pageLogin, loginPageData{
					basePageData:   basePageData{Title: "Sign In", CurrentPath: "/login"},
					Error:          "Too many failed sign-in attempts. Please wait a few minutes and try again.",
					Next:           next,
					SSOProviders:   w.safeListEnabledSSOProviders(r.Context()),
					ShowLocalLogin: w.localLoginAllowed(r.Context()),
				})
				return
			}
			if loginUserKey != "" {
				if ok, retryAfter := w.authLimiter.Allow(loginUserKey); !ok {
					rw.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
					rw.WriteHeader(http.StatusTooManyRequests)
					w.render(rw, pageLogin, loginPageData{
						basePageData:   basePageData{Title: "Sign In", CurrentPath: "/login"},
						Error:          "Too many failed sign-in attempts. Please wait a few minutes and try again.",
						Next:           next,
						SSOProviders:   w.safeListEnabledSSOProviders(r.Context()),
						ShowLocalLogin: w.localLoginAllowed(r.Context()),
					})
					return
				}
			}

			if w.localUsers != nil {
				user, err := w.localUsers.AuthenticatePassword(r.Context(), username, password)
				if err != nil {
					w.authLimiter.RecordFailure(loginIPKey)
					w.authLimiter.RecordFailure(loginUserKey)
					rw.WriteHeader(http.StatusUnauthorized)
					w.render(rw, pageLogin, loginPageData{
						basePageData:   basePageData{Title: "Sign In", CurrentPath: "/login"},
						Error:          adminAuthError(err),
						Next:           next,
						SSOProviders:   w.safeListEnabledSSOProviders(r.Context()),
						ShowLocalLogin: w.localLoginAllowed(r.Context()),
					})
					return
				}
				w.authLimiter.Reset(loginIPKey)
				w.authLimiter.Reset(loginUserKey)

				_, requireMFA := w.effectiveAuthSettings(r.Context())
				if user.MFAEnabled || requireMFA {
					mode := "verify"
					if !user.MFAEnabled {
						mode = "enroll"
					}
					challenge := mfaChallengeState{
						UserID:      user.ID,
						Username:    user.Username,
						DisplayName: user.DisplayName,
						Email:       user.Email,
						Role:        user.Role,
						Next:        next,
						Mode:        mode,
						Exp:         time.Now().UTC().Add(mfaChallengeTTL).Unix(),
					}
					if err := w.writeMFAChallengeCookie(rw, r, challenge); err != nil {
						http.Error(rw, err.Error(), http.StatusInternalServerError)
						return
					}
					http.Redirect(rw, r, "/login/mfa", http.StatusSeeOther)
					return
				}

				_ = w.localUsers.TouchLastLogin(r.Context(), user.ID)
				if err := w.auth.BeginIdentitySession(rw, r, SessionIdentity{
					Username:    user.Username,
					DisplayName: user.DisplayName,
					Email:       user.Email,
					Provider:    "local",
					Role:        user.Role,
				}); err != nil {
					http.Error(rw, err.Error(), http.StatusInternalServerError)
					return
				}
				http.Redirect(rw, r, next, http.StatusSeeOther)
				return
			}

			if err := w.auth.Authenticate(username, password); err != nil {
				w.authLimiter.RecordFailure(loginIPKey)
				w.authLimiter.RecordFailure(loginUserKey)
				rw.WriteHeader(http.StatusUnauthorized)
				w.render(rw, pageLogin, loginPageData{
					basePageData:   basePageData{Title: "Sign In", CurrentPath: "/login"},
					Error:          adminAuthError(err),
					Next:           next,
					SSOProviders:   w.safeListEnabledSSOProviders(r.Context()),
					ShowLocalLogin: w.localLoginAllowed(r.Context()),
				})
				return
			}
			w.authLimiter.Reset(loginIPKey)
			w.authLimiter.Reset(loginUserKey)

			if err := w.auth.BeginSession(rw, r, username); err != nil {
				http.Error(rw, err.Error(), http.StatusInternalServerError)
				return
			}

			http.Redirect(rw, r, next, http.StatusSeeOther)
		default:
			rw.Header().Set("Allow", strings.Join([]string{http.MethodGet, http.MethodPost}, ", "))
			rw.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

func (w *webUI) logoutHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	w.auth.clearSession(rw, r)
	http.Redirect(rw, r, "/login", http.StatusSeeOther)
}

func (w *webUI) dashboardHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}

	jobRecords, err := w.jobs.List(r.Context(), webListLimit)
	if err != nil {
		writePageError(rw, err)
		return
	}
	scheduleRecords, err := w.schedules.List(r.Context(), webListLimit)
	if err != nil {
		writePageError(rw, err)
		return
	}
	assetRecords, err := w.assets.List(r.Context(), "", webAssetLimit)
	if err != nil {
		writePageError(rw, err)
		return
	}

	savedRanges := w.safeListTargetRanges(r.Context())
	credProfiles := w.safeListCredentials(r.Context())

	verifiedCount, provisionalCount := countAssetStates(assetRecords)
	activeJobs := countActiveJobs(jobRecords)

	data := dashboardPageData{
		basePageData:      w.baseData(r, "Overview", "/", activeJobs),
		JobCount:          len(jobRecords),
		ActiveJobs:        activeJobs,
		ScheduleCount:     len(scheduleRecords),
		AssetCount:        len(assetRecords),
		VerifiedCount:     verifiedCount,
		ProvisionalCount:  provisionalCount,
		TargetRangeCount:  len(savedRanges),
		RecentJobs:        limitJobs(jobRecords, webRecentLimit),
		UpcomingSchedules: limitSchedules(scheduleRecords, webRecentLimit),
		RecentAssets:      limitAssets(assetRecords, webRecentLimit),
		DetectedSubnets:   targets.DetectLocalSubnets(),
		SavedRanges:       savedRanges,
		Credentials:       credProfiles,
	}

	w.render(rw, pageDashboard, data)
}

func (w *webUI) discoverHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		redirectWithFlash(rw, r, "/jobs", "", "Invalid form submission.")
		return
	}

	redirectTarget := sanitizeNextPath(r.FormValue("redirect"), "/jobs")
	rawCIDR := strings.TrimSpace(r.FormValue("cidr"))
	capability := strings.ToLower(strings.TrimSpace(r.FormValue("capability")))
	if capability == "" {
		capability = "icmp"
	}

	siteID := strings.TrimSpace(r.FormValue("site_id"))
	if siteID == "" {
		siteID = sqlite.DefaultSiteID
	}

	timeoutMS, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("timeout_ms")))
	includeDisabled := r.FormValue("ad_include_disabled") == "1" || r.FormValue("ad_include_disabled") == "on"
	resolveDNS := true
	if r.FormValue("ad_resolve_dns_present") == "1" {
		resolveDNS = r.FormValue("ad_resolve_dns") == "1" || r.FormValue("ad_resolve_dns") == "on"
	}

	prepared, err := prepareDiscoveryJob(r.Context(), w.credentials, discoveryRequest{
		Target:              rawCIDR,
		Capability:          capability,
		Exclusions:          parseCommaOrLineList(r.FormValue("exclusions")),
		TimeoutMS:           timeoutMS,
		CredentialProfileID: r.FormValue("credential_profile_id"),
		SNMPCommunity:       r.FormValue("snmp_community"),
		WinRMUseHTTPS:       r.FormValue("winrm_use_https"),
		WinRMInsecureTLS:    r.FormValue("winrm_insecure_tls") == "1" || r.FormValue("winrm_insecure_tls") == "on",
		ADBaseDN:            r.FormValue("ad_base_dn"),
		ADSecurity:          r.FormValue("ad_security"),
		ADInsecureTLS:       r.FormValue("ad_insecure_tls") == "1" || r.FormValue("ad_insecure_tls") == "on",
		ADIncludeDisabled:   includeDisabled,
		ADResolveDNS:        &resolveDNS,
	})
	if err != nil {
		redirectWithFlash(rw, r, redirectTarget, "", err.Error())
		return
	}

	// Optionally save the target to Target Ranges for reuse.
	if prepared.IsNetworkTarget && (r.FormValue("save_range") == "1" || r.FormValue("save_range") == "on") {
		rangeName := strings.TrimSpace(r.FormValue("range_name"))
		if rangeName == "" {
			rangeName = "Target " + prepared.CIDR
		}
		if w.targetRanges != nil {
			_, _ = w.targetRanges.Create(r.Context(), targets.CreateRequest{
				SiteID:     siteID,
				Name:       rangeName,
				CIDR:       prepared.CIDR,
				Exclusions: prepared.Exclusions,
			})
		}
	}

	if _, err := w.jobs.CreateDebugJob(r.Context(), jobtypes.DebugCreateRequest{
		SiteID:     siteID,
		Kind:       "scan",
		Capability: prepared.Capability,
		Payload:    prepared.Payload,
	}); err != nil {
		redirectWithFlash(rw, r, redirectTarget, "", fmt.Sprintf("Could not start discovery: %v", err))
		return
	}

	redirectWithFlash(rw, r, redirectTarget, fmt.Sprintf("%s discovery started for %s.", strings.ToUpper(prepared.Capability), prepared.TargetLabel), "")
}

func isValidHostnameTarget(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " \t\r\n/\\:@?#,") || len(value) > 253 {
		return false
	}
	trimmed := strings.TrimSuffix(value, ".")
	if trimmed == "" {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

func (w *webUI) jobsPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	records, err := w.jobs.List(r.Context(), webListLimit)
	if err != nil {
		writePageError(rw, err)
		return
	}

	var running, queued, success, failed int
	jobIDs := make([]string, 0, len(records))
	for _, j := range records {
		jobIDs = append(jobIDs, j.ID)
		switch j.Status {
		case jobtypes.StatusRunning:
			running++
		case jobtypes.StatusQueued:
			queued++
		case jobtypes.StatusSuccess:
			success++
		case jobtypes.StatusFailed:
			failed++
		}
	}

	jobCounts, _ := w.jobs.SummaryCounts(r.Context(), jobIDs)

	w.render(rw, pageJobs, jobsPageData{
		basePageData:    w.baseData(r, "Discovery & Jobs", "/jobs", running+queued),
		Jobs:            records,
		JobCounts:       jobCounts,
		RunningCount:    running,
		QueuedCount:     queued,
		SuccessCount:    success,
		FailedCount:     failed,
		DetectedSubnets: targets.DetectLocalSubnets(),
		SavedRanges:     w.safeListTargetRanges(r.Context()),
		Credentials:     w.safeListCredentials(r.Context()),
	})
}

func (w *webUI) jobDetailPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	jobID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/jobs/"))
	if jobID == "" || strings.Contains(jobID, "/") {
		http.NotFound(rw, r)
		return
	}

	detail, err := w.jobs.Detail(r.Context(), jobID)
	if err != nil {
		if errors.Is(err, sqlite.ErrJobNotFound) {
			http.NotFound(rw, r)
			return
		}
		writePageError(rw, err)
		return
	}

	targetSummary := extractJobTargets(detail.Job.Payload)
	title := "Discovery Session · " + targetSummary

	w.render(rw, pageJobDetail, jobDetailPageData{
		basePageData: w.baseData(r, title, "/jobs", w.safeActiveJobCount(r.Context())),
		Detail:       detail,
		Targets:      targetSummary,
	})
}

func (w *webUI) schedulesPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	records, err := w.schedules.List(r.Context(), webListLimit)
	if err != nil {
		writePageError(rw, err)
		return
	}

	targetRanges := w.safeListTargetRanges(r.Context())
	scanProfiles := w.safeListScanProfiles(r.Context())
	credProfiles := w.safeListCredentials(r.Context())
	activeJobs := w.safeActiveJobCount(r.Context())

	rangeMap := make(map[string]targets.Record, len(targetRanges))
	for _, tr := range targetRanges {
		rangeMap[tr.ID] = tr
	}
	profileMap := make(map[string]profiles.ScanProfile, len(scanProfiles))
	for _, sp := range scanProfiles {
		profileMap[sp.ID] = sp
	}

	views := make([]scheduleView, 0, len(records))
	for _, rec := range records {
		view := scheduleView{Record: rec}
		if tr, ok := rangeMap[rec.TargetRangeID]; ok {
			view.TargetRangeName = tr.Name
			view.TargetRangeCIDR = tr.CIDR
		}
		if sp, ok := profileMap[rec.ScanProfileID]; ok {
			view.ScanProfileName = sp.Name
			view.Capability = sp.Capability
		}
		views = append(views, view)
	}

	w.render(rw, pageSchedules, schedulesPageData{
		basePageData:    w.baseData(r, "Schedules", "/schedules", activeJobs),
		Schedules:       views,
		TargetRanges:    targetRanges,
		ScanProfiles:    scanProfiles,
		Credentials:     credProfiles,
		DetectedSubnets: targets.DetectLocalSubnets(),
	})
}

func (w *webUI) createScheduleHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		redirectWithFlash(rw, r, "/schedules", "", "Invalid form submission.")
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	cronExpr := strings.TrimSpace(r.FormValue("cron_expression"))
	siteID := sqlite.DefaultSiteID

	targetRangeID := strings.TrimSpace(r.FormValue("target_range_id"))
	if targetRangeID == "" || targetRangeID == "__new__" {
		cidr := strings.TrimSpace(r.FormValue("cidr"))
		if cidr == "" {
			redirectWithFlash(rw, r, "/schedules", "", "Please select a saved target or enter a target range.")
			return
		}
		rangeName := strings.TrimSpace(r.FormValue("range_name"))
		if rangeName == "" {
			rangeName = "Target " + cidr
		}
		tr, err := w.targetRanges.Create(r.Context(), targets.CreateRequest{
			SiteID:     siteID,
			Name:       rangeName,
			CIDR:       cidr,
			Exclusions: parseCommaOrLineList(r.FormValue("exclusions")),
		})
		if err != nil {
			redirectWithFlash(rw, r, "/schedules", "", fmt.Sprintf("Invalid target: %v", err))
			return
		}
		targetRangeID = tr.ID
	}

	scanProfileID := strings.TrimSpace(r.FormValue("scan_profile_id"))
	if scanProfileID == "" || scanProfileID == "__new__" {
		capability := strings.ToLower(strings.TrimSpace(r.FormValue("capability")))
		if capability == "" {
			capability = "icmp"
		}
		var credIDPtr *string
		if credID := strings.TrimSpace(r.FormValue("credential_profile_id")); credID != "" {
			credIDPtr = &credID
		}
		spName := strings.TrimSpace(r.FormValue("profile_name"))
		if spName == "" {
			spName = strings.ToUpper(capability) + " Scheduled Scan"
		}
		sp, err := w.scanProfiles.Create(r.Context(), profiles.CreateScanProfileRequest{
			SiteID:              siteID,
			Name:                spName,
			Capability:          capability,
			TimeoutMS:           2000,
			Concurrency:         4,
			CredentialProfileID: credIDPtr,
		})
		if err != nil {
			redirectWithFlash(rw, r, "/schedules", "", fmt.Sprintf("Invalid scan configuration: %v", err))
			return
		}
		scanProfileID = sp.ID
	}

	if name == "" {
		name = "Scheduled Discovery"
	}

	enabled := true
	if _, err := w.schedules.Create(r.Context(), schedules.CreateRequest{
		SiteID:         siteID,
		Name:           name,
		CronExpression: cronExpr,
		TargetRangeID:  targetRangeID,
		ScanProfileID:  scanProfileID,
		Enabled:        &enabled,
	}); err != nil {
		redirectWithFlash(rw, r, "/schedules", "", fmt.Sprintf("Could not create schedule: %v", err))
		return
	}

	redirectWithFlash(rw, r, "/schedules", fmt.Sprintf("Schedule %q created.", name), "")
}

func (w *webUI) toggleScheduleHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	enabled := r.FormValue("enabled") == "true" || r.FormValue("enabled") == "1"
	if _, err := w.schedules.SetEnabled(r.Context(), id, enabled); err != nil {
		redirectWithFlash(rw, r, "/schedules", "", fmt.Sprintf("Could not update schedule: %v", err))
		return
	}
	msg := "Schedule paused."
	if enabled {
		msg = "Schedule resumed."
	}
	redirectWithFlash(rw, r, "/schedules", msg, "")
}

func (w *webUI) deleteScheduleHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if err := w.schedules.Delete(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/schedules", "", fmt.Sprintf("Could not delete schedule: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/schedules", "Schedule deleted.", "")
}

func (w *webUI) assetsPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	includeArchived := r.URL.Query().Get("archived") == "1"
	records, err := w.assets.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
		IncludeArchived: includeArchived,
		Limit:           webAssetLimit,
	})
	if err != nil {
		writePageError(rw, err)
		return
	}

	verified, provisional := countAssetStates(records)
	unreviewed := 0
	siteSet := map[string]struct{}{}
	sites := make([]string, 0)
	tagSet := map[string]struct{}{}
	allTags := make([]string, 0, len(correlation.PresetTags)+8)
	for _, pt := range correlation.PresetTags {
		tagSet[strings.ToLower(pt)] = struct{}{}
		allTags = append(allTags, pt)
	}
	for _, a := range records {
		if a.Asset.LifecycleStatus == "" || a.Asset.LifecycleStatus == correlation.LifecycleStatusUnreviewed {
			unreviewed++
		}
		if a.Asset.SiteID != "" {
			if _, ok := siteSet[a.Asset.SiteID]; !ok {
				siteSet[a.Asset.SiteID] = struct{}{}
				sites = append(sites, a.Asset.SiteID)
			}
		}
		for _, t := range a.Asset.Tags {
			key := strings.ToLower(strings.TrimSpace(t))
			if key == "" {
				continue
			}
			if _, ok := tagSet[key]; !ok {
				tagSet[key] = struct{}{}
				allTags = append(allTags, strings.TrimSpace(t))
			}
		}
	}

	w.render(rw, pageAssets, assetsPageData{
		basePageData:     w.baseData(r, "Assets", "/assets", w.safeActiveJobCount(r.Context())),
		Assets:           records,
		VerifiedCount:    verified,
		ProvisionalCount: provisional,
		UnreviewedCount:  unreviewed,
		IncludeArchived:  includeArchived,
		Sites:            sites,
		AllTags:          allTags,
	})
}

func (w *webUI) assetDetailPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	assetID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/assets/"))
	if assetID == "" || strings.Contains(assetID, "/") {
		http.NotFound(rw, r)
		return
	}

	detail, err := w.assets.Detail(r.Context(), assetID)
	if err != nil {
		writePageError(rw, err)
		return
	}

	displayName, primaryIP, primaryMAC := extractAssetDetailHighlights(detail)

	otherAssets := make([]sqlite.AssetListItem, 0)
	tagSet := map[string]struct{}{}
	allTags := make([]string, 0, len(correlation.PresetTags)+8)
	for _, pt := range correlation.PresetTags {
		tagSet[strings.ToLower(pt)] = struct{}{}
		allTags = append(allTags, pt)
	}
	if all, err := w.assets.List(r.Context(), detail.Asset.SiteID, webAssetLimit); err == nil {
		for _, item := range all {
			if item.Asset.ID != detail.Asset.ID {
				otherAssets = append(otherAssets, item)
			}
			for _, t := range item.Asset.Tags {
				key := strings.ToLower(strings.TrimSpace(t))
				if key != "" {
					if _, ok := tagSet[key]; !ok {
						tagSet[key] = struct{}{}
						allTags = append(allTags, strings.TrimSpace(t))
					}
				}
			}
		}
	}

	var switchPorts []SwitchPortBinding
	if w.topology != nil {
		switchPorts = w.topology.SwitchPortsForAsset(r.Context(), detail.Asset.ID, detail.Asset.SiteID)
	}

	w.render(rw, pageAssetDetail, assetDetailPageData{
		basePageData: w.baseData(r, displayName, "/assets", w.safeActiveJobCount(r.Context())),
		Detail:       detail,
		DisplayName:  displayName,
		PrimaryIP:    primaryIP,
		PrimaryMAC:   primaryMAC,
		Credentials:  w.safeListCredentials(r.Context()),
		OtherAssets:  otherAssets,
		PresetTags:   allTags,
		SwitchPorts:  switchPorts,
	})
}

func (w *webUI) settingsPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	ssoProviders := w.safeListSSOProviders(r.Context())
	enabledSSOCount := 0
	for _, p := range ssoProviders {
		if p.Enabled {
			enabledSSOCount++
		}
	}
	localUsers := w.safeListLocalUsers(r.Context())
	localMFACount := 0
	for _, u := range localUsers {
		if u.MFAEnabled {
			localMFACount++
		}
	}
	localLoginEnabled, requireLocalMFA := w.effectiveAuthSettings(r.Context())

	w.render(rw, pageSettings, settingsPageData{
		basePageData:         w.baseData(r, "Settings", "/settings", w.safeActiveJobCount(r.Context())),
		Sites:                w.safeListSites(r.Context()),
		TargetRanges:         w.safeListTargetRanges(r.Context()),
		Credentials:          w.safeListCredentials(r.Context()),
		ScanProfiles:         w.safeListScanProfiles(r.Context()),
		NotificationChannels: w.safeListNotificationChannels(r.Context()),
		DetectedSubnets:      targets.DetectLocalSubnets(),
		APITokens:            w.safeListAPITokens(r.Context()),
		SSOProviders:         ssoProviders,
		LocalUsers:           localUsers,
		LocalLoginEnabled:    localLoginEnabled,
		RequireLocalMFA:      requireLocalMFA,
		EnabledSSOCount:      enabledSSOCount,
		LocalMFACount:        localMFACount,
		CallbackBaseURL:      w.ssoBaseURL(r),
		DisableLocalLogin:    !localLoginEnabled,
		DatabaseInfo:         w.safeDatabaseInfo(),
		DebugEnabled:         w.enableDebug,
		MetricsPublic:        w.metricsPublic,
	})
}

func (w *webUI) createSiteHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.sites == nil {
		redirectWithFlash(rw, r, "/settings", "", "Site management is unavailable.")
		return
	}
	_ = r.ParseForm()
	created, err := w.sites.Create(r.Context(), sqlite.CreateSiteParams{
		Name:        strings.TrimSpace(r.FormValue("name")),
		Slug:        strings.TrimSpace(r.FormValue("slug")),
		Description: strings.TrimSpace(r.FormValue("description")),
	})
	if err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not create site: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", fmt.Sprintf("Site %q (%s) created.", created.Name, created.ID), "")
}

func (w *webUI) deleteSiteHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.sites == nil {
		redirectWithFlash(rw, r, "/settings", "", "Site management is unavailable.")
		return
	}
	_ = r.ParseForm()
	if err := w.sites.Delete(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not delete site: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", "Site removed.", "")
}

func (w *webUI) createTargetRangeHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	siteID := strings.TrimSpace(r.FormValue("site_id"))
	if siteID == "" {
		siteID = sqlite.DefaultSiteID
	}
	record, err := w.targetRanges.Create(r.Context(), targets.CreateRequest{
		SiteID:     siteID,
		Name:       strings.TrimSpace(r.FormValue("name")),
		CIDR:       strings.TrimSpace(r.FormValue("cidr")),
		Exclusions: parseCommaOrLineList(r.FormValue("exclusions")),
	})
	if err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not save target: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", fmt.Sprintf("Saved target %q (%s).", record.Name, record.CIDR), "")
}

func (w *webUI) deleteTargetRangeHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if err := w.targetRanges.Delete(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not delete target: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", "Saved target removed.", "")
}

func (w *webUI) createCredentialProfileHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	protocol := credentials.NormalizeProtocol(r.FormValue("protocol"))
	req := credentials.CreateRequest{
		SiteID:   sqlite.DefaultSiteID,
		Name:     strings.TrimSpace(r.FormValue("name")),
		Protocol: protocol,
	}
	if r.FormValue("use_in_auto_present") == "1" {
		useInAuto := r.FormValue("use_in_auto") == "1" || r.FormValue("use_in_auto") == "on" || r.FormValue("use_in_auto") == "true"
		req.UseInAuto = &useInAuto
	}

	switch protocol {
	case credentials.ProtocolSNMP:
		port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("snmp_port")))
		req.SNMP = &credentials.SNMPProfile{
			Version:         strings.TrimSpace(r.FormValue("snmp_version")),
			Port:            port,
			Community:       strings.TrimSpace(r.FormValue("snmp_community")),
			Username:        strings.TrimSpace(r.FormValue("snmp_username")),
			AuthProtocol:    strings.TrimSpace(r.FormValue("snmp_auth_protocol")),
			AuthPassword:    r.FormValue("snmp_auth_password"),
			PrivacyProtocol: strings.TrimSpace(r.FormValue("snmp_privacy_protocol")),
			PrivacyPassword: r.FormValue("snmp_privacy_password"),
		}
	case credentials.ProtocolSSH:
		port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("ssh_port")))
		req.SSH = &credentials.SSHProfile{
			Port:       port,
			Username:   strings.TrimSpace(r.FormValue("ssh_username")),
			Password:   r.FormValue("ssh_password"),
			PrivateKey: strings.TrimSpace(r.FormValue("ssh_private_key")),
			Passphrase: r.FormValue("ssh_passphrase"),
		}
	case credentials.ProtocolWinRM:
		transport := strings.ToLower(strings.TrimSpace(r.FormValue("winrm_transport")))
		useHTTPS := transport != "http"
		port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("winrm_port")))
		insecureTLS := r.FormValue("winrm_insecure_tls") == "1" || r.FormValue("winrm_insecure_tls") == "on"
		req.WinRM = &credentials.WinRMProfile{
			Username:    strings.TrimSpace(r.FormValue("winrm_username")),
			Password:    r.FormValue("winrm_password"),
			Port:        port,
			UseHTTPS:    &useHTTPS,
			AllowHTTP:   !useHTTPS,
			InsecureTLS: insecureTLS,
		}
	case credentials.ProtocolSMB:
		port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("smb_port")))
		req.SMB = &credentials.SMBProfile{
			Port:     port,
			Username: strings.TrimSpace(r.FormValue("smb_username")),
			Password: r.FormValue("smb_password"),
			Domain:   strings.TrimSpace(r.FormValue("smb_domain")),
		}
	case credentials.ProtocolAD:
		port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("ad_port")))
		insecureTLS := r.FormValue("ad_insecure_tls") == "1" || r.FormValue("ad_insecure_tls") == "on"
		req.AD = &credentials.ADProfile{
			Server:      strings.TrimSpace(r.FormValue("ad_server")),
			Port:        port,
			Username:    strings.TrimSpace(r.FormValue("ad_username")),
			Password:    r.FormValue("ad_password"),
			BaseDN:      strings.TrimSpace(r.FormValue("ad_base_dn")),
			Security:    credentials.NormalizeADSecurity(r.FormValue("ad_security")),
			InsecureTLS: insecureTLS,
		}
	}

	record, err := w.credentials.Create(r.Context(), req)
	if err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not save credential: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", fmt.Sprintf("Credential %q encrypted and saved.", record.Name), "")
}

func (w *webUI) toggleCredentialAutoHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	useInAuto := r.FormValue("use_in_auto") == "1" || r.FormValue("use_in_auto") == "true"
	if err := w.credentials.SetUseInAuto(r.Context(), id, useInAuto); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=credentials", "", fmt.Sprintf("Could not update Auto-Badger setting: %v", err))
		return
	}
	msg := "Credential disabled for Auto-Badger scans."
	if useInAuto {
		msg = "Credential enabled for Auto-Badger scans."
	}
	redirectWithFlash(rw, r, "/settings?tab=credentials", msg, "")
}

func (w *webUI) deleteCredentialProfileHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if err := w.credentials.Delete(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not delete credential: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", "Credential removed.", "")
}

func (w *webUI) testCredentialProfileHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.credentials == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "Credential service unavailable."})
		return
	}

	var credID, targetIP, overrideProto string
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		var body struct {
			CredentialProfileID string `json:"credential_profile_id"`
			TargetIP            string `json:"target_ip"`
			Protocol            string `json:"protocol"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid JSON request."})
			return
		}
		credID = strings.TrimSpace(body.CredentialProfileID)
		targetIP = strings.TrimSpace(body.TargetIP)
		overrideProto = credentials.NormalizeProtocol(body.Protocol)
	} else {
		_ = r.ParseForm()
		credID = strings.TrimSpace(r.FormValue("credential_profile_id"))
		targetIP = strings.TrimSpace(r.FormValue("target_ip"))
		overrideProto = credentials.NormalizeProtocol(r.FormValue("protocol"))
	}

	if credID == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Select a credential profile to test."})
		return
	}

	profile, err := w.credentials.Get(r.Context(), credID)
	if err != nil {
		if overrideProto != credentials.ProtocolAD {
			if addr, parseErr := netip.ParseAddr(targetIP); parseErr != nil || !addr.IsValid() {
				writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter a valid single IP address (e.g. 192.168.1.1)."})
				return
			}
		}
		writeJSON(rw, http.StatusNotFound, map[string]any{"ok": false, "error": "Credential profile not found."})
		return
	}

	effectiveProto := credentials.NormalizeProtocol(profile.Protocol)
	if overrideProto == credentials.ProtocolAD && (effectiveProto == credentials.ProtocolSMB || effectiveProto == credentials.ProtocolWinRM) {
		if effectiveProto == credentials.ProtocolSMB && profile.SMB != nil {
			username := strings.TrimSpace(profile.SMB.Username)
			if d := strings.TrimSpace(profile.SMB.Domain); d != "" && !strings.Contains(username, `\`) && !strings.Contains(username, "@") {
				username = d + `\` + username
			}
			profile.AD = &credentials.ADProfile{
				Username: username,
				Password: profile.SMB.Password,
				Security: credentials.ADSecurityLDAPS,
			}
			effectiveProto = credentials.ProtocolAD
		} else if effectiveProto == credentials.ProtocolWinRM && profile.WinRM != nil {
			profile.AD = &credentials.ADProfile{
				Username: profile.WinRM.Username,
				Password: profile.WinRM.Password,
				Security: credentials.ADSecurityLDAPS,
			}
			effectiveProto = credentials.ProtocolAD
		}
	} else if (effectiveProto == credentials.ProtocolWinRM || effectiveProto == credentials.ProtocolSMB) &&
		(overrideProto == credentials.ProtocolWinRM || overrideProto == credentials.ProtocolSMB) {
		if overrideProto == credentials.ProtocolSMB && effectiveProto == credentials.ProtocolWinRM && profile.WinRM != nil {
			profile.SMB = &credentials.SMBProfile{
				Username: profile.WinRM.Username,
				Password: profile.WinRM.Password,
			}
			effectiveProto = credentials.ProtocolSMB
		} else if overrideProto == credentials.ProtocolWinRM && effectiveProto == credentials.ProtocolSMB && profile.SMB != nil {
			username := strings.TrimSpace(profile.SMB.Username)
			if d := strings.TrimSpace(profile.SMB.Domain); d != "" && !strings.Contains(username, `\`) && !strings.Contains(username, "@") {
				username = d + `\` + username
			}
			useHTTPS := false
			profile.WinRM = &credentials.WinRMProfile{
				Username:  username,
				Password:  profile.SMB.Password,
				UseHTTPS:  &useHTTPS,
				AllowHTTP: true,
			}
			effectiveProto = credentials.ProtocolWinRM
		}
	}

	var addr netip.Addr
	var targetHost string
	if effectiveProto == credentials.ProtocolAD {
		targetHost = targetIP
		if targetHost == "" && profile.AD != nil {
			targetHost = strings.TrimSpace(profile.AD.Server)
		}
		if parsed, parseErr := netip.ParseAddr(targetHost); parseErr == nil && parsed.IsValid() {
			targetHost = parsed.Unmap().String()
		} else if !isValidHostnameTarget(targetHost) {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter a valid Domain Controller IP or hostname (e.g. dc01.corp.local or 10.0.0.10)."})
			return
		}
	} else {
		addr, err = netip.ParseAddr(targetIP)
		if err != nil || !addr.IsValid() {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Enter a valid single IP address (e.g. 192.168.1.1)."})
			return
		}
	}

	const probeTimeout = 5 * time.Second
	probeCtx, cancel := context.WithTimeout(r.Context(), probeTimeout)
	defer cancel()

	switch effectiveProto {
	case credentials.ProtocolSNMP:
		if profile.SNMP == nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "SNMP credential payload is missing."})
			return
		}
		res, err := snmp.NewCollector(nil).Collect(probeCtx, snmp.Request{
			Target:     addr.String(),
			Port:       credentials.DefaultSNMPPort(profile.SNMP.Port),
			Timeout:    probeTimeout,
			Retries:    1,
			Credential: *profile.SNMP,
		})
		if err != nil {
			writeJSON(rw, http.StatusOK, map[string]any{"ok": false, "error": fmt.Sprintf("SNMP probe failed: %v", err)})
			return
		}
		summary := "SNMP connected"
		if name := strings.TrimSpace(res.System.SysName); name != "" {
			summary = fmt.Sprintf("SNMP connected (%s)", name)
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "summary": summary})
	case credentials.ProtocolSSH:
		if profile.SSH == nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "SSH credential payload is missing."})
			return
		}
		res, err := ssh.NewCollector().Collect(probeCtx, ssh.Request{
			Target:     addr.String(),
			Port:       credentials.DefaultSSHPort(profile.SSH.Port),
			Timeout:    probeTimeout,
			Credential: *profile.SSH,
		})
		if err != nil {
			writeJSON(rw, http.StatusOK, map[string]any{"ok": false, "error": fmt.Sprintf("SSH probe failed: %v", err)})
			return
		}
		summary := "SSH connected"
		if name := strings.TrimSpace(res.Hostname); name != "" {
			summary = fmt.Sprintf("SSH connected (%s)", name)
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "summary": summary})
	case credentials.ProtocolWinRM:
		if profile.WinRM == nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "WinRM credential payload is missing."})
			return
		}
		useHTTPS := credentials.WinRMUsesHTTPS(profile.WinRM)
		port := credentials.DefaultWinRMPort(profile.WinRM.Port, useHTTPS)
		res, err := winrm.NewCollector().Collect(probeCtx, winrm.Request{
			Target:     addr.String(),
			Port:       port,
			Timeout:    probeTimeout,
			Credential: *profile.WinRM,
		})
		if err != nil {
			errMsg := fmt.Sprintf("WinRM probe failed: %v", err)
			if useHTTPS && port == 5986 && (strings.Contains(errMsg, "5986") || strings.Contains(strings.ToLower(errMsg), "connectex") || strings.Contains(strings.ToLower(errMsg), "refused") || strings.Contains(strings.ToLower(errMsg), "timeout")) {
				errMsg += " — Hint: Windows 'winrm quickconfig' enables HTTP on port 5985 by default. Try saving a WinRM credential with HTTP (Port 5985) if HTTPS 5986 is not enabled on this host."
			}
			writeJSON(rw, http.StatusOK, map[string]any{"ok": false, "error": errMsg})
			return
		}
		summary := "WinRM connected"
		if name := strings.TrimSpace(res.Hostname); name != "" {
			summary = fmt.Sprintf("WinRM connected (%s)", name)
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "summary": summary})
	case credentials.ProtocolSMB:
		if profile.SMB == nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "SMB credential payload is missing."})
			return
		}
		res, err := smb.NewCollector().Collect(probeCtx, smb.Request{
			Target:     addr.String(),
			Port:       credentials.DefaultSMBPort(profile.SMB.Port),
			Timeout:    probeTimeout,
			Credential: profile.SMB,
		})
		if err != nil {
			errMsg := fmt.Sprintf("SMB probe failed: %v", err)
			if res.Hostname != "" || res.OSName != "" {
				errMsg = fmt.Sprintf("SMB reached %s (%s) but authentication failed: %v", res.Hostname, res.OSName, err)
			}
			writeJSON(rw, http.StatusOK, map[string]any{"ok": false, "error": errMsg})
			return
		}
		parts := []string{}
		if res.Hostname != "" {
			parts = append(parts, res.Hostname)
		}
		if res.OSName != "" {
			osLabel := res.OSName
			if res.OSVersion != "" {
				osLabel += " " + res.OSVersion
			}
			parts = append(parts, osLabel)
		}
		if res.Authenticated {
			parts = append(parts, "Authenticated")
		}
		summary := "SMB connected"
		if len(parts) > 0 {
			summary = "SMB connected (" + strings.Join(parts, " · ") + ")"
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "summary": summary})
	case credentials.ProtocolAD:
		if profile.AD == nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Active Directory credential payload is missing."})
			return
		}
		sec := credentials.NormalizeADSecurity(profile.AD.Security)
		port := credentials.DefaultADPort(profile.AD.Port, sec)
		res, err := protocolad.NewCollector().TestConnection(probeCtx, protocolad.Request{
			Server:     targetHost,
			Port:       port,
			BaseDN:     profile.AD.BaseDN,
			Security:   sec,
			Timeout:    probeTimeout,
			Credential: *profile.AD,
		})
		if err != nil {
			errMsg := fmt.Sprintf("Active Directory probe failed: %v", err)
			lowerErr := strings.ToLower(errMsg)
			if sec != credentials.ADSecurityNone && !profile.AD.InsecureTLS && (strings.Contains(lowerErr, "x509") || strings.Contains(lowerErr, "certificate")) {
				errMsg += " — Hint: If your Domain Controller uses a self-signed or internal CA certificate, enable 'Allow self-signed TLS certificate' on this AD credential."
			} else if sec == credentials.ADSecurityLDAPS && (strings.Contains(lowerErr, "connectex") || strings.Contains(lowerErr, "refused") || strings.Contains(lowerErr, "timeout")) {
				errMsg += " — Hint: Ensure LDAPS (TCP 636) is reachable, or try StartTLS / LDAP on port 389."
			}
			writeJSON(rw, http.StatusOK, map[string]any{"ok": false, "error": errMsg})
			return
		}
		summary := fmt.Sprintf("Active Directory connected (%s)", res.BaseDN)
		if res.Domain != "" && res.Domain != res.BaseDN {
			summary = fmt.Sprintf("Active Directory connected (%s · %s)", res.Domain, res.BaseDN)
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "summary": summary})
	default:
		writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Unsupported credential protocol."})
	}
}

func (w *webUI) createScanProfileHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	timeoutMS, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("timeout_ms")))
	concurrency, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("concurrency")))
	var credID *string
	if raw := strings.TrimSpace(r.FormValue("credential_profile_id")); raw != "" {
		credID = &raw
	}
	record, err := w.scanProfiles.Create(r.Context(), profiles.CreateScanProfileRequest{
		SiteID:              sqlite.DefaultSiteID,
		Name:                strings.TrimSpace(r.FormValue("name")),
		Capability:          strings.TrimSpace(r.FormValue("capability")),
		TimeoutMS:           timeoutMS,
		Concurrency:         concurrency,
		CredentialProfileID: credID,
	})
	if err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not create scan profile: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", fmt.Sprintf("Scan profile %q created.", record.Name), "")
}

func (w *webUI) deleteScanProfileHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if err := w.scanProfiles.Delete(r.Context(), strings.TrimSpace(r.FormValue("id"))); err != nil {
		redirectWithFlash(rw, r, "/settings", "", fmt.Sprintf("Could not delete scan profile: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings", "Scan profile removed.", "")
}

func (w *webUI) ouiLookupHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		MAC     string `json:"mac"`
		AssetID string `json:"asset_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid JSON request."})
		return
	}

	lookupCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()

	res, err := oui.LookupOnline(lookupCtx, body.MAC)
	if err != nil {
		if errors.Is(err, oui.ErrInvalidMAC) {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "Invalid MAC address."})
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{
			"ok":    false,
			"mac":   res.MAC,
			"error": "Vendor not found in public MAC databases (may be a randomized/private MAC).",
		})
		return
	}

	saved := false
	if assetID := strings.TrimSpace(body.AssetID); assetID != "" && w.assets != nil && res.Vendor != "" {
		if err := w.assets.UpdateVendor(r.Context(), assetID, res.Vendor); err == nil {
			saved = true
		}
	}

	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":       true,
		"mac":      res.MAC,
		"vendor":   res.Vendor,
		"provider": res.Provider,
		"saved":    saved,
	})
}

func (w *webUI) uiStatusHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var running, queued int
	if w.jobs != nil {
		if jobRecords, err := w.jobs.List(r.Context(), 50); err == nil {
			for _, j := range jobRecords {
				switch j.Status {
				case jobtypes.StatusRunning:
					running++
				case jobtypes.StatusQueued:
					queued++
				}
			}
		}
	}

	assetCount := 0
	if w.assets != nil {
		if assetRecords, err := w.assets.List(r.Context(), "", webListLimit); err == nil {
			assetCount = len(assetRecords)
		}
	}

	writeJSON(rw, http.StatusOK, map[string]any{
		"running_jobs": running,
		"queued_jobs":  queued,
		"active_jobs":  running + queued,
		"asset_count":  assetCount,
	})
}

func (w *webUI) baseData(r *http.Request, title, path string, activeJobs int) basePageData {
	identity := adminIdentityFromContext(r.Context())
	displayName := strings.TrimSpace(identity.DisplayName)
	if displayName == "" {
		displayName = identity.Username
	}
	role := sso.NormalizeRole(identity.Role)
	roleTitle := "Administrator"
	if role == sso.RoleViewer {
		roleTitle = "Viewer"
	}
	roleLabel := "Local Administrator"
	if identity.Provider != "" && identity.Provider != "local" {
		roleLabel = identity.Provider + " · " + roleTitle
	}
	return basePageData{
		Title:           title,
		CurrentPath:     path,
		AdminUsername:   identity.Username,
		UserDisplayName: displayName,
		UserRole:        role,
		UserRoleLabel:   roleLabel,
		IsAdmin:         role == sso.RoleAdmin,
		FlashNotice:     strings.TrimSpace(r.URL.Query().Get("notice")),
		FlashError:      strings.TrimSpace(r.URL.Query().Get("error")),
		ActiveJobCount:  activeJobs,
		UnackEventCount: w.safeUnackEventCount(r.Context()),
	}
}

func (w *webUI) safeListSites(ctx context.Context) []sqlite.Site {
	if w.sites == nil {
		return nil
	}
	items, err := w.sites.List(ctx)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) safeListTargetRanges(ctx context.Context) []targets.Record {
	if w.targetRanges == nil {
		return nil
	}
	items, err := w.targetRanges.List(ctx, webListLimit)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) safeListCredentials(ctx context.Context) []credentials.Profile {
	if w.credentials == nil {
		return nil
	}
	items, err := w.credentials.List(ctx, webListLimit)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) safeListScanProfiles(ctx context.Context) []profiles.ScanProfile {
	if w.scanProfiles == nil {
		return nil
	}
	items, err := w.scanProfiles.List(ctx, webListLimit)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) safeActiveJobCount(ctx context.Context) int {
	if w.jobs == nil {
		return 0
	}
	items, err := w.jobs.List(ctx, 50)
	if err != nil {
		return 0
	}
	return countActiveJobs(items)
}

func (w *webUI) render(rw http.ResponseWriter, page string, data any) {
	var buf bytes.Buffer
	if err := w.templates.Render(&buf, page, data); err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = rw.Write(buf.Bytes())
}

func redirectWithFlash(rw http.ResponseWriter, r *http.Request, target, notice, errMsg string) {
	u, err := url.Parse(sanitizeNextPath(target, "/"))
	if err != nil {
		u = &url.URL{Path: "/"}
	}
	q := u.Query()
	q.Del("notice")
	q.Del("error")
	if notice != "" {
		q.Set("notice", notice)
	}
	if errMsg != "" {
		q.Set("error", errMsg)
	}
	u.RawQuery = q.Encode()
	http.Redirect(rw, r, u.String(), http.StatusSeeOther)
}

func writePageError(rw http.ResponseWriter, err error) {
	var unavailable serviceUnavailableError
	switch {
	case errors.As(err, &unavailable):
		http.Error(rw, err.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, sqlite.ErrAssetNotFound):
		http.Error(rw, err.Error(), http.StatusNotFound)
	default:
		http.Error(rw, err.Error(), http.StatusInternalServerError)
	}
}

func countActiveJobs(records []jobtypes.Record) int {
	count := 0
	for _, j := range records {
		if j.Status == jobtypes.StatusQueued || j.Status == jobtypes.StatusRunning {
			count++
		}
	}
	return count
}

func countAssetStates(records []sqlite.AssetListItem) (verified int, provisional int) {
	for _, a := range records {
		if a.Asset.Provisional {
			provisional++
		} else {
			verified++
		}
	}
	return verified, provisional
}

func assetItemDisplayName(item sqlite.AssetListItem) string {
	if len(item.Hostnames) > 0 && strings.TrimSpace(item.Hostnames[0]) != "" {
		return item.Hostnames[0]
	}
	if strings.TrimSpace(item.FQDN) != "" {
		return item.FQDN
	}
	if len(item.IPAddresses) > 0 && strings.TrimSpace(item.IPAddresses[0]) != "" {
		return item.IPAddresses[0]
	}
	if len(item.Asset.ID) > 8 {
		return "Asset " + item.Asset.ID[:8]
	}
	return item.Asset.ID
}

func extractAssetDetailHighlights(detail sqlite.AssetDetail) (displayName, primaryIP, primaryMAC string) {
	var fqdn string
	for _, id := range detail.Identifiers {
		if id.Kind == "hostname" && displayName == "" {
			displayName = id.Value
		}
		if id.Kind == "fqdn" && fqdn == "" {
			fqdn = id.Value
		}
	}
	for _, addr := range detail.Addresses {
		if addr.Type == "ip" && primaryIP == "" {
			primaryIP = addr.Value
		}
		if addr.Type == "mac" && primaryMAC == "" {
			primaryMAC = addr.Value
		}
	}
	if displayName == "" {
		displayName = fqdn
	}
	if displayName == "" {
		displayName = primaryIP
	}
	if displayName == "" {
		if len(detail.Asset.ID) > 8 {
			displayName = "Asset " + detail.Asset.ID[:8]
		} else {
			displayName = detail.Asset.ID
		}
	}
	return displayName, primaryIP, primaryMAC
}

func extractJobTargets(payload json.RawMessage) string {
	if len(payload) == 0 {
		return "—"
	}
	var generic struct {
		Server  string `json:"server"`
		BaseDN  string `json:"base_dn"`
		Targets []struct {
			CIDR string `json:"cidr"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(payload, &generic); err != nil {
		return "—"
	}
	if len(generic.Targets) > 0 {
		cidrs := make([]string, 0, len(generic.Targets))
		for _, t := range generic.Targets {
			if c := strings.TrimSpace(t.CIDR); c != "" {
				cidrs = append(cidrs, c)
			}
		}
		if len(cidrs) > 0 {
			return strings.Join(cidrs, ", ")
		}
	}
	if s := strings.TrimSpace(generic.Server); s != "" {
		return s
	}
	if bd := strings.TrimSpace(generic.BaseDN); bd != "" {
		return bd
	}
	return "—"
}

func formatRelativeTime(value time.Time) string {
	if value.IsZero() {
		return "—"
	}
	diff := time.Since(value)
	if diff < 0 {
		future := -diff
		switch {
		case future < time.Minute:
			return "in <1m"
		case future < time.Hour:
			return fmt.Sprintf("in %dm", int(future.Minutes()))
		case future < 24*time.Hour:
			return fmt.Sprintf("in %dh", int(future.Hours()))
		default:
			return fmt.Sprintf("in %dd", int(future.Hours()/24))
		}
	}
	switch {
	case diff < time.Minute:
		return "just now"
	case diff < time.Hour:
		return fmt.Sprintf("%dm ago", int(diff.Minutes()))
	case diff < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(diff.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(diff.Hours()/24))
	}
}

func parseCommaOrLineList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func limitJobs(records []jobtypes.Record, limit int) []jobtypes.Record {
	if len(records) <= limit {
		return append([]jobtypes.Record(nil), records...)
	}
	return append([]jobtypes.Record(nil), records[:limit]...)
}

func limitSchedules(records []schedules.Record, limit int) []schedules.Record {
	if len(records) <= limit {
		return append([]schedules.Record(nil), records...)
	}
	return append([]schedules.Record(nil), records[:limit]...)
}

func limitAssets(records []sqlite.AssetListItem, limit int) []sqlite.AssetListItem {
	if len(records) <= limit {
		return append([]sqlite.AssetListItem(nil), records...)
	}
	return append([]sqlite.AssetListItem(nil), records[:limit]...)
}
