package ad

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/mbaybarsk/openbadger/internal/credentials"
)

const (
	defaultTimeout          = 10 * time.Second
	defaultPageSize  uint32 = 500
	defaultDNSMaxWorkers    = 16
	defaultDNSTimeout       = 1500 * time.Millisecond

	filterEnabledComputers = "(&(objectCategory=computer)(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
	filterAllComputers     = "(&(objectCategory=computer)(objectClass=computer))"

	uacAccountDisable     = 0x0002
	uacServerTrustAccount = 0x2000
)

var (
	ErrNoResponse     = errors.New("ad no response")
	ErrAuthentication = errors.New("ad authentication failed")

	computerAttributes = []string{
		"cn",
		"sAMAccountName",
		"dNSHostName",
		"distinguishedName",
		"objectGUID",
		"operatingSystem",
		"operatingSystemVersion",
		"operatingSystemServicePack",
		"description",
		"location",
		"managedBy",
		"userAccountControl",
		"lastLogonTimestamp",
		"whenCreated",
	}

	unixEpochFileTimeTicks = int64(116444736000000000)
)

func ParseWindowsFileTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	ticks, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ticks <= 0 || ticks == 0x7fffffffffffffff {
		return nil
	}
	// Convert 100ns intervals since 1601-01-01 UTC to Unix epoch without overflowing time.Duration (~292y max).
	unixTicks := ticks - unixEpochFileTimeTicks
	unixSec := unixTicks / 10_000_000
	unixNsec := (unixTicks % 10_000_000) * 100
	t := time.Unix(unixSec, unixNsec).UTC()
	return &t
}

type Request struct {
	Server          string
	Port            int
	BaseDN          string
	Security        string
	Timeout         time.Duration
	IncludeDisabled bool
	ResolveDNS      bool
	Credential      credentials.ADProfile
}

type Computer struct {
	Hostname           string
	FQDN               string
	SAMAccountName     string
	DistinguishedName  string
	OU                 string
	Domain             string
	ObjectGUID         string
	OSName             string
	OSVersion          string
	ServicePack        string
	Description        string
	Location           string
	ManagedBy          string
	Enabled            bool
	IsDomainController bool
	LastLogon          *time.Time
	CreatedAt          *time.Time
	IPAddresses        []string
}

type Result struct {
	Server    string
	Port      int
	BaseDN    string
	Domain    string
	Computers []Computer
}

type TestResult struct {
	Server string
	BaseDN string
	Domain string
}

type Collector interface {
	Collect(ctx context.Context, request Request) (Result, error)
	TestConnection(ctx context.Context, request Request) (TestResult, error)
}

type ldapClient interface {
	Bind(username, password string) error
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(searchRequest *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error)
	Close() error
}

type dialParams struct {
	Server        string
	Port          int
	Security      string
	Timeout       time.Duration
	InsecureTLS   bool
	TLSServerName string
}

type dialFunc func(ctx context.Context, params dialParams) (ldapClient, error)

type dnsResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type collector struct {
	dial        dialFunc
	resolver    dnsResolver
	dnsMaxWork  int
	pageSize    uint32
	now         func() time.Time
}

func NewCollector() Collector {
	return collector{
		dial:       defaultDialLDAP,
		resolver:   net.DefaultResolver,
		dnsMaxWork: defaultDNSMaxWorkers,
		pageSize:   defaultPageSize,
		now:        time.Now,
	}
}

func (c collector) dialAndBind(ctx context.Context, request Request) (ldapClient, string, int, string, error) {
	server := strings.TrimSpace(request.Server)
	if server == "" {
		server = strings.TrimSpace(request.Credential.Server)
	}
	if server == "" {
		return nil, "", 0, "", fmt.Errorf("ad server is required")
	}

	security := strings.TrimSpace(request.Security)
	if security == "" {
		security = request.Credential.Security
	}
	security = credentials.NormalizeADSecurity(security)
	switch security {
	case credentials.ADSecurityLDAPS, credentials.ADSecurityStartTLS, credentials.ADSecurityNone:
	default:
		return nil, "", 0, "", fmt.Errorf("ad security %q is invalid", security)
	}

	port := request.Port
	if port <= 0 {
		port = request.Credential.Port
	}
	port = credentials.DefaultADPort(port, security)

	timeout := request.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	dial := c.dial
	if dial == nil {
		dial = defaultDialLDAP
	}

	serverName := strings.TrimSpace(request.Credential.TLSServerName)
	if serverName == "" {
		serverName = server
	}

	conn, err := dial(ctx, dialParams{
		Server:        server,
		Port:          port,
		Security:      security,
		Timeout:       timeout,
		InsecureTLS:   request.Credential.InsecureTLS,
		TLSServerName: serverName,
	})
	if err != nil {
		return nil, server, port, "", err
	}

	if err := conn.Bind(request.Credential.Username, request.Credential.Password); err != nil {
		_ = conn.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, server, port, "", fmt.Errorf("%w: %v", ErrAuthentication, err)
		}
		return nil, server, port, "", fmt.Errorf("ad bind: %w", err)
	}

	baseDN := strings.TrimSpace(request.BaseDN)
	if baseDN == "" {
		baseDN = strings.TrimSpace(request.Credential.BaseDN)
	}
	if baseDN == "" {
		detected, err := detectDefaultNamingContext(conn)
		if err != nil {
			_ = conn.Close()
			return nil, server, port, "", err
		}
		baseDN = detected
	}

	return conn, server, port, baseDN, nil
}

func (c collector) TestConnection(ctx context.Context, request Request) (TestResult, error) {
	conn, server, _, baseDN, err := c.dialAndBind(ctx, request)
	if err != nil {
		return TestResult{}, err
	}
	defer func() { _ = conn.Close() }()

	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		1,
		int(effectiveTimeout(request.Timeout).Seconds()),
		false,
		filterAllComputers,
		[]string{"cn"},
		nil,
	)

	_, err = conn.Search(searchReq)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return TestResult{}, fmt.Errorf("ad test search: %w", err)
	}

	return TestResult{
		Server: server,
		BaseDN: baseDN,
		Domain: DomainFromDN(baseDN),
	}, nil
}

func (c collector) Collect(ctx context.Context, request Request) (Result, error) {
	conn, server, port, baseDN, err := c.dialAndBind(ctx, request)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = conn.Close() }()

	filter := filterEnabledComputers
	if request.IncludeDisabled {
		filter = filterAllComputers
	}

	timeout := effectiveTimeout(request.Timeout)
	timeLimit := int(timeout.Seconds())
	if timeLimit < 1 {
		timeLimit = 1
	}

	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		timeLimit,
		false,
		filter,
		computerAttributes,
		nil,
	)

	pageSize := c.pageSize
	if pageSize == 0 {
		pageSize = defaultPageSize
	}

	sr, err := conn.SearchWithPaging(searchReq, pageSize)
	if err != nil {
		return Result{}, fmt.Errorf("ad search computers: %w", err)
	}

	computers := make([]Computer, 0, len(sr.Entries))
	for _, entry := range sr.Entries {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		computers = append(computers, parseComputerEntry(entry, baseDN))
	}

	if request.ResolveDNS && len(computers) > 0 {
		resolver := c.resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		c.resolveComputerIPs(ctx, resolver, computers, timeout)
	}

	return Result{
		Server:    server,
		Port:      port,
		BaseDN:    baseDN,
		Domain:    DomainFromDN(baseDN),
		Computers: computers,
	}, nil
}

func (c collector) resolveComputerIPs(ctx context.Context, resolver dnsResolver, computers []Computer, timeout time.Duration) {
	lookupTimeout := defaultDNSTimeout
	if timeout > 0 && timeout < lookupTimeout {
		lookupTimeout = timeout
	}

	workers := c.dnsMaxWork
	if workers <= 0 {
		workers = defaultDNSMaxWorkers
	}
	if workers > len(computers) {
		workers = len(computers)
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				host := strings.TrimSpace(computers[idx].FQDN)
				if host == "" {
					host = strings.TrimSpace(computers[idx].Hostname)
				}
				if host == "" {
					continue
				}

				lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
				addrs, err := resolver.LookupNetIP(lookupCtx, "ip", host)
				cancel()
				if err != nil || len(addrs) == 0 {
					continue
				}

				computers[idx].IPAddresses = normalizeResolvedIPs(addrs)
			}
		}()
	}

	for i := range computers {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
}

func normalizeResolvedIPs(addrs []netip.Addr) []string {
	var v4 []string
	var v6 []string
	seen := make(map[string]struct{}, len(addrs))

	for _, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		s := addr.String()
		if _, exists := seen[s]; exists {
			continue
		}
		seen[s] = struct{}{}
		if addr.Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}

	return append(v4, v6...)
}

func detectDefaultNamingContext(conn ldapClient) (string, error) {
	sr, err := conn.Search(ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1,
		5,
		false,
		"(objectClass=*)",
		[]string{"defaultNamingContext", "rootDomainNamingContext"},
		nil,
	))
	if err != nil {
		return "", fmt.Errorf("ad query rootdse: %w", err)
	}
	if len(sr.Entries) > 0 {
		if baseDN := strings.TrimSpace(sr.Entries[0].GetAttributeValue("defaultNamingContext")); baseDN != "" {
			return baseDN, nil
		}
		if rootDN := strings.TrimSpace(sr.Entries[0].GetAttributeValue("rootDomainNamingContext")); rootDN != "" {
			return rootDN, nil
		}
	}
	return "", fmt.Errorf("ad base_dn could not be detected from RootDSE")
}

func parseComputerEntry(entry *ldap.Entry, fallbackBaseDN string) Computer {
	dn := strings.TrimSpace(entry.DN)
	if dn == "" {
		dn = strings.TrimSpace(entry.GetAttributeValue("distinguishedName"))
	}

	fqdn := strings.ToLower(strings.Trim(strings.TrimSpace(entry.GetAttributeValue("dNSHostName")), "."))
	sam := strings.TrimSpace(entry.GetAttributeValue("sAMAccountName"))
	hostname := strings.TrimSpace(entry.GetAttributeValue("cn"))
	if hostname == "" && fqdn != "" {
		if idx := strings.IndexByte(fqdn, '.'); idx > 0 {
			hostname = fqdn[:idx]
		} else {
			hostname = fqdn
		}
	}
	if hostname == "" && sam != "" {
		hostname = strings.TrimSuffix(sam, "$")
	}

	domain := DomainFromDN(dn)
	if domain == "" {
		domain = DomainFromDN(fallbackBaseDN)
	}
	if fqdn == "" && hostname != "" && domain != "" {
		fqdn = strings.ToLower(hostname + "." + domain)
	}

	_, enabled, isDC := ParseUserAccountControl(entry.GetAttributeValue("userAccountControl"))

	osName := strings.TrimSpace(entry.GetAttributeValue("operatingSystem"))
	servicePack := strings.TrimSpace(entry.GetAttributeValue("operatingSystemServicePack"))
	osVersion := strings.TrimSpace(entry.GetAttributeValue("operatingSystemVersion"))
	if servicePack != "" && osName != "" && !strings.Contains(strings.ToLower(osName), strings.ToLower(servicePack)) {
		osName = osName + " " + servicePack
	}

	managedBy := strings.TrimSpace(entry.GetAttributeValue("managedBy"))
	if cn := CNFromDN(managedBy); cn != "" {
		managedBy = cn
	}

	return Computer{
		Hostname:           hostname,
		FQDN:               fqdn,
		SAMAccountName:     sam,
		DistinguishedName:  dn,
		OU:                 OUFromDN(dn),
		Domain:             domain,
		ObjectGUID:         ParseObjectGUID(entry.GetRawAttributeValue("objectGUID")),
		OSName:             osName,
		OSVersion:          osVersion,
		ServicePack:        servicePack,
		Description:        strings.TrimSpace(entry.GetAttributeValue("description")),
		Location:           strings.TrimSpace(entry.GetAttributeValue("location")),
		ManagedBy:          managedBy,
		Enabled:            enabled,
		IsDomainController: isDC,
		LastLogon:          ParseWindowsFileTime(entry.GetAttributeValue("lastLogonTimestamp")),
		CreatedAt:          ParseGeneralizedTime(entry.GetAttributeValue("whenCreated")),
	}
}

func ParseObjectGUID(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if len(raw) == 16 {
		d1 := binary.LittleEndian.Uint32(raw[0:4])
		d2 := binary.LittleEndian.Uint16(raw[4:6])
		d3 := binary.LittleEndian.Uint16(raw[6:8])
		return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
			d1, d2, d3,
			raw[8], raw[9],
			raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
		)
	}
	text := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(string(raw), "{"), "}"))
	text = strings.ToLower(text)
	if len(text) == 36 && text[8] == '-' && text[13] == '-' && text[18] == '-' && text[23] == '-' {
		return text
	}
	return ""
}

func DomainFromDN(dn string) string {
	parsed, err := ldap.ParseDN(strings.TrimSpace(dn))
	if err != nil {
		return ""
	}
	var parts []string
	for _, rdn := range parsed.RDNs {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "DC") && strings.TrimSpace(attr.Value) != "" {
				parts = append(parts, strings.ToLower(strings.TrimSpace(attr.Value)))
			}
		}
	}
	return strings.Join(parts, ".")
}

func OUFromDN(dn string) string {
	parsed, err := ldap.ParseDN(strings.TrimSpace(dn))
	if err != nil || len(parsed.RDNs) <= 1 {
		return ""
	}
	var containers []string
	// Skip the leaf RDN (index 0, typically CN=<computer>) and collect parent OU/CN containers.
	for i := len(parsed.RDNs) - 1; i >= 1; i-- {
		for _, attr := range parsed.RDNs[i].Attributes {
			if strings.EqualFold(attr.Type, "DC") {
				continue
			}
			if strings.EqualFold(attr.Type, "OU") || strings.EqualFold(attr.Type, "CN") {
				if val := strings.TrimSpace(attr.Value); val != "" {
					containers = append(containers, val)
				}
			}
		}
	}
	return strings.Join(containers, "/")
}

func CNFromDN(dn string) string {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return ""
	}
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 {
		return ""
	}
	for _, attr := range parsed.RDNs[0].Attributes {
		if strings.EqualFold(attr.Type, "CN") {
			return strings.TrimSpace(attr.Value)
		}
	}
	return ""
}

func ParseGeneralizedTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, layout := range []string{"20060102150405.0Z", "20060102150405Z"} {
		if t, err := time.Parse(layout, raw); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func ParseUserAccountControl(raw string) (uac int, enabled bool, isDC bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true, false
	}
	val, err := strconv.Atoi(raw)
	if err != nil {
		return 0, true, false
	}
	return val, (val & uacAccountDisable) == 0, (val & uacServerTrustAccount) != 0
}

func effectiveTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return defaultTimeout
	}
	return timeout
}

func defaultDialLDAP(ctx context.Context, params dialParams) (ldapClient, error) {
	addr := net.JoinHostPort(params.Server, strconv.Itoa(params.Port))
	dialer := &net.Dialer{Timeout: params.Timeout}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: params.InsecureTLS,
		ServerName:         params.TLSServerName,
	}

	var (
		conn *ldap.Conn
		err  error
	)

	switch params.Security {
	case credentials.ADSecurityLDAPS:
		conn, err = ldap.DialURL("ldaps://"+addr,
			ldap.DialWithDialer(dialer),
			ldap.DialWithTLSConfig(tlsCfg),
		)
	case credentials.ADSecurityStartTLS:
		conn, err = ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(dialer))
		if err == nil {
			conn.SetTimeout(params.Timeout)
			if tlsErr := conn.StartTLS(tlsCfg); tlsErr != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("%w: starttls: %v", ErrNoResponse, tlsErr)
			}
		}
	case credentials.ADSecurityNone:
		conn, err = ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(dialer))
	default:
		return nil, fmt.Errorf("ad security %q is invalid", params.Security)
	}

	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoResponse, err)
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}

	conn.SetTimeout(params.Timeout)
	return conn, nil
}
