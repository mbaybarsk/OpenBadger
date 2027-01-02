package ad

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/mbaybarsk/openbadger/internal/credentials"
)

type fakeLDAPClient struct {
	bindErr     error
	bindUser    string
	bindPass    string
	rootDSE     *ldap.SearchResult
	searchRes   *ldap.SearchResult
	searchErr   error
	pagedRes    *ldap.SearchResult
	pagedErr    error
	lastSearch  *ldap.SearchRequest
	lastPaged   *ldap.SearchRequest
	lastPageSz  uint32
	closed      bool
}

func (f *fakeLDAPClient) Bind(username, password string) error {
	f.bindUser = username
	f.bindPass = password
	return f.bindErr
}

func (f *fakeLDAPClient) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.lastSearch = req
	if req.BaseDN == "" && f.rootDSE != nil {
		return f.rootDSE, nil
	}
	if f.searchErr != nil {
		return nil, f.searchErr
	}
	if f.searchRes != nil {
		return f.searchRes, nil
	}
	return &ldap.SearchResult{}, nil
}

func (f *fakeLDAPClient) SearchWithPaging(req *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error) {
	f.lastPaged = req
	f.lastPageSz = pagingSize
	if f.pagedErr != nil {
		return nil, f.pagedErr
	}
	if f.pagedRes != nil {
		return f.pagedRes, nil
	}
	return &ldap.SearchResult{}, nil
}

func (f *fakeLDAPClient) Close() error {
	f.closed = true
	return nil
}

type fakeDNSResolver struct {
	records map[string][]netip.Addr
	errs    map[string]error
}

func (f fakeDNSResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if err, ok := f.errs[host]; ok {
		return nil, err
	}
	if addrs, ok := f.records[host]; ok {
		return addrs, nil
	}
	return nil, errors.New("no such host")
}

func TestParseObjectGUID(t *testing.T) {
	t.Parallel()

	// Mixed-endian bytes for 00112233-4455-6677-8899-aabbccddeeff
	raw := []byte{
		0x33, 0x22, 0x11, 0x00,
		0x55, 0x44,
		0x77, 0x66,
		0x88, 0x99,
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	}
	got := ParseObjectGUID(raw)
	want := "00112233-4455-6677-8899-aabbccddeeff"
	if got != want {
		t.Fatalf("ParseObjectGUID() = %q, want %q", got, want)
	}

	if gotText := ParseObjectGUID([]byte("{AABBCCDD-1122-3344-5566-77889900AABB}")); gotText != "aabbccdd-1122-3344-5566-77889900aabb" {
		t.Fatalf("ParseObjectGUID(text) = %q, want lowercase canonical UUID", gotText)
	}
}

func TestDNParsingHelpers(t *testing.T) {
	t.Parallel()

	dn := "CN=LAPTOP-01,OU=Laptops,OU=Workstations,DC=corp,DC=example,DC=com"
	if got := DomainFromDN(dn); got != "corp.example.com" {
		t.Fatalf("DomainFromDN() = %q, want corp.example.com", got)
	}
	if got := OUFromDN(dn); got != "Workstations/Laptops" {
		t.Fatalf("OUFromDN() = %q, want Workstations/Laptops", got)
	}
	if got := CNFromDN("CN=IT Helpdesk,OU=Groups,DC=corp,DC=example,DC=com"); got != "IT Helpdesk" {
		t.Fatalf("CNFromDN() = %q, want IT Helpdesk", got)
	}
}

func TestTimeAndUACHelpers(t *testing.T) {
	t.Parallel()

	// 2026-01-01T00:00:00Z in Windows FILETIME (100ns intervals since 1601-01-01)
	ft := ParseWindowsFileTime("134116992000000000")
	if ft == nil || ft.Format(time.RFC3339) != "2026-01-01T00:00:00Z" {
		t.Fatalf("ParseWindowsFileTime() = %v, want 2026-01-01T00:00:00Z", ft)
	}
	if ParseWindowsFileTime("0") != nil {
		t.Fatal("ParseWindowsFileTime(0) want nil")
	}

	gt := ParseGeneralizedTime("20250615123045.0Z")
	if gt == nil || gt.Format(time.RFC3339) != "2025-06-15T12:30:45Z" {
		t.Fatalf("ParseGeneralizedTime() = %v, want 2025-06-15T12:30:45Z", gt)
	}

	_, enabled, isDC := ParseUserAccountControl("532480") // 0x82000: SERVER_TRUST_ACCOUNT
	if !enabled || !isDC {
		t.Fatalf("UAC 532480 = enabled:%v isDC:%v, want true/true", enabled, isDC)
	}
	_, enabled, isDC = ParseUserAccountControl("4098") // 0x1002: WORKSTATION_TRUST + ACCOUNTDISABLE
	if enabled || isDC {
		t.Fatalf("UAC 4098 = enabled:%v isDC:%v, want false/false", enabled, isDC)
	}
}

func TestCollectAutoBaseDNAndDNSResolution(t *testing.T) {
	t.Parallel()

	guidBytes := []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	}

	fakeConn := &fakeLDAPClient{
		rootDSE: &ldap.SearchResult{
			Entries: []*ldap.Entry{
				ldap.NewEntry("", map[string][]string{
					"defaultNamingContext": {"DC=corp,DC=local"},
				}),
			},
		},
		pagedRes: &ldap.SearchResult{
			Entries: []*ldap.Entry{
				ldap.NewEntry("CN=DC01,OU=Domain Controllers,DC=corp,DC=local", map[string][]string{
					"cn":                     {"DC01"},
					"sAMAccountName":         {"DC01$"},
					"dNSHostName":            {"DC01.corp.local"},
					"operatingSystem":        {"Windows Server 2022 Datacenter"},
					"operatingSystemVersion": {"10.0 (20348)"},
					"userAccountControl":     {"532480"},
					"objectGUID":             {string(guidBytes)},
					"whenCreated":            {"20240101080000.0Z"},
				}),
				ldap.NewEntry("CN=OFFLINE-PC,OU=Workstations,DC=corp,DC=local", map[string][]string{
					"cn":              {"OFFLINE-PC"},
					"dNSHostName":     {"offline-pc.corp.local"},
					"operatingSystem": {"Windows 11 Enterprise"},
				}),
			},
		},
	}

	var gotParams dialParams
	c := collector{
		dial: func(_ context.Context, p dialParams) (ldapClient, error) {
			gotParams = p
			return fakeConn, nil
		},
		resolver: fakeDNSResolver{
			records: map[string][]netip.Addr{
				"dc01.corp.local": {
					netip.MustParseAddr("::1"),
					netip.MustParseAddr("fd00::10"),
					netip.MustParseAddr("10.0.0.10"),
				},
			},
		},
		dnsMaxWork: 2,
		pageSize:   500,
	}

	res, err := c.Collect(context.Background(), Request{
		Server:     "dc01.corp.local",
		ResolveDNS: true,
		Credential: credentials.ADProfile{
			Username: "svc@corp.local",
			Password: "secret",
		},
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if !fakeConn.closed {
		t.Fatal("expected LDAP connection to be closed")
	}
	if gotParams.Port != 636 || gotParams.Security != credentials.ADSecurityLDAPS {
		t.Fatalf("dial params = %+v, want ldaps:636", gotParams)
	}
	if fakeConn.lastPaged == nil || fakeConn.lastPaged.BaseDN != "DC=corp,DC=local" {
		t.Fatalf("paged search BaseDN = %v, want DC=corp,DC=local", fakeConn.lastPaged)
	}
	if !strings.Contains(fakeConn.lastPaged.Filter, "!(userAccountControl:1.2.840.113556.1.4.803:=2)") {
		t.Fatalf("expected enabled-only filter, got %q", fakeConn.lastPaged.Filter)
	}
	if len(res.Computers) != 2 {
		t.Fatalf("len(Computers) = %d, want 2", len(res.Computers))
	}
	dc := res.Computers[0]
	if !dc.IsDomainController || !dc.Enabled || dc.OU != "Domain Controllers" {
		t.Fatalf("dc = %+v, want enabled DC in Domain Controllers", dc)
	}
	if dc.ObjectGUID != "04030201-0605-0807-090a-0b0c0d0e0f10" {
		t.Fatalf("dc.ObjectGUID = %q", dc.ObjectGUID)
	}
	if len(dc.IPAddresses) != 2 || dc.IPAddresses[0] != "10.0.0.10" || dc.IPAddresses[1] != "fd00::10" {
		t.Fatalf("dc.IPAddresses = %v, want [10.0.0.10 fd00::10]", dc.IPAddresses)
	}
	if len(res.Computers[1].IPAddresses) != 0 {
		t.Fatalf("expected unresolved computer to have no IPs, got %v", res.Computers[1].IPAddresses)
	}
}

func TestCollectIncludeDisabledAndAuthError(t *testing.T) {
	t.Parallel()

	fakeConn := &fakeLDAPClient{
		rootDSE: &ldap.SearchResult{
			Entries: []*ldap.Entry{
				ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=corp,DC=local"}}),
			},
		},
	}
	c := collector{
		dial: func(_ context.Context, _ dialParams) (ldapClient, error) {
			return fakeConn, nil
		},
	}
	if _, err := c.Collect(context.Background(), Request{
		Server:          "dc01.corp.local",
		IncludeDisabled: true,
		Credential:      credentials.ADProfile{Username: "u", Password: "p"},
	}); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if fakeConn.lastPaged.Filter != filterAllComputers {
		t.Fatalf("filter = %q, want %q", fakeConn.lastPaged.Filter, filterAllComputers)
	}

	authFailConn := &fakeLDAPClient{
		bindErr: ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials")),
	}
	cAuth := collector{
		dial: func(_ context.Context, _ dialParams) (ldapClient, error) {
			return authFailConn, nil
		},
	}
	_, err := cAuth.Collect(context.Background(), Request{
		Server:     "dc01.corp.local",
		Credential: credentials.ADProfile{Username: "bad", Password: "bad"},
	})
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Collect() err = %v, want ErrAuthentication", err)
	}
}

func TestTestConnectionHandlesSizeLimitExceeded(t *testing.T) {
	t.Parallel()

	fakeConn := &fakeLDAPClient{
		rootDSE: &ldap.SearchResult{
			Entries: []*ldap.Entry{
				ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=corp,DC=local"}}),
			},
		},
		searchErr: ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("size limit exceeded")),
	}
	c := collector{
		dial: func(_ context.Context, _ dialParams) (ldapClient, error) {
			return fakeConn, nil
		},
	}
	res, err := c.TestConnection(context.Background(), Request{
		Server:     "dc01.corp.local",
		Credential: credentials.ADProfile{Username: "svc", Password: "pw"},
	})
	if err != nil {
		t.Fatalf("TestConnection() error = %v", err)
	}
	if res.BaseDN != "DC=corp,DC=local" || res.Domain != "corp.local" {
		t.Fatalf("TestConnection() = %+v, want corp.local / DC=corp,DC=local", res)
	}
}
