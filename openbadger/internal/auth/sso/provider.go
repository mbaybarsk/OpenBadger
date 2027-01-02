package sso

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	ProviderEntra     = "entra"
	ProviderGoogle    = "google"
	ProviderOkta      = "okta"
	ProviderKeycloak  = "keycloak"
	ProviderAuth0     = "auth0"
	ProviderAuthentik = "authentik"
	ProviderGitHub    = "github"
	ProviderOIDC      = "oidc"

	RoleAdmin  = "admin"
	RoleViewer = "viewer"

	DefaultGroupsClaim = "groups"
)

var (
	ErrAccessDenied = errors.New("sso access denied")
	slugNonAlphaNum = regexp.MustCompile(`[^a-z0-9]+`)
)

// Provider is the safe, secret-redacted representation of an SSO identity provider.
type Provider struct {
	ID              string    `json:"id"`
	Slug            string    `json:"slug"`
	ProviderType    string    `json:"provider_type"`
	Name            string    `json:"name"`
	Enabled         bool      `json:"enabled"`
	IssuerURL       string    `json:"issuer_url,omitempty"`
	TenantID        string    `json:"tenant_id,omitempty"`
	ClientID        string    `json:"client_id"`
	HasClientSecret bool      `json:"has_client_secret"`
	Scopes          []string  `json:"scopes"`
	GroupsClaim     string    `json:"groups_claim"`
	AllowedDomains  []string  `json:"allowed_domains,omitempty"`
	AllowedEmails   []string  `json:"allowed_emails,omitempty"`
	AllowedGroups   []string  `json:"allowed_groups,omitempty"`
	AdminGroups     []string  `json:"admin_groups,omitempty"`
	DefaultRole     string    `json:"default_role"`
	ManagedByEnv    bool      `json:"managed_by_env"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ProviderSecret is encrypted at rest using credentials.SecretBox.
type ProviderSecret struct {
	ClientSecret string `json:"client_secret,omitempty"`
}

// ResolvedProvider includes the decrypted client secret for runtime OAuth/OIDC calls.
type ResolvedProvider struct {
	Provider
	ClientSecret     string `json:"-"`
	GitHubBaseURL    string `json:"-"`
	GitHubAPIBaseURL string `json:"-"`
}

// CreateProviderRequest defines input for creating or configuring an SSO provider.
type CreateProviderRequest struct {
	Slug           string   `json:"slug,omitempty"`
	ProviderType   string   `json:"provider_type"`
	Name           string   `json:"name"`
	Enabled        bool     `json:"enabled"`
	IssuerURL      string   `json:"issuer_url,omitempty"`
	TenantID       string   `json:"tenant_id,omitempty"`
	ClientID       string   `json:"client_id"`
	ClientSecret   string   `json:"client_secret,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
	GroupsClaim    string   `json:"groups_claim,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	AllowedEmails  []string `json:"allowed_emails,omitempty"`
	AllowedGroups  []string `json:"allowed_groups,omitempty"`
	AdminGroups    []string `json:"admin_groups,omitempty"`
	DefaultRole    string   `json:"default_role,omitempty"`
}

// UserIdentity holds verified identity claims returned by an identity provider.
type UserIdentity struct {
	Subject       string
	Username      string
	DisplayName   string
	Email         string
	EmailVerified *bool
	Groups        []string
	Role          string
	ProviderID    string
	ProviderSlug  string
	ProviderType  string
	ProviderName  string
}

// DiscoveryTestResult summarizes connectivity and metadata verification for a provider.
type DiscoveryTestResult struct {
	OK                    bool   `json:"ok"`
	ProviderType          string `json:"provider_type"`
	Issuer                string `json:"issuer,omitempty"`
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	UserInfoEndpoint      string `json:"userinfo_endpoint,omitempty"`
	JWKSKeyCount          int    `json:"jwks_key_count"`
	SupportsEndSession    bool   `json:"supports_end_session"`
	Message               string `json:"message"`
}

func NormalizeProviderType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "entra", "entraid", "entra_id", "entra-id", "azure", "azuread", "azure_ad", "azure-ad", "microsoft":
		return ProviderEntra
	case "google", "google_workspace", "google-workspace", "gsuite":
		return ProviderGoogle
	case "okta":
		return ProviderOkta
	case "keycloak":
		return ProviderKeycloak
	case "auth0":
		return ProviderAuth0
	case "authentik":
		return ProviderAuthentik
	case "github", "gh":
		return ProviderGitHub
	case "oidc", "generic", "openid", "openid-connect", "oauth2":
		return ProviderOIDC
	default:
		return ""
	}
}

func ProviderTypeLabel(providerType string) string {
	switch NormalizeProviderType(providerType) {
	case ProviderEntra:
		return "Microsoft Entra ID"
	case ProviderGoogle:
		return "Google Workspace"
	case ProviderOkta:
		return "Okta"
	case ProviderKeycloak:
		return "Keycloak"
	case ProviderAuth0:
		return "Auth0"
	case ProviderAuthentik:
		return "Authentik"
	case ProviderGitHub:
		return "GitHub"
	case ProviderOIDC:
		return "OpenID Connect"
	default:
		if trimmed := strings.TrimSpace(providerType); trimmed != "" {
			return trimmed
		}
		return "SSO"
	}
}

func NormalizeRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case RoleViewer, "read", "readonly", "read-only":
		return RoleViewer
	case RoleAdmin, "administrator", "":
		return RoleAdmin
	default:
		return RoleAdmin
	}
}

func NormalizeSlug(raw, fallback string) string {
	candidate := strings.ToLower(strings.TrimSpace(raw))
	if candidate == "" {
		candidate = strings.ToLower(strings.TrimSpace(fallback))
	}
	candidate = slugNonAlphaNum.ReplaceAllString(candidate, "-")
	candidate = strings.Trim(candidate, "-")
	if len(candidate) > 48 {
		candidate = strings.Trim(candidate[:48], "-")
	}
	if candidate == "" {
		return "sso"
	}
	return candidate
}

func DefaultScopes(providerType string) []string {
	switch NormalizeProviderType(providerType) {
	case ProviderGitHub:
		return []string{"read:user", "user:email", "read:org"}
	default:
		return []string{"openid", "profile", "email"}
	}
}

func NormalizeScopes(providerType string, scopes []string) []string {
	out := make([]string, 0, len(scopes))
	seen := make(map[string]struct{}, len(scopes))
	for _, s := range scopes {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, trimmed)
			}
		}
	}
	if len(out) == 0 {
		return DefaultScopes(providerType)
	}
	return out
}

func NormalizeStringList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func EffectiveIssuerURL(providerType, issuerURL, tenantID string) string {
	pt := NormalizeProviderType(providerType)
	issuer := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	tenant := strings.TrimSpace(tenantID)

	switch pt {
	case ProviderEntra:
		if issuer == "" && tenant != "" {
			return "https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/v2.0"
		}
		return issuer
	case ProviderGoogle:
		if issuer == "" {
			return "https://accounts.google.com"
		}
		return issuer
	case ProviderGitHub:
		return "https://github.com"
	default:
		return issuer
	}
}

func RequiresAllowlist(providerType, issuerURL, tenantID string) bool {
	pt := NormalizeProviderType(providerType)
	switch pt {
	case ProviderGoogle, ProviderGitHub:
		return true
	case ProviderEntra:
		tenant := strings.ToLower(strings.TrimSpace(tenantID))
		if isMultiTenantEntraSegment(tenant) {
			return true
		}
		if issuer := strings.TrimSpace(issuerURL); issuer != "" {
			if parsed, err := url.Parse(issuer); err == nil {
				for _, seg := range strings.Split(strings.Trim(parsed.Path, "/"), "/") {
					if isMultiTenantEntraSegment(strings.ToLower(seg)) {
						return true
					}
				}
			}
		}
		return false
	default:
		return false
	}
}

func isMultiTenantEntraSegment(segment string) bool {
	return segment == "common" || segment == "organizations" || segment == "consumers"
}

func ValidateEndpointURL(raw string, label string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s is required", label)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%s is invalid: %w", label, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	if parsed.Host == "" {
		return fmt.Errorf("%s is invalid: host is required", label)
	}
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return nil
	}
	return fmt.Errorf("%s must use https:// (http:// is allowed only for localhost/127.0.0.1)", label)
}

func ValidateCreateRequest(req CreateProviderRequest) error {
	pt := NormalizeProviderType(req.ProviderType)
	if pt == "" {
		return fmt.Errorf("provider type %q is invalid", req.ProviderType)
	}
	if strings.TrimSpace(req.Name) == "" {
		return fmt.Errorf("provider display name is required")
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return fmt.Errorf("client ID is required")
	}

	if role := strings.ToLower(strings.TrimSpace(req.DefaultRole)); role != "" && role != RoleAdmin && role != RoleViewer {
		return fmt.Errorf("default role %q is invalid (must be admin or viewer)", req.DefaultRole)
	}

	switch pt {
	case ProviderEntra:
		if strings.TrimSpace(req.TenantID) == "" && strings.TrimSpace(req.IssuerURL) == "" {
			return fmt.Errorf("Microsoft Entra ID tenant ID or issuer URL is required")
		}
		issuer := EffectiveIssuerURL(pt, req.IssuerURL, req.TenantID)
		if err := ValidateEndpointURL(issuer, "issuer URL"); err != nil {
			return err
		}
	case ProviderGitHub:
		if strings.TrimSpace(req.ClientSecret) == "" {
			return fmt.Errorf("client secret is required for GitHub OAuth")
		}
	default:
		issuer := EffectiveIssuerURL(pt, req.IssuerURL, req.TenantID)
		if err := ValidateEndpointURL(issuer, "issuer URL"); err != nil {
			return err
		}
	}

	allowedDomains := NormalizeStringList(req.AllowedDomains)
	allowedEmails := NormalizeStringList(req.AllowedEmails)
	allowedGroups := NormalizeStringList(req.AllowedGroups)
	if RequiresAllowlist(pt, req.IssuerURL, req.TenantID) &&
		len(allowedDomains) == 0 && len(allowedEmails) == 0 && len(allowedGroups) == 0 {
		return fmt.Errorf("%s requires at least one allowlist (allowed domains, allowed emails, or allowed groups)", ProviderTypeLabel(pt))
	}

	return nil
}

// AuthorizeAndResolveRole checks provider allowlists and maps groups to an OpenBadger role.
func AuthorizeAndResolveRole(p Provider, user UserIdentity) (string, error) {
	email := strings.ToLower(strings.TrimSpace(user.Email))
	username := strings.ToLower(strings.TrimSpace(user.Username))
	allowedDomains := NormalizeStringList(p.AllowedDomains)
	allowedEmails := NormalizeStringList(p.AllowedEmails)
	allowedGroups := NormalizeStringList(p.AllowedGroups)
	adminGroups := NormalizeStringList(p.AdminGroups)

	pt := NormalizeProviderType(p.ProviderType)
	evaluatingEmailRules := len(allowedDomains) > 0 || len(allowedEmails) > 0

	// Reject unverified emails for Google, or whenever email/domain rules rely on email verification.
	if pt == ProviderGoogle {
		if email == "" || user.EmailVerified == nil || !*user.EmailVerified {
			return "", fmt.Errorf("%w: Google account must have a verified email address", ErrAccessDenied)
		}
	} else if user.EmailVerified != nil && !*user.EmailVerified && evaluatingEmailRules {
		return "", fmt.Errorf("%w: email address is not verified by the identity provider", ErrAccessDenied)
	}

	if RequiresAllowlist(pt, p.IssuerURL, p.TenantID) &&
		len(allowedDomains) == 0 && len(allowedEmails) == 0 && len(allowedGroups) == 0 {
		return "", fmt.Errorf("%w: provider requires an explicit domain, email, or group allowlist", ErrAccessDenied)
	}

	allowed := false
	switch {
	case len(allowedEmails) > 0 && (matchesStringFold(email, allowedEmails) || matchesStringFold(username, allowedEmails)):
		allowed = true
	case len(allowedDomains) > 0:
		domain := emailDomain(email)
		if domain != "" && matchesDomainFold(domain, allowedDomains) {
			if len(allowedGroups) == 0 || matchesAnyFold(user.Groups, allowedGroups) {
				allowed = true
			}
		}
	case len(allowedGroups) > 0:
		if matchesAnyFold(user.Groups, allowedGroups) {
			allowed = true
		}
	case len(allowedEmails) > 0:
		allowed = false
	default:
		allowed = true
	}

	if !allowed {
		return "", fmt.Errorf("%w: your account is not authorized to access OpenBadger via %s", ErrAccessDenied, p.Name)
	}

	if len(adminGroups) > 0 {
		if matchesAnyFold(user.Groups, adminGroups) {
			return RoleAdmin, nil
		}
		return RoleViewer, nil
	}

	return NormalizeRole(p.DefaultRole), nil
}

func emailDomain(email string) string {
	idx := strings.LastIndex(email, "@")
	if idx < 0 || idx == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[idx+1:]))
}

func matchesStringFold(value string, list []string) bool {
	if value == "" {
		return false
	}
	for _, item := range list {
		if strings.EqualFold(value, strings.TrimSpace(item)) {
			return true
		}
	}
	return false
}

func matchesDomainFold(domain string, list []string) bool {
	domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "@")
	if domain == "" {
		return false
	}
	for _, item := range list {
		candidate := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(item)), "@")
		if candidate != "" && domain == candidate {
			return true
		}
	}
	return false
}

func matchesAnyFold(values []string, allow []string) bool {
	if len(values) == 0 || len(allow) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(allow))
	for _, a := range allow {
		if trimmed := strings.ToLower(strings.TrimSpace(a)); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	for _, v := range values {
		if _, ok := set[strings.ToLower(strings.TrimSpace(v))]; ok {
			return true
		}
	}
	return false
}
