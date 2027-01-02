package alerts

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
)

const (
	ChannelTypeWebhook = "webhook"
	ChannelTypeSlack   = "slack"
	ChannelTypeDiscord = "discord"
	ChannelTypeTeams   = "teams"
	ChannelTypeEmail   = "email"
)

var DefaultEventTypes = []string{
	correlation.EventTypeNewDevice,
	correlation.EventTypeMACIPDrift,
	correlation.EventTypeSSHHostKeyChanged,
	correlation.EventTypeCriticalAssetOffline,
}

type ChannelConfig struct {
	WebhookURL   string   `json:"webhook_url,omitempty"`
	SecretHeader string   `json:"secret_header,omitempty"`
	SMTPHost     string   `json:"smtp_host,omitempty"`
	SMTPPort     int      `json:"smtp_port,omitempty"`
	SMTPUsername string   `json:"smtp_username,omitempty"`
	SMTPPassword string   `json:"smtp_password,omitempty"`
	SMTPFrom     string   `json:"smtp_from,omitempty"`
	SMTPTo       []string `json:"smtp_to,omitempty"`
	SMTPUseTLS   bool     `json:"smtp_use_tls,omitempty"`
}

type Channel struct {
	ID                    string     `json:"id"`
	SiteID                string     `json:"site_id"`
	Name                  string     `json:"name"`
	ChannelType           string     `json:"channel_type"`
	Enabled               bool       `json:"enabled"`
	Events                []string   `json:"events"`
	OfflineThresholdHours int        `json:"offline_threshold_hours"`
	Summary               string     `json:"summary,omitempty"`
	LastSentAt            *time.Time `json:"last_sent_at,omitempty"`
	LastError             string     `json:"last_error,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

type DecryptedChannel struct {
	Channel
	Config ChannelConfig
}

type CreateChannelRequest struct {
	SiteID                string
	Name                  string
	ChannelType           string
	Enabled               bool
	Events                []string
	OfflineThresholdHours int
	Config                ChannelConfig
}

func NormalizeChannelType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case ChannelTypeWebhook:
		return ChannelTypeWebhook
	case ChannelTypeSlack:
		return ChannelTypeSlack
	case ChannelTypeDiscord:
		return ChannelTypeDiscord
	case ChannelTypeTeams:
		return ChannelTypeTeams
	case ChannelTypeEmail:
		return ChannelTypeEmail
	default:
		return ""
	}
}

func ValidateChannelConfig(channelType string, cfg ChannelConfig) error {
	switch NormalizeChannelType(channelType) {
	case ChannelTypeWebhook, ChannelTypeSlack, ChannelTypeDiscord, ChannelTypeTeams:
		u, err := url.Parse(strings.TrimSpace(cfg.WebhookURL))
		if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("a valid http(s) webhook URL is required")
		}
		return nil
	case ChannelTypeEmail:
		if strings.TrimSpace(cfg.SMTPHost) == "" {
			return fmt.Errorf("SMTP host is required")
		}
		if strings.TrimSpace(cfg.SMTPFrom) == "" {
			return fmt.Errorf("SMTP sender address is required")
		}
		if len(cfg.SMTPTo) == 0 {
			return fmt.Errorf("at least one recipient email address is required")
		}
		return nil
	default:
		return fmt.Errorf("notification channel type is invalid")
	}
}

func SummarizeConfig(channelType string, cfg ChannelConfig) string {
	switch NormalizeChannelType(channelType) {
	case ChannelTypeWebhook, ChannelTypeSlack, ChannelTypeDiscord, ChannelTypeTeams:
		if u, err := url.Parse(strings.TrimSpace(cfg.WebhookURL)); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host + "/..."
		}
		return "Configured URL"
	case ChannelTypeEmail:
		port := cfg.SMTPPort
		if port <= 0 {
			port = 587
		}
		return fmt.Sprintf("%s:%d -> %s", strings.TrimSpace(cfg.SMTPHost), port, strings.Join(cfg.SMTPTo, ", "))
	default:
		return ""
	}
}

func (c Channel) SubscribesTo(eventType string) bool {
	if !c.Enabled {
		return false
	}
	for _, subscribed := range c.Events {
		if strings.EqualFold(strings.TrimSpace(subscribed), strings.TrimSpace(eventType)) {
			return true
		}
	}
	return false
}

type Sender struct {
	Client *http.Client
}

func NewSender() *Sender {
	return &Sender{
		Client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (s *Sender) Send(ctx context.Context, channel DecryptedChannel, event correlation.AssetEvent) error {
	if s == nil {
		s = NewSender()
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	switch NormalizeChannelType(channel.ChannelType) {
	case ChannelTypeWebhook:
		payload := map[string]any{
			"source":     "openbadger",
			"event_id":   event.ID,
			"site_id":    event.SiteID,
			"asset_id":   event.AssetID,
			"event_type": event.EventType,
			"severity":   event.Severity,
			"title":      event.Title,
			"summary":    event.Summary,
			"details":    event.Details,
			"created_at": event.CreatedAt.UTC().Format(time.RFC3339),
		}
		return postJSON(ctx, client, channel.Config.WebhookURL, channel.Config.SecretHeader, payload)

	case ChannelTypeSlack:
		icon := ":information_source:"
		switch event.Severity {
		case correlation.EventSeverityCritical:
			icon = ":rotating_light:"
		case correlation.EventSeverityWarning:
			icon = ":warning:"
		}
		text := fmt.Sprintf("%s *[OpenBadger · %s]* %s", icon, strings.ToUpper(event.Severity), event.Title)
		if event.Summary != "" {
			text += "\n" + event.Summary
		}
		payload := map[string]any{"text": text}
		return postJSON(ctx, client, channel.Config.WebhookURL, channel.Config.SecretHeader, payload)

	case ChannelTypeDiscord:
		color := 0x3b82f6
		switch event.Severity {
		case correlation.EventSeverityCritical:
			color = 0xef4444
		case correlation.EventSeverityWarning:
			color = 0xf59e0b
		}
		payload := map[string]any{
			"username": "OpenBadger",
			"embeds": []map[string]any{
				{
					"title":       event.Title,
					"description": event.Summary,
					"color":       color,
					"footer":      map[string]string{"text": fmt.Sprintf("OpenBadger · %s · %s", event.EventType, event.SiteID)},
					"timestamp":   event.CreatedAt.UTC().Format(time.RFC3339),
				},
			},
		}
		return postJSON(ctx, client, channel.Config.WebhookURL, channel.Config.SecretHeader, payload)

	case ChannelTypeTeams:
		themeColor := "2563EB"
		switch event.Severity {
		case correlation.EventSeverityCritical:
			themeColor = "DC2626"
		case correlation.EventSeverityWarning:
			themeColor = "D97706"
		}
		payload := map[string]any{
			"@type":      "MessageCard",
			"@context":   "http://schema.org/extensions",
			"themeColor": themeColor,
			"summary":    event.Title,
			"title":      fmt.Sprintf("[OpenBadger · %s] %s", strings.ToUpper(event.Severity), event.Title),
			"text":       event.Summary,
		}
		return postJSON(ctx, client, channel.Config.WebhookURL, channel.Config.SecretHeader, payload)

	case ChannelTypeEmail:
		return sendEmail(ctx, channel.Config, event)

	default:
		return fmt.Errorf("unsupported channel type %q", channel.ChannelType)
	}
}

func postJSON(ctx context.Context, client *http.Client, targetURL string, secretHeader string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(targetURL), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OpenBadger-Alerts/1.0")
	if strings.TrimSpace(secretHeader) != "" {
		req.Header.Set("X-OpenBadger-Secret", strings.TrimSpace(secretHeader))
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sendEmail(ctx context.Context, cfg ChannelConfig, event correlation.AssetEvent) error {
	host := strings.TrimSpace(cfg.SMTPHost)
	port := cfg.SMTPPort
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	var msg strings.Builder
	msg.WriteString("From: " + strings.TrimSpace(cfg.SMTPFrom) + "\r\n")
	msg.WriteString("To: " + strings.Join(cfg.SMTPTo, ", ") + "\r\n")
	msg.WriteString(fmt.Sprintf("Subject: [OpenBadger %s] %s\r\n", strings.ToUpper(event.Severity), event.Title))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(event.Title + "\r\n")
	if event.Summary != "" {
		msg.WriteString("\r\n" + event.Summary + "\r\n")
	}
	msg.WriteString(fmt.Sprintf("\r\nEvent Type: %s\r\nSeverity: %s\r\nSite: %s\r\nTime: %s\r\n",
		event.EventType, event.Severity, event.SiteID, event.CreatedAt.UTC().Format(time.RFC3339)))

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	if cfg.SMTPUseTLS && port == 465 {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host}}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dial smtp %s: %w", addr, err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	if !cfg.SMTPUseTLS || port != 465 {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host}); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}

	if strings.TrimSpace(cfg.SMTPUsername) != "" {
		auth := smtp.PlainAuth("", strings.TrimSpace(cfg.SMTPUsername), cfg.SMTPPassword, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(strings.TrimSpace(cfg.SMTPFrom)); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	for _, rcpt := range cfg.SMTPTo {
		if r := strings.TrimSpace(rcpt); r != "" {
			if err := client.Rcpt(r); err != nil {
				return fmt.Errorf("smtp rcpt %s: %w", r, err)
			}
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := wc.Write([]byte(msg.String())); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	_ = client.Quit()
	return nil
}
