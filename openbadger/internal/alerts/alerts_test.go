package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
)

func TestSenderWebhookFormats(t *testing.T) {
	tests := []struct {
		name        string
		channelType string
		check       func(t *testing.T, payload map[string]any, headers http.Header)
	}{
		{
			name:        "webhook json",
			channelType: ChannelTypeWebhook,
			check: func(t *testing.T, payload map[string]any, headers http.Header) {
				if payload["source"] != "openbadger" {
					t.Errorf("source = %v, want openbadger", payload["source"])
				}
				if payload["event_type"] != correlation.EventTypeNewDevice {
					t.Errorf("event_type = %v, want new_device", payload["event_type"])
				}
				if headers.Get("X-OpenBadger-Secret") != "super-secret" {
					t.Errorf("secret header = %q, want super-secret", headers.Get("X-OpenBadger-Secret"))
				}
			},
		},
		{
			name:        "slack",
			channelType: ChannelTypeSlack,
			check: func(t *testing.T, payload map[string]any, _ http.Header) {
				text, _ := payload["text"].(string)
				if text == "" {
					t.Errorf("slack payload missing text: %+v", payload)
				}
			},
		},
		{
			name:        "discord",
			channelType: ChannelTypeDiscord,
			check: func(t *testing.T, payload map[string]any, _ http.Header) {
				embeds, ok := payload["embeds"].([]any)
				if !ok || len(embeds) != 1 {
					t.Errorf("discord embeds = %+v, want 1 embed", payload["embeds"])
				}
			},
		},
		{
			name:        "teams",
			channelType: ChannelTypeTeams,
			check: func(t *testing.T, payload map[string]any, _ http.Header) {
				if payload["@type"] != "MessageCard" {
					t.Errorf("teams @type = %v, want MessageCard", payload["@type"])
				}
			},
		},
	}

	sender := NewSender()
	evt := correlation.AssetEvent{
		ID:        "evt-1",
		SiteID:    "default",
		AssetID:   "asset-1",
		EventType: correlation.EventTypeNewDevice,
		Severity:  correlation.EventSeverityWarning,
		Title:     "New device discovered: printer-01",
		Summary:   "IP 192.168.1.50 · MAC aa:bb:cc:dd:ee:ff",
		CreatedAt: time.Now().UTC(),
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotPayload map[string]any
			var gotHeaders http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHeaders = r.Header.Clone()
				if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
					t.Errorf("decode body: %v", err)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			ch := DecryptedChannel{
				Channel: Channel{ID: "ch-1", Name: tc.name, ChannelType: tc.channelType, Enabled: true},
				Config:  ChannelConfig{WebhookURL: srv.URL, SecretHeader: "super-secret"},
			}
			if err := sender.Send(context.Background(), ch, evt); err != nil {
				t.Fatalf("Send() error = %v", err)
			}
			tc.check(t, gotPayload, gotHeaders)
		})
	}
}

func TestValidateChannelConfig(t *testing.T) {
	if err := ValidateChannelConfig(ChannelTypeWebhook, ChannelConfig{WebhookURL: "not-a-url"}); err == nil {
		t.Fatalf("expected error for invalid webhook URL")
	}
	if err := ValidateChannelConfig(ChannelTypeEmail, ChannelConfig{SMTPHost: "smtp.example.com"}); err == nil {
		t.Fatalf("expected error for missing email from/to")
	}
	if err := ValidateChannelConfig(ChannelTypeEmail, ChannelConfig{
		SMTPHost: "smtp.example.com",
		SMTPFrom: "alerts@example.com",
		SMTPTo:   []string{"ops@example.com"},
	}); err != nil {
		t.Fatalf("unexpected error for valid email config: %v", err)
	}
}
