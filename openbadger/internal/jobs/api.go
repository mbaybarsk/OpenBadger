package jobs

import "encoding/json"

type DebugCreateRequest struct {
	SiteID     string          `json:"site_id"`
	Kind       string          `json:"kind,omitempty"`
	Capability string          `json:"capability"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

type DebugCreateResponse struct {
	Job Record `json:"job"`
}
