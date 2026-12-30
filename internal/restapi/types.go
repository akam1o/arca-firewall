package restapi

import "github.com/akam1o/arca-firewall/internal/config"

// ConfigResponse is returned by GET /api/v1/config.
type ConfigResponse struct {
	Hash     string         `json:"hash"`
	Revision int            `json:"revision"`
	Set      string         `json:"set,omitempty"`
	Config   *config.Config `json:"config,omitempty"`
}

// ValidateResult is returned by POST /api/v1/validate and dry-run updates.
type ValidateResult struct {
	Valid   bool   `json:"valid"`
	Changed bool   `json:"changed"`
	Diff    string `json:"diff,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ApplyResult is returned by PUT /api/v1/config.
type ApplyResult struct {
	Changed  bool   `json:"changed"`
	Hash     string `json:"hash"`
	Revision int    `json:"revision"`
	Message  string `json:"message,omitempty"`
	Diff     string `json:"diff,omitempty"`
}
