package daemon

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// requestCommandLocked implements operational `request ...` commands.
func (e *Engine) requestCommandLocked(tokens []string) (string, error) {
	if len(tokens) < 5 {
		return "", fmt.Errorf("usage: request system configuration rescue save")
	}
	system, err := resolveToken(tokens[1], "system")
	if err != nil {
		return "", fmt.Errorf("usage: request system configuration rescue save")
	}
	configuration, err := resolveToken(tokens[2], "configuration")
	if err != nil {
		return "", fmt.Errorf("usage: request system configuration rescue save")
	}
	rescue, err := resolveToken(tokens[3], "rescue")
	if err != nil {
		return "", fmt.Errorf("usage: request system configuration rescue save")
	}
	action, err := resolveToken(tokens[4], "save")
	if err != nil {
		return "", fmt.Errorf("usage: request system configuration rescue save")
	}
	if system != "system" || configuration != "configuration" || rescue != "rescue" || action != "save" || len(tokens) != 5 {
		return "", fmt.Errorf("usage: request system configuration rescue save")
	}
	return e.saveRescueLocked()
}

func (e *Engine) saveRescueLocked() (string, error) {
	if strings.TrimSpace(e.RescuePath) == "" {
		return "", fmt.Errorf("rescue configuration path is not configured")
	}
	content, err := e.backupLocked()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(e.RescuePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("create rescue directory: %w", err)
	}
	tmp := e.RescuePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		return "", fmt.Errorf("write rescue configuration: %w", err)
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("chmod rescue configuration: %w", err)
	}
	if err := os.Rename(tmp, e.RescuePath); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("install rescue configuration: %w", err)
	}
	e.Logger.Printf("rescue configuration saved to %s", e.RescuePath)
	return fmt.Sprintf("rescue configuration saved to %s", e.RescuePath), nil
}

func (e *Engine) rescueRollbackLocked() (string, error) {
	if strings.TrimSpace(e.RescuePath) == "" {
		return "", fmt.Errorf("rescue configuration path is not configured")
	}
	data, err := os.ReadFile(e.RescuePath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("rescue configuration not found: %s", e.RescuePath)
		}
		return "", fmt.Errorf("read rescue configuration: %w", err)
	}
	var bundle backupBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return "", fmt.Errorf("parse rescue configuration: %w", err)
	}
	if bundle.Format != backupFormat {
		return "", fmt.Errorf("unsupported rescue format %q", bundle.Format)
	}
	if bundle.Version != backupVersion {
		return "", fmt.Errorf("unsupported rescue version %d", bundle.Version)
	}
	cfg := bundle.Config
	cfg.EnsureDefaults()
	cfg.Normalize()
	encoded, err := cfg.Marshal()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	if fmt.Sprintf("%x", sum) != bundle.Checksum {
		return "", fmt.Errorf("rescue configuration checksum mismatch")
	}
	if err := cfg.Validate(); err != nil {
		return "", fmt.Errorf("rescue configuration invalid: %w", err)
	}
	e.resolveConfigDNS(&cfg, e.Committed.DNSResolved)
	e.Candidate = cfg.Clone()
	return "candidate loaded from rescue configuration", nil
}
