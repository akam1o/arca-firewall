package daemon

import (
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// GNMIConfig returns the committed configuration for gNMI Get.
func (e *Engine) GNMIConfig(author string) (config.Config, string, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.authorizeLocked(author, "show"); err != nil {
		return config.Config{}, "", 0, err
	}
	return e.Committed.RedactedClone(), candidateHashLocked(e.Committed), e.currentRevisionLocked(), nil
}

// GNMIApply atomically applies a gNMI mutation to the committed configuration.
func (e *Engine) GNMIApply(author string, mutate func(*config.Config) error, comment string) (bool, string, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.rbacRequiredLocked("gNMI"); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return false, "", 0, err
	}
	if err := e.authorizeLocked(author, "commit"); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return false, "", 0, err
	}
	if err := e.checkDirectWriteLocked(author); err != nil {
		return false, "", 0, err
	}
	next := e.Committed.Clone()
	if mutate != nil {
		if err := mutate(&next); err != nil {
			e.appendAuditLocked(author, "commit", "error", "gNMI set: "+err.Error())
			return false, "", 0, err
		}
	}
	next.EnsureDefaults()
	next.Normalize()
	if err := e.validateCommitLocked(next); err != nil {
		msg := fmt.Sprintf("configuration check failed: %v", err)
		e.appendAuditLocked(author, "commit", "error", "gNMI set: "+msg)
		return false, "", 0, fmt.Errorf("%s", msg)
	}
	currentHash := candidateHashLocked(e.Committed)
	if sameConfig(e.Committed, next) {
		e.appendAuditLocked(author, "commit", "ok", "gNMI set no changes")
		if err := e.persistLocked(); err != nil {
			e.Logger.Printf("persist gNMI audit: %v", err)
		}
		return false, currentHash, e.currentRevisionLocked(), nil
	}
	previousActive := e.activeConfigLocked()
	e.resolveConfigDNS(&next, previousActive.DNSResolved)
	if err := e.applyWithRestore(next, previousActive); err != nil {
		e.appendAuditLocked(author, "commit", "error", "gNMI set: "+err.Error())
		return false, "", 0, err
	}
	e.Committed = next.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = next.Clone()
	e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
	e.configureTelemetryLocked()
	e.syncRuntimeLocked()
	if strings.TrimSpace(comment) == "" {
		comment = "gNMI set"
	}
	e.appendRevisionLocked(author, comment)
	if err := e.persistLocked(); err != nil {
		e.appendAuditLocked(author, "commit", "error", "gNMI set persist: "+err.Error())
		return false, "", 0, err
	}
	hash := candidateHashLocked(e.Committed)
	e.appendAuditLocked(author, "commit", "ok", "gNMI set: "+comment)
	return true, hash, e.currentRevisionLocked(), nil
}
