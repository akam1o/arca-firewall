package daemon

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/restapi"
)

func (e *Engine) restRBACRequiredLocked() error {
	cfg := e.activeConfigLocked()
	if cfg.RBAC == nil || !cfg.RBAC.Enabled {
		return fmt.Errorf("REST configuration changes require RBAC to be enabled")
	}
	return nil
}

func sameConfig(a, b config.Config) bool {
	am, err1 := a.Marshal()
	bm, err2 := b.Marshal()
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(am, bm)
}

func (e *Engine) currentRevisionLocked() int {
	if len(e.Revisions) == 0 {
		return 0
	}
	return e.Revisions[len(e.Revisions)-1].Index
}

// RESTConfig returns the committed configuration for the REST API. Secrets are
// returned only when includeSecrets is requested by an RBAC-enabled admin.
func (e *Engine) RESTConfig(author string, includeSecrets bool) (restapi.ConfigResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	role, rbacEnabled := e.roleForAuthorLocked(author)
	if includeSecrets && !(rbacEnabled && config.RoleRank(role) >= config.RoleRank("admin")) {
		err := fmt.Errorf("permission denied: include_secrets requires admin role with RBAC enabled")
		e.appendAuditLocked(author, "show", "error", err.Error())
		return restapi.ConfigResponse{}, err
	}
	resp := restapi.ConfigResponse{
		Hash:     candidateHashLocked(e.Committed),
		Revision: e.currentRevisionLocked(),
		Set:      redactSecrets(e.Committed.RenderSet()),
	}
	if includeSecrets {
		cp := e.Committed.Clone()
		resp.Config = &cp
		resp.Set = e.Committed.RenderSet()
	}
	return resp, nil
}

// RESTValidate validates a proposed full configuration without modifying the
// candidate, committed configuration or pending deadline.
func (e *Engine) RESTValidate(author string, cfg config.Config) (restapi.ValidateResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg.EnsureDefaults()
	cfg.Normalize()
	if err := e.restRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "validate", "error", err.Error())
		return restapi.ValidateResult{}, err
	}
	if err := e.authorizeLocked(author, "validate"); err != nil {
		e.appendAuditLocked(author, "validate", "error", err.Error())
		return restapi.ValidateResult{}, err
	}
	changed := !sameConfig(e.Committed, cfg)
	res := restapi.ValidateResult{Changed: changed}
	if changed {
		res.Diff = redactSecrets(config.Diff(e.Committed, cfg))
	}
	if err := cfg.Validate(); err != nil {
		res.Valid = false
		res.Error = err.Error()
		e.appendAuditLocked(author, "validate", "error", "REST validate: "+err.Error())
		return res, nil
	}
	res.Valid = true
	e.appendAuditLocked(author, "validate", "ok", "REST validate")
	return res, nil
}

// RESTApply idempotently applies a full configuration for the REST API. If the
// configuration is identical to the committed one (and no pending commit is
// active), no data-plane apply or revision is produced. Invalid configuration
// is rejected before touching the candidate, committed configuration, pending
// deadline or data plane.
func (e *Engine) RESTApply(author string, cfg config.Config, comment string) (restapi.ApplyResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg.EnsureDefaults()
	cfg.Normalize()
	if err := e.restRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return restapi.ApplyResult{}, err
	}
	if err := e.authorizeLocked(author, "commit"); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return restapi.ApplyResult{}, err
	}
	if err := cfg.Validate(); err != nil {
		msg := fmt.Sprintf("configuration check failed: %v", err)
		e.appendAuditLocked(author, "commit", "error", "REST apply: "+msg)
		return restapi.ApplyResult{}, fmt.Errorf("%s", msg)
	}
	if sameConfig(e.Committed, cfg) && e.Pending == nil {
		hash := candidateHashLocked(cfg)
		e.appendAuditLocked(author, "commit", "ok", "REST apply no changes")
		if err := e.persistLocked(); err != nil {
			e.Logger.Printf("persist REST audit: %v", err)
		}
		return restapi.ApplyResult{
			Changed: false, Hash: hash, Revision: e.currentRevisionLocked(),
			Message: "no changes",
		}, nil
	}
	diff := redactSecrets(config.Diff(e.Committed, cfg))
	previousActive := e.activeConfigLocked()
	if err := e.applyWithRestore(cfg, previousActive); err != nil {
		e.appendAuditLocked(author, "commit", "error", "REST apply: "+err.Error())
		return restapi.ApplyResult{}, err
	}
	e.Committed = cfg.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = cfg.Clone()
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.Pending = nil
	e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
	e.configureTelemetryLocked()
	e.syncRuntimeLocked()
	if strings.TrimSpace(comment) == "" {
		comment = "REST API apply"
	}
	e.appendRevisionLocked(author, comment)
	if err := e.persistLocked(); err != nil {
		e.appendAuditLocked(author, "commit", "error", "REST apply persist: "+err.Error())
		return restapi.ApplyResult{}, err
	}
	hash := candidateHashLocked(e.Committed)
	e.appendAuditLocked(author, "commit", "ok", "REST apply: "+comment)
	return restapi.ApplyResult{
		Changed: true, Hash: hash, Revision: e.currentRevisionLocked(),
		Message: "configuration applied", Diff: diff,
	}, nil
}
