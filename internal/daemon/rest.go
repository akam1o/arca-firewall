package daemon

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/restapi"
)

// rbacRequiredLocked rejects changes made through a remote API while RBAC is
// disabled, so that an authenticated account never writes without a role.
func (e *Engine) rbacRequiredLocked(api string) error {
	cfg := e.activeConfigLocked()
	if cfg.RBAC == nil || !cfg.RBAC.Enabled {
		return fmt.Errorf("%s configuration changes require RBAC to be enabled", api)
	}
	return nil
}

func (e *Engine) restRBACRequiredLocked() error {
	return e.rbacRequiredLocked("REST")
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
	if err := e.denyLogicalSystemUserLocked(author); err != nil {
		e.appendAuditLocked(author, "show", "error", err.Error())
		return restapi.ConfigResponse{}, err
	}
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
		res.Diff = config.Diff(e.Committed, cfg)
	}
	if err := e.validateCommitLocked(cfg); err != nil {
		res.Valid = false
		res.Error = err.Error()
		e.appendAuditLocked(author, "validate", "error", "REST validate: "+err.Error())
		return res, nil
	}
	res.Valid = true
	e.appendAuditLocked(author, "validate", "ok", "REST validate")
	return res, nil
}

// Direct writes replace both datastores. They never own a candidate session.
// Hold e.mu through the check, mutation and apply.
func (e *Engine) checkDirectWriteLocked(author string) error {
	err := e.checkPendingDirectLocked()
	if err == nil {
		switch {
		case e.lockOwner != "":
			err = fmt.Errorf("configuration conflict: configuration is locked by %s", e.lockOwner)
		case !sameConfig(e.Committed, e.Candidate):
			err = fmt.Errorf("configuration conflict: uncommitted candidate changes")
		}
	}
	if err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
	}
	return err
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
	if err := e.validateCommitLocked(cfg); err != nil {
		msg := fmt.Sprintf("configuration check failed: %v", err)
		e.appendAuditLocked(author, "commit", "error", "REST apply: "+msg)
		return restapi.ApplyResult{}, fmt.Errorf("%s", msg)
	}
	if err := e.checkDirectWriteLocked(author); err != nil {
		return restapi.ApplyResult{}, err
	}
	if sameConfig(e.Committed, cfg) {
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
	diff := config.Diff(e.Committed, cfg)
	previousActive := e.activeConfigLocked()
	e.resolveConfigDNS(&cfg, previousActive.DNSResolved)
	if err := e.applyWithRestore(cfg, previousActive); err != nil {
		e.appendAuditLocked(author, "commit", "error", "REST apply: "+err.Error())
		return restapi.ApplyResult{}, err
	}
	e.Committed = cfg.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = cfg.Clone()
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

// RESTZoneGet returns whether a zone exists and the current config hash.
func (e *Engine) RESTZoneGet(author, name string) (bool, string, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.denyLogicalSystemUserLocked(author); err != nil {
		return false, "", 0, err
	}
	exists := false
	for _, z := range e.Committed.Zones {
		if z == name {
			exists = true
			break
		}
	}
	return exists, candidateHashLocked(e.Committed), e.currentRevisionLocked(), nil
}

// RESTPolicyGet returns a policy by key and the current config hash.
func (e *Engine) RESTPolicyGet(author, from, to, name string) (*config.Policy, bool, string, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.denyLogicalSystemUserLocked(author); err != nil {
		return nil, false, "", 0, err
	}
	key := from + "/" + to + "/" + name
	for _, p := range e.Committed.Policies {
		if p.Key() == key {
			cp := p
			return &cp, true, candidateHashLocked(e.Committed), e.currentRevisionLocked(), nil
		}
	}
	return nil, false, candidateHashLocked(e.Committed), e.currentRevisionLocked(), nil
}

// RESTPartialApply applies a validated mutation to the committed configuration
// atomically. expectedHash enables optimistic concurrency conflict rejection;
// identical resulting configuration is an idempotent no-op.
func (e *Engine) RESTPartialApply(author, expectedHash string, mutate func(*config.Config) error, comment string) (restapi.ApplyResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.restRBACRequiredLocked(); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return restapi.ApplyResult{}, err
	}
	if err := e.authorizeLocked(author, "commit"); err != nil {
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return restapi.ApplyResult{}, err
	}
	if err := e.checkDirectWriteLocked(author); err != nil {
		return restapi.ApplyResult{}, err
	}
	currentHash := candidateHashLocked(e.Committed)
	if expectedHash != "" && expectedHash != currentHash {
		err := fmt.Errorf("configuration conflict: expected hash %s, current hash %s", expectedHash, currentHash)
		e.appendAuditLocked(author, "commit", "error", err.Error())
		return restapi.ApplyResult{}, err
	}
	next := e.Committed.Clone()
	if mutate != nil {
		if err := mutate(&next); err != nil {
			e.appendAuditLocked(author, "commit", "error", "REST partial apply: "+err.Error())
			return restapi.ApplyResult{}, err
		}
	}
	next.EnsureDefaults()
	next.Normalize()
	if err := e.validateCommitLocked(next); err != nil {
		msg := fmt.Sprintf("configuration check failed: %v", err)
		e.appendAuditLocked(author, "commit", "error", "REST partial apply: "+msg)
		return restapi.ApplyResult{}, fmt.Errorf("%s", msg)
	}
	if sameConfig(e.Committed, next) {
		e.appendAuditLocked(author, "commit", "ok", "REST partial apply no changes")
		if err := e.persistLocked(); err != nil {
			e.Logger.Printf("persist REST audit: %v", err)
		}
		return restapi.ApplyResult{
			Changed: false, Hash: currentHash, Revision: e.currentRevisionLocked(),
			Message: "no changes",
		}, nil
	}
	diff := config.Diff(e.Committed, next)
	previousActive := e.activeConfigLocked()
	e.resolveConfigDNS(&next, previousActive.DNSResolved)
	if err := e.applyWithRestore(next, previousActive); err != nil {
		e.appendAuditLocked(author, "commit", "error", "REST partial apply: "+err.Error())
		return restapi.ApplyResult{}, err
	}
	e.Committed = next.Clone()
	e.externalIdentities = map[string]externalIdentity{}
	e.Candidate = next.Clone()
	e.lastDynamicSig = dynamicSignature(e.activeConfigLocked(), e.now())
	e.configureTelemetryLocked()
	e.syncRuntimeLocked()
	if strings.TrimSpace(comment) == "" {
		comment = "REST API apply"
	}
	e.appendRevisionLocked(author, comment)
	if err := e.persistLocked(); err != nil {
		e.appendAuditLocked(author, "commit", "error", "REST partial apply persist: "+err.Error())
		return restapi.ApplyResult{}, err
	}
	hash := candidateHashLocked(e.Committed)
	e.appendAuditLocked(author, "commit", "ok", "REST partial apply: "+comment)
	return restapi.ApplyResult{
		Changed: true, Hash: hash, Revision: e.currentRevisionLocked(),
		Message: "configuration applied", Diff: diff,
	}, nil
}
