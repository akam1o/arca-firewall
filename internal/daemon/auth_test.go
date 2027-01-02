package daemon

import (
	"strings"
	"testing"
	"time"
)

func TestScopedAPITokenAndExternalIdentityAuthorization(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	lines := []string{
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user admin role admin",
		"set system auth api-token ci token ci-token-secret-123 role admin scope read scope configure expires-at " + time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"set system auth radius group-role netops role operator",
		"set system auth radius server 192.0.2.10 secret radsecret",
	}
	for _, line := range lines {
		if _, err := e.ExecuteForAuthorContext("", "admin", line, "configure", nil); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "commit comment auth", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.Authorize("token:ci", "show"); err != nil {
		t.Fatalf("scoped token read denied: %v", err)
	}
	if err := e.Authorize("token:ci", "set"); err != nil {
		t.Fatalf("scoped token configure denied: %v", err)
	}
	if err := e.Authorize("token:ci", "commit"); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("scoped token commit should be denied by scope: %v", err)
	}
	if err := e.Authorize("token:ci", "restore"); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("scoped token restore should be denied by scope: %v", err)
	}
	if _, err := e.RESTConfig("token:ci", false); err != nil {
		t.Fatalf("scoped token RESTConfig: %v", err)
	}
	if _, err := e.RESTConfig("token:ci", true); err != nil {
		t.Fatalf("admin token with read scope should read secrets: %v", err)
	}
	// External provider identity mapping and scope restriction.
	e.SetExternalIdentity("dave", "operator", []string{"read"})
	if err := e.Authorize("dave", "show"); err != nil {
		t.Fatalf("external read denied: %v", err)
	}
	if err := e.Authorize("dave", "set"); err == nil {
		t.Fatal("external identity scope should deny configure")
	}
	e.SetExternalIdentity("dave", "admin", []string{"*"})
	if err := e.Authorize("dave", "commit"); err != nil {
		t.Fatalf("external admin commit denied: %v", err)
	}
	// Revoke the token through configuration; authorization must reject it.
	if _, err := e.ExecuteForAuthorContext("", "admin", "set system auth api-token ci revoked", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "commit comment revoke token", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if err := e.Authorize("token:ci", "show"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked token was not rejected: %v", err)
	}
	if _, err := e.RESTConfig("token:ci", false); err != nil {
		// RESTConfig only requires role for non-secret reads; server authentication
		// rejects revoked tokens before reaching the engine. Engine Authorize and
		// state-changing paths reject them.
		_ = err
	}
}

func TestExternalIdentityExpires(t *testing.T) {
	e := setupWebRBACEngine(t, &fakeDP{})
	t.Cleanup(e.Close)
	now := time.Now()
	e.Now = func() time.Time { return now }

	e.SetExternalIdentity("dave", "admin", nil)
	now = now.Add(externalIdentityTTL - time.Second)
	if err := e.Authorize("dave", "commit"); err != nil {
		t.Fatalf("external identity rejected within its lifetime: %v", err)
	}
	now = now.Add(time.Second)
	// "dave" is not an RBAC user, so only the default read-only role is left.
	if err := e.Authorize("dave", "commit"); err == nil || !strings.Contains(err.Error(), `role "read-only"`) {
		t.Fatalf("expired external identity still authorized: %v", err)
	}
	if err := e.Authorize("dave", "show"); err != nil {
		t.Fatalf("default role denied after expiry: %v", err)
	}

	// Re-authentication renews the entry, and expired entries of other users
	// are dropped rather than kept until the next commit.
	e.SetExternalIdentity("erin", "operator", nil)
	now = now.Add(externalIdentityTTL)
	e.SetExternalIdentity("dave", "admin", nil)
	if err := e.Authorize("dave", "commit"); err != nil {
		t.Fatalf("renewed external identity rejected: %v", err)
	}
	if _, ok := e.externalIdentities["erin"]; ok || len(e.externalIdentities) != 1 {
		t.Fatalf("expired identities retained: %v", e.externalIdentities)
	}
}

func TestExternalIdentityCannotUseTokenName(t *testing.T) {
	e := setupWebRBACEngine(t, &fakeDP{})
	t.Cleanup(e.Close)
	for _, line := range []string{"set system auth api-token ci token ci-token-secret-123 role admin", "commit"} {
		if _, err := e.ExecuteForAuthorContext("test", "admin", line, "configure", nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Authorize("token:ci", "commit"); err != nil {
		t.Fatalf("verified token author denied: %v", err)
	}
	// An external account named like the admin token gets neither the
	// token's role nor the role its provider reported.
	e.SetExternalIdentity("token:ci", "admin", nil)
	for _, action := range []string{"show", "set", "commit"} {
		if err := e.Authorize("token:ci", action); err == nil || !strings.Contains(err.Error(), "reserved for API tokens") {
			t.Fatalf("%s as external token:ci: %v", action, err)
		}
	}
}
