package daemon

import (
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func setupRescueEngine(t *testing.T) (*Engine, *fakeDP) {
	t.Helper()
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	lines := []string{
		"set zone trust", "set zone untrust",
		"set interface eth1 zone trust", "set interface eth2 zone untrust",
		"set policy trust untrust allow-web match protocol tcp destination-port 443 then permit",
		"set ipsec profile site_b zone untrust interface eth2 local-address 198.51.100.1 remote-address 203.0.113.2 local-subnet 10.1.0.0/24 remote-subnet 10.2.0.0/24 pre-shared-key profile-psk-123 initiator",
		"set security wireguard interface wg0 listen-port 51820 private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= source-address 198.51.100.1 address 10.8.0.0/24 zone trust",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 192.0.2.1",
		"set routing bgp neighbor 203.0.113.2 remote-as 65002 password bgp-secret-123",
		"set system auth radius server 192.0.2.10 secret rad-secret-123",
		"set system auth oidc provider corp issuer https://idp.example.com client-id fw client-secret oidc-secret-123 jwks-url https://idp.example.com/jwks",
		"set system auth api-token ci token api-token-secret-123 role admin",
		"set system snmp v3 user monitor auth-protocol SHA auth-password snmp-auth-123 priv-protocol AES priv-password snmp-priv-123 security-level authPriv",
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user admin role admin",
		"set system rbac user op role operator",
		"set system rbac user viewer role read-only",
	}
	for _, line := range lines {
		if _, err := e.ExecuteForAuthorContext("setup", "admin", line, "configure", nil); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("setup", "admin", "commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("setup", "admin", "exit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	return e, dp
}

func TestRescueSaveAuthorizationRollbackAndRestoreManagement(t *testing.T) {
	e, dp := setupRescueEngine(t)
	if e.RescuePath == "" || !strings.HasSuffix(e.RescuePath, "rescue.json") {
		t.Fatalf("unexpected rescue path %q", e.RescuePath)
	}
	// Viewer and operator cannot save rescue (admin-only).
	for _, author := range []string{"viewer", "op"} {
		if _, err := e.ExecuteForAuthorContext("", author, "request system configuration rescue save", "operational", nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("%s rescue save should be denied: %v", author, err)
		}
	}
	if _, err := os.Stat(e.RescuePath); !os.IsNotExist(err) {
		t.Fatalf("rescue file should not exist after denied save: %v", err)
	}
	out, err := e.ExecuteForAuthorContext("", "admin", "request system configuration rescue save", "operational", nil)
	if err != nil || !strings.Contains(out, "rescue configuration saved") {
		t.Fatalf("rescue save failed: %q %v", out, err)
	}
	st, err := os.Stat(e.RescuePath)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("rescue file mode: %v err=%v", st, err)
	}
	// Break management/configuration by changing hostname and removing policy, commit.
	for _, line := range []string{
		"set system hostname broken",
		"delete security policies from-zone trust to-zone untrust policy allow-web",
	} {
		if _, err := e.ExecuteForAuthorContext("mod", "admin", line, "configure", nil); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if _, err := e.ExecuteForAuthorContext("mod", "admin", "commit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("mod", "admin", "exit", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if e.Committed.Hostname != "broken" || len(e.Committed.Policies) != 0 {
		t.Fatalf("broken config not committed: hostname=%q policies=%d", e.Committed.Hostname, len(e.Committed.Policies))
	}
	// Shared lock: another owner blocks rollback rescue.
	if _, err := e.ExecuteForAuthorContext("other", "admin", "configure", "configure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("op-1", "op", "rollback rescue", "configure", nil); err == nil || !strings.Contains(err.Error(), "locked by") {
		t.Fatalf("rollback rescue should honor shared lock: %v", err)
	}
	_, _ = e.ExecuteForAuthorContext("other", "admin", "exit", "configure", nil)
	// Operator stages rescue into candidate; committed stays broken until admin commit.
	if _, err := e.ExecuteForAuthorContext("op-1", "op", "configure", "configure", nil); err != nil {
		t.Fatal(err)
	}
	out, err = e.ExecuteForAuthorContext("op-1", "op", "rollback rescue", "configure", nil)
	if err != nil || !strings.Contains(out, "candidate loaded from rescue") {
		t.Fatalf("rollback rescue failed: %q %v", out, err)
	}
	if e.Committed.Hostname != "broken" {
		t.Fatal("rollback rescue must only stage candidate")
	}
	if e.Candidate.Hostname == "broken" || len(e.Candidate.Policies) != 1 {
		t.Fatalf("candidate not restored from rescue: %+v", e.Candidate)
	}
	// Staged rescue is visible in compare and redacted.
	cmp, err := e.ExecuteForAuthorContext("op-1", "op", "show | compare", "configure", nil)
	if err != nil || !strings.Contains(cmp, "broken") {
		t.Fatalf("compare after rescue: %q %v", cmp, err)
	}
	if strings.Contains(cmp, "profile-psk-123") {
		t.Fatalf("compare leaked rescue secret:\n%s", cmp)
	}
	// Operator cannot commit rescue; admin can commit using same lock owner.
	if _, err := e.ExecuteForAuthorContext("op-1", "op", "commit", "configure", nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("operator commit should be denied: %v", err)
	}
	if _, err := e.ExecuteForAuthorContext("op-1", "admin", "commit", "configure", nil); err != nil {
		t.Fatalf("admin commit rescue failed: %v", err)
	}
	if e.Committed.Hostname == "broken" || len(e.Committed.Policies) != 1 || dp.applied.Hostname == "broken" {
		t.Fatalf("rescue commit did not restore management config: committed=%+v applied=%+v", e.Committed.Hostname, dp.applied.Hostname)
	}
	_, _ = e.ExecuteForAuthorContext("op-1", "admin", "exit", "configure", nil)
}

func TestRescueRollbackErrorsAndMissingFile(t *testing.T) {
	e, _ := setupRescueEngine(t)
	if _, err := e.ExecuteForAuthorContext("", "admin", "rollback rescue", "configure", nil); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing rescue should fail: %v", err)
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "request system configuration rescue save", "operational", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(e.RescuePath)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt checksum.
	bad := strings.Replace(string(data), `"checksum": "`, `"checksum": "00`, 1)
	if err := os.WriteFile(e.RescuePath, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	before := e.Candidate.Clone()
	if _, err := e.ExecuteForAuthorContext("", "admin", "rollback rescue", "configure", nil); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("corrupt rescue should fail: %v", err)
	}
	if e.Candidate.Hostname != before.Hostname {
		t.Fatal("corrupt rescue changed candidate")
	}
	// Unsupported format/version and invalid config.
	if err := os.WriteFile(e.RescuePath, []byte(`{"format":"bogus","version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "rollback rescue", "configure", nil); err == nil || !strings.Contains(err.Error(), "unsupported rescue format") {
		t.Fatalf("bad rescue format should fail: %v", err)
	}
	if err := os.WriteFile(e.RescuePath, []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecuteForAuthorContext("", "admin", "rollback rescue", "configure", nil); err == nil || !strings.Contains(err.Error(), "parse rescue") {
		t.Fatalf("bad rescue JSON should fail: %v", err)
	}
}

func TestSecretRedactionAcrossCLIAndAPIs(t *testing.T) {
	e, _ := setupRescueEngine(t)
	secrets := []string{
		"profile-psk-123", "bgp-secret-123", "rad-secret-123", "oidc-secret-123",
		"api-token-secret-123", "snmp-auth-123", "snmp-priv-123",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	outputs := map[string]string{}
	for name, cmd := range map[string]string{
		"human":        "show configuration",
		"display-set":  "show configuration | display set",
		"display-json": "show configuration | display json",
		"display-xml":  "show configuration | display xml",
	} {
		out, err := e.ExecuteForAuthorContext("", "viewer", cmd, "operational", nil)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		outputs[name] = out
	}
	for name, out := range outputs {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q:\n%s", name, secret, out)
			}
		}
	}
	if !strings.Contains(outputs["display-set"], "pre-shared-key ********") {
		t.Errorf("display-set did not show redacted PSK:\n%s", outputs["display-set"])
	}
	// Structured compare after candidate change is redacted too.
	if _, err := e.ExecuteForAuthorContext("mod", "admin", "set system hostname new-name", "configure", nil); err != nil {
		t.Fatal(err)
	}
	cmp, err := e.ExecuteForAuthorContext("mod", "admin", "show | compare", "configure", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(cmp, secret) {
			t.Errorf("compare leaked %q:\n%s", secret, cmp)
		}
	}
	// gNMI config read returns redacted clone.
	cfg, _, _, err := e.GNMIConfig("viewer")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := cfg.Marshal()
	for _, secret := range secrets {
		if strings.Contains(string(data), secret) {
			t.Errorf("GNMIConfig leaked %q", secret)
		}
	}
	// Backup requires admin (it contains secrets for restore).
	if err := e.Authorize("viewer", "backup"); err == nil {
		t.Fatal("viewer backup should be denied")
	}
	if err := e.Authorize("op", "backup"); err == nil {
		t.Fatal("operator backup should be denied")
	}
	if err := e.Authorize("admin", "backup"); err != nil {
		t.Fatalf("admin backup should be allowed: %v", err)
	}
	// REST/Web redaction already covered; ensure dataplane sessions still typed.
	_ = dataplane.Session{}
}
