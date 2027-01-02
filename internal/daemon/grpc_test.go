package daemon

import (
	"context"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	gnmisrv "github.com/akam1o/arca-firewall/internal/gnmi"
	"github.com/akam1o/arca-firewall/internal/grpcapi"
	"github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

var apiTestTokens = map[string]string{
	"viewer":   "api-viewer-token-1",
	"operator": "api-operator-token-1",
	"admin":    "api-admin-token-1",
}

var apiTestTokenCommands = []string{
	"set system auth api-token viewer token api-viewer-token-1 role read-only",
	"set system auth api-token operator token api-operator-token-1 role operator",
	"set system auth api-token admin token api-admin-token-1 role admin",
}

// apiClients talks to real gRPC and gNMI servers bound to an engine over
// loopback, the way the daemon wires them.
type apiClients struct {
	t    *testing.T
	grpc *grpc.ClientConn
	gnmi gnmi.GNMIClient
}

func startAPIServers(t *testing.T, e *Engine) *apiClients {
	t.Helper()
	logger := log.New(io.Discard, "", 0)
	gr := grpcapi.NewServer("127.0.0.1:0", e, logger)
	gr.SetAuthService(e.AuthService())
	gn := gnmisrv.NewServer("127.0.0.1:0", e, logger)
	gn.SetAuthService(e.AuthService())
	mustMgmt(t, gr.Start())
	t.Cleanup(func() { _ = gr.Close() })
	mustMgmt(t, gn.Start())
	t.Cleanup(func() { _ = gn.Close() })
	dial := func(addr string) *grpc.ClientConn {
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		mustMgmt(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	return &apiClients{t: t, grpc: dial(gr.Addr()), gnmi: gnmi.NewGNMIClient(dial(gn.Addr()))}
}

// ctx carries the token of the named test identity. Each request also claims
// to be "admin" through the fields the APIs once trusted.
func (c *apiClients) ctx(token string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	return metadata.AppendToOutgoingContext(ctx, "x-arca-user", "admin"), cancel
}

func (c *apiClients) execute(token, line, content string) (ok bool, output, errText string, err error) {
	c.t.Helper()
	req, rerr := structpb.NewStruct(map[string]any{"user": "admin", "line": line, "mode": "configure", "content": content})
	mustMgmt(c.t, rerr)
	ctx, cancel := c.ctx(token)
	defer cancel()
	var res structpb.Struct
	if err := c.grpc.Invoke(ctx, "/arca.firewall.v1.Firewall/Execute", req, &res); err != nil {
		return false, "", "", err
	}
	return res.Fields["ok"].GetBoolValue(), res.Fields["output"].GetStringValue(), res.Fields["error"].GetStringValue(), nil
}

func (c *apiClients) setZone(token, zone string) error {
	ctx, cancel := c.ctx(token)
	defer cancel()
	_, err := c.gnmi.Set(ctx, &gnmi.SetRequest{Update: []*gnmi.Update{{
		Path: &gnmi.Path{Element: []string{"zones", zone}},
		Val:  &gnmi.TypedValue{Value: &gnmi.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{}`)}},
	}}})
	return err
}

func (c *apiClients) getConfig(token string) (string, error) {
	ctx, cancel := c.ctx(token)
	defer cancel()
	got, err := c.gnmi.Get(ctx, &gnmi.GetRequest{})
	if err != nil {
		return "", err
	}
	return string(got.Notification[0].Update[0].Val.GetJsonIetfVal()), nil
}

func hasZone(zones []string, name string) bool {
	for _, z := range zones {
		if z == name {
			return true
		}
	}
	return false
}

func lastAudit(e *Engine) AuditEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.AuditLog) == 0 {
		return AuditEntry{}
	}
	return e.AuditLog[len(e.AuditLog)-1]
}

func TestGRPCAndGNMIEnforceTokenRole(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	t.Cleanup(e.Close)
	for _, line := range append(append([]string(nil), apiTestTokenCommands...), "commit") {
		_, err := e.ExecuteForAuthorContext("test", "admin", line, "configure", nil)
		mustMgmt(t, err)
	}
	c := startAPIServers(t, e)
	viewer, operator, admin := apiTestTokens["viewer"], apiTestTokens["operator"], apiTestTokens["admin"]
	applyCalls := dp.applyCalls

	// Read-only token: reads work, every change is refused although the
	// request names the RBAC user "admin".
	ok, out, _, err := c.execute(viewer, "show configuration | display set", "")
	if err != nil || !ok || !strings.Contains(out, "allow-web") {
		t.Fatalf("viewer show: ok=%v err=%v out=%q", ok, err, out)
	}
	for _, line := range []string{"set zone viewer-zone", "delete zone trust", "commit", "rollback 1", "load override"} {
		ok, _, errText, err := c.execute(viewer, line, "set zone viewer-zone")
		if err != nil || ok || !strings.Contains(errText, "permission denied") {
			t.Fatalf("viewer %q: ok=%v err=%v error=%q", line, ok, err, errText)
		}
		if got := lastAudit(e); got.Author != "token:viewer" || got.Outcome != "error" {
			t.Fatalf("viewer %q audited as %+v", line, got)
		}
	}
	if err := c.setZone(viewer, "viewer-zone"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer gNMI Set: %v", err)
	}
	if text, err := c.getConfig(viewer); err != nil || !strings.Contains(text, "allow-web") {
		t.Fatalf("viewer gNMI Get: %v %q", err, text)
	}
	if hasZone(e.Candidate.Zones, "viewer-zone") || hasZone(e.Committed.Zones, "viewer-zone") || !hasZone(e.Candidate.Zones, "trust") || dp.applyCalls != applyCalls {
		t.Fatalf("read-only token changed configuration: candidate=%v committed=%v", e.Candidate.Zones, e.Committed.Zones)
	}

	// Operator token: may edit the candidate, may not commit.
	if ok, _, errText, err := c.execute(operator, "set zone operator-zone", ""); err != nil || !ok {
		t.Fatalf("operator set: ok=%v err=%v error=%q", ok, err, errText)
	}
	if ok, _, errText, err := c.execute(operator, "commit", ""); err != nil || ok || !strings.Contains(errText, "permission denied") {
		t.Fatalf("operator commit: ok=%v err=%v error=%q", ok, err, errText)
	}
	if err := c.setZone(operator, "operator-gnmi-zone"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator gNMI Set: %v", err)
	}
	if hasZone(e.Committed.Zones, "operator-zone") || hasZone(e.Committed.Zones, "operator-gnmi-zone") || dp.applyCalls != applyCalls {
		t.Fatalf("operator token committed: %v", e.Committed.Zones)
	}

	// Admin token: commit and gNMI Set reach the dataplane.
	if ok, _, errText, err := c.execute(admin, "commit", ""); err != nil || !ok {
		t.Fatalf("admin commit: ok=%v err=%v error=%q", ok, err, errText)
	}
	if !hasZone(e.Committed.Zones, "operator-zone") || !hasZone(dp.applied.Zones, "operator-zone") || dp.applyCalls != applyCalls+1 {
		t.Fatalf("admin commit not applied: committed=%v applied=%v", e.Committed.Zones, dp.applied.Zones)
	}
	if got := e.Revisions[len(e.Revisions)-1].Author; got != "token:admin" {
		t.Fatalf("commit recorded for %q", got)
	}
	if err := c.setZone(admin, "admin-gnmi-zone"); err != nil {
		t.Fatalf("admin gNMI Set: %v", err)
	}
	if !hasZone(e.Committed.Zones, "admin-gnmi-zone") || !hasZone(dp.applied.Zones, "admin-gnmi-zone") || dp.applyCalls != applyCalls+2 {
		t.Fatalf("admin gNMI Set not applied: committed=%v", e.Committed.Zones)
	}
	if got := e.Revisions[len(e.Revisions)-1].Author; got != "token:admin" {
		t.Fatalf("gNMI Set recorded for %q", got)
	}

	// No credentials, an unknown token, and a token name are not identities.
	for _, token := range []string{"", "api-admin-token-2", "admin", "token:admin"} {
		if _, _, _, err := c.execute(token, "commit", ""); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("gRPC with token %q: %v", token, err)
		}
		if err := c.setZone(token, "anonymous-zone"); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("gNMI Set with token %q: %v", token, err)
		}
		if _, err := c.getConfig(token); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("gNMI Get with token %q: %v", token, err)
		}
	}
	if hasZone(e.Committed.Zones, "anonymous-zone") || dp.applyCalls != applyCalls+2 {
		t.Fatal("unauthenticated request changed configuration")
	}

	// A token revoked by a commit stops working on the next request.
	for _, line := range []string{"set system auth api-token admin revoked", "commit"} {
		_, err := e.ExecuteForAuthorContext("test", "admin", line, "configure", nil)
		mustMgmt(t, err)
	}
	if _, _, _, err := c.execute(admin, "show configuration", ""); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked token over gRPC: %v", err)
	}
	if _, err := c.getConfig(admin); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked token over gNMI: %v", err)
	}
}

func TestGRPCAndGNMIWritesRequireRBAC(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	t.Cleanup(e.Close)
	setBasic(t, e)
	for _, line := range append(append([]string(nil), apiTestTokenCommands...), "commit") {
		_, err := e.Execute(line, "configure")
		mustMgmt(t, err)
	}
	c := startAPIServers(t, e)
	admin := apiTestTokens["admin"]
	backup, err := e.Backup()
	mustMgmt(t, err)
	before, applyCalls, revisions := e.Committed.Clone(), dp.applyCalls, len(e.Revisions)

	ok, out, _, err := c.execute(admin, "show configuration | display set", "")
	if err != nil || !ok || !strings.Contains(out, "allow-https") {
		t.Fatalf("show with RBAC disabled: ok=%v err=%v out=%q", ok, err, out)
	}
	if ok, _, errText, err := c.execute(admin, "run show configuration", ""); err != nil || !ok {
		t.Fatalf("run show with RBAC disabled: ok=%v err=%v error=%q", ok, err, errText)
	}
	if text, err := c.getConfig(admin); err != nil || !strings.Contains(text, "allow-https") {
		t.Fatalf("gNMI Get with RBAC disabled: %v %q", err, text)
	}

	// Every command that is not read-only is refused, however it is
	// abbreviated, and leaves candidate, lock and running state untouched.
	readOnly := func(prefix string) bool {
		for _, cmd := range []string{"help", "exit", "show", "run"} {
			if strings.HasPrefix(cmd, prefix) {
				return true
			}
		}
		return false
	}
	for _, word := range []string{"configure", "set", "delete", "activate", "deactivate", "insert", "rename", "commit", "rollback", "backup", "capture", "support-bundle", "request", "load", "restore"} {
		for n := 1; n <= len(word); n++ {
			if readOnly(word[:n]) {
				continue
			}
			line := word[:n] + " zone rbac-off"
			if word[:n] == "restore" {
				line = "restore"
			}
			ok, out, errText, err := c.execute(admin, line, backup)
			if err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			if ok || out != "" || !strings.Contains(errText, "require RBAC to be enabled") {
				t.Fatalf("%q with RBAC disabled: ok=%v output=%q error=%q", line, ok, out, errText)
			}
		}
	}
	// Abbreviations shared with a read-only command do not resolve to a write.
	for _, line := range []string{"s zone rbac-off", "r 1", "e"} {
		if _, _, _, err := c.execute(admin, line, ""); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if err := c.setZone(admin, "rbac-off"); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "require RBAC to be enabled") {
		t.Fatalf("gNMI Set with RBAC disabled: %v", err)
	}
	if !sameConfig(e.Committed, before) || !sameConfig(e.Candidate, before) || dp.applyCalls != applyCalls || len(e.Revisions) != revisions || e.LockHolder() != "" {
		t.Fatalf("write with RBAC disabled changed state: lock=%q applyCalls=%d", e.LockHolder(), dp.applyCalls-applyCalls)
	}
	if got := lastAudit(e); got.Author != "token:admin" || got.Outcome != "error" || !strings.Contains(got.Detail, "require RBAC to be enabled") {
		t.Fatalf("refused write audited as %+v", got)
	}

	// The same token is accepted once RBAC is enabled.
	for _, line := range []string{"set system rbac enabled true", "commit"} {
		_, err := e.Execute(line, "configure")
		mustMgmt(t, err)
	}
	if ok, _, errText, err := c.execute(admin, "set zone rbac-on", ""); err != nil || !ok {
		t.Fatalf("set with RBAC enabled: ok=%v err=%v error=%q", ok, err, errText)
	}
	if ok, _, errText, err := c.execute(admin, "commit", ""); err != nil || !ok {
		t.Fatalf("commit with RBAC enabled: ok=%v err=%v error=%q", ok, err, errText)
	}
	if err := c.setZone(admin, "rbac-on-gnmi"); err != nil {
		t.Fatalf("gNMI Set with RBAC enabled: %v", err)
	}
	if !hasZone(dp.applied.Zones, "rbac-on") || !hasZone(dp.applied.Zones, "rbac-on-gnmi") {
		t.Fatalf("writes with RBAC enabled not applied: %v", dp.applied.Zones)
	}
}
