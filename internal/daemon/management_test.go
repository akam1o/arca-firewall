package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	gnmisrv "github.com/akam1o/arca-firewall/internal/gnmi"
	"github.com/akam1o/arca-firewall/internal/grpcapi"
	"github.com/akam1o/arca-firewall/internal/netconf"
	"github.com/akam1o/arca-firewall/internal/restapi"
	"github.com/akam1o/arca-firewall/internal/webui"
	"github.com/openconfig/gnmi/proto/gnmi"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

func mustMgmt(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func managementSSH(t *testing.T, addr, user string, key ssh.Signer) func(string, string) string {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	mustMgmt(t, err)
	t.Cleanup(func() { raw.Close() })
	mustMgmt(t, raw.SetDeadline(time.Now().Add(30*time.Second)))
	cc, ch, req, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	mustMgmt(t, err)
	c := ssh.NewClient(cc, ch, req)
	t.Cleanup(func() { c.Close() })
	s, err := c.NewSession()
	mustMgmt(t, err)
	in, err := s.StdinPipe()
	mustMgmt(t, err)
	out, err := s.StdoutPipe()
	mustMgmt(t, err)
	mustMgmt(t, s.RequestSubsystem("netconf"))
	reader := bufio.NewReader(out)
	const end = "]]>]]>\n"
	read := func() string {
		var b strings.Builder
		for b.Len() < 1<<20 {
			part, err := reader.ReadString('\n')
			mustMgmt(t, err)
			if part == "##\n" {
				return b.String()
			}
			b.WriteString(part)
		}
		t.Fatal("oversized NETCONF response")
		return ""
	}
	if !strings.Contains(read(), "<hello") {
		t.Fatal("missing hello")
	}
	_, err = io.WriteString(in, `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>`+end)
	mustMgmt(t, err)
	id := 0
	return func(body, want string) string {
		t.Helper()
		id++
		_, err := fmt.Fprintf(in, `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="%d">%s</rpc>%s`, id, body, end)
		mustMgmt(t, err)
		reply := read()
		if !strings.Contains(reply, want) {
			t.Fatalf("NETCONF %s expected %s: %s", body, want, reply)
		}
		return reply
	}
}

type matrixHTTP struct {
	url    string
	client *http.Client
}

// API tokens used by the gRPC and gNMI legs of the management matrix.
// scripts/management-live.py commits the same tokens in the isolated lab.
var matrixTokens = map[string]string{"admin": "matrix-admin-token-1", "viewer": "matrix-viewer-token-1"}

var matrixTokenCommands = []string{
	"set system auth api-token matrix-admin token matrix-admin-token-1 role admin",
	"set system auth api-token matrix-viewer token matrix-viewer-token-1 role read-only",
}

// Run against the isolated daemon if invoked by management-live.py.
// Ordinary Go tests exercise the same transports with a fake forwarding backend.
func TestManagementMatrix(t *testing.T) {
	if os.Getenv("ARCA_PRIVATE_PID") == "1" && os.Getenv("VPP_TEST_MANAGEMENT") == "1" {
		const root = "/run/arca-traffic/"
		pem, err := os.ReadFile(root + "tls.crt")
		mustMgmt(t, err)
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatal("invalid lab certificate")
		}
		client := func(port string) *matrixHTTP {
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
			t.Cleanup(tr.CloseIdleConnections)
			return &matrixHTTP{"https://127.0.0.1:" + port, &http.Client{Transport: tr}}
		}
		keys := map[string]ssh.Signer{}
		for _, user := range []string{"admin", "viewer"} {
			data, err := os.ReadFile(root + "netconf-" + user)
			mustMgmt(t, err)
			keys[user], err = ssh.ParsePrivateKey(data)
			mustMgmt(t, err)
		}
		runManagementMatrix(t, root+"cli-api", "127.0.0.1:830", "127.0.0.1:9444", "127.0.0.1:9339", client("9443"), client("9445"), keys)
		return
	}
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	t.Cleanup(e.Close)
	for _, line := range append(append([]string(nil), matrixTokenCommands...), "commit") {
		_, err := e.ExecuteForAuthorContext("test", "admin", line, "configure", nil)
		mustMgmt(t, err)
	}
	const addr = "127.0.0.1:0"
	dir := t.TempDir()
	keys, authorized := map[string]ssh.Signer{}, ""
	for _, user := range []string{"admin", "viewer"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		mustMgmt(t, err)
		keys[user], err = ssh.NewSignerFromKey(priv)
		mustMgmt(t, err)
		sshPub, err := ssh.NewPublicKey(pub)
		mustMgmt(t, err)
		authorized += fmt.Sprintf("principals=%q %s", user, ssh.MarshalAuthorizedKey(sshPub))
	}
	keysPath := filepath.Join(dir, "netconf_authorized_keys")
	mustMgmt(t, os.WriteFile(keysPath, []byte(authorized), 0600))
	nc := netconf.NewServer(netconf.Config{Addr: addr, HostKeyPath: filepath.Join(dir, "host"), AuthorizedKeysPath: keysPath}, e, e.Logger)
	gr := grpcapi.NewServer(addr, e, e.Logger)
	gr.SetAuthService(e.AuthService())
	gn := gnmisrv.NewServer(addr, e, e.Logger)
	gn.SetAuthService(e.AuthService())
	for _, s := range []interface {
		Start() error
		Close() error
	}{nc, gr, gn} {
		mustMgmt(t, s.Start())
		t.Cleanup(func() { s.Close() })
	}
	socket := filepath.Join(dir, "cli")
	ln, err := Serve(socket, e)
	mustMgmt(t, err)
	t.Cleanup(func() { ln.Close() })
	users := map[string]string{"admin": "pw", "viewer": "pw"}
	web := httptest.NewTLSServer(webui.NewServer(addr, "", "", users, e, e.Logger).Handler())
	rest := httptest.NewTLSServer(restapi.NewServer(addr, "", "", users, e, e.Logger).Handler())
	defer web.Close()
	defer rest.Close()
	runManagementMatrix(t, socket, nc.Addr(), gr.Addr(), gn.Addr(), &matrixHTTP{web.URL, web.Client()}, &matrixHTTP{rest.URL, rest.Client()}, keys)
}

func runManagementMatrix(t *testing.T, socket, nc, gr, gn string, web, rest *matrixHTTP, ncKeys map[string]ssh.Signer) {
	conn, err := net.Dial("unix", socket)
	mustMgmt(t, err)
	t.Cleanup(func() { conn.Close() })
	mustMgmt(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	cli := func(user, line, content string, ok bool) string {
		t.Helper()
		mode := "configure"
		if strings.HasPrefix(line, "show configuration") || line == "configure" || line == "backup" {
			mode = "operational"
		}
		mustMgmt(t, enc.Encode(Request{Author: user, Line: line, Mode: mode, Content: content}))
		var r Response
		mustMgmt(t, dec.Decode(&r))
		if r.OK != ok {
			t.Fatalf("CLI %s: %+v", line, r)
		}
		return r.Output
	}
	dial := func(target string) *grpc.ClientConn {
		c, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
		mustMgmt(t, err)
		t.Cleanup(func() { c.Close() })
		return c
	}
	g := dial(gr)
	gnc := gnmi.NewGNMIClient(dial(gn))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// gRPC and gNMI identify the caller by API token. Every call also names
	// "admin" itself, which must not change the result for the viewer token.
	as := func(user string) context.Context {
		return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+matrixTokens[user], "x-arca-user", "admin")
	}
	rpc := func(user, line string, ok bool) string {
		t.Helper()
		mode := "configure"
		if strings.HasPrefix(line, "show configuration") {
			mode = "operational"
		}
		req, err := structpb.NewStruct(map[string]any{"user": "admin", "line": line, "mode": mode})
		mustMgmt(t, err)
		var res structpb.Struct
		mustMgmt(t, g.Invoke(as(user), "/arca.firewall.v1.Firewall/Execute", req, &res))
		if res.Fields["ok"].GetBoolValue() != ok {
			t.Fatalf("grpc %s: %s", line, res.String())
		}
		return res.Fields["output"].GetStringValue()
	}
	gnSet := func(user, zone string, want codes.Code) {
		t.Helper()
		update := &gnmi.Update{Path: &gnmi.Path{Element: []string{"zones", zone}}, Val: &gnmi.TypedValue{Value: &gnmi.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{}`)}}}
		_, err := gnc.Set(as(user), &gnmi.SetRequest{Update: []*gnmi.Update{update}})
		if status.Code(err) != want {
			t.Fatalf("gNMI %s: want %s, got %v", zone, want, err)
		}
	}
	web.client.Jar, err = cookiejar.New(nil)
	mustMgmt(t, err)
	csrf := ""
	request := func(server *matrixHTTP, user, method, path, body string, want int) map[string]any {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.url+path, strings.NewReader(body))
		mustMgmt(t, err)
		req.SetBasicAuth(user, "pw")
		if server == web {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-CSRF-Token", csrf)
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := server.client.Do(req)
		mustMgmt(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		mustMgmt(t, err)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, res.StatusCode, want, data)
		}
		var result map[string]any
		mustMgmt(t, json.Unmarshal(data, &result))
		return result
	}
	post := func(path, body string) map[string]any { return request(web, "admin", "POST", "/api/"+path, body, 200) }
	const configPath = "/api/v1/config"
	const zonePath = configPath + "/zones/rest-zone"
	const show = "show configuration | display set"
	const edit = `<edit-config><target><candidate/></target><default-operation>merge</default-operation><config><hostname>matrix-nc</hostname></config></edit-config>`
	anonymous := metadata.AppendToOutgoingContext(ctx, "x-arca-user", "admin")
	probe, err := structpb.NewStruct(map[string]any{"user": "admin", "line": show, "mode": "operational"})
	mustMgmt(t, err)
	if err := g.Invoke(anonymous, "/arca.firewall.v1.Firewall/Execute", probe, &structpb.Struct{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("gRPC without credentials: %v", err)
	}
	if _, err := gnc.Get(anonymous, &gnmi.GetRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("gNMI without credentials: %v", err)
	}
	n := managementSSH(t, nc, "admin", ncKeys["admin"])
	view := managementSSH(t, nc, "viewer", ncKeys["viewer"])
	view(edit, "permission denied")
	cli("viewer", "set zone denied", "", false)
	rpc("viewer", "set zone denied", false)
	gnSet("viewer", "denied", codes.PermissionDenied)
	request(rest, "viewer", "PUT", zonePath, "{}", 403)
	csrf = request(web, "viewer", "GET", "/api/session", "", 200)["csrf"].(string)
	request(web, "viewer", "POST", "/api/lock", "", 403)
	csrf = request(web, "admin", "GET", "/api/session", "", 200)["csrf"].(string)
	cli("admin", "configure", "", true)
	n(edit, "lock-denied")
	request(web, "admin", "POST", "/api/lock", "", 409)
	rpc("admin", "set zone blocked", false)
	request(rest, "admin", "PUT", zonePath, "{}", 409)
	gnSet("admin", "blocked", codes.Aborted)
	cli("admin", "set zone cli-zone", "", true)
	cli("admin", "commit and-quit", "", true)
	post("lock", "")
	cli("admin", "set zone blocked", "", false)
	post("candidate", url.Values{"commands": {"set zone web-zone"}}.Encode())
	hash := post("compare", "")["candidate_hash"].(string)
	post("commit", "action=commit&expected_hash="+hash)
	post("unlock", "")
	n("<lock><target><candidate/></target></lock>", "<ok")
	request(rest, "admin", "PUT", zonePath, "{}", 409)
	n(edit, "<ok")
	n("<commit/>", "<ok")
	n("<unlock><target><candidate/></target></unlock>", "<ok")
	rpc("admin", "set zone grpc-zone", true)
	rpc("admin", "commit", true)
	request(rest, "admin", "PUT", zonePath, "{}", 200)
	gnSet("admin", "gnmi-zone", codes.OK)
	gnSet("admin", "gnmi-zone", codes.OK)
	got, err := gnc.Get(as("admin"), &gnmi.GetRequest{})
	mustMgmt(t, err)
	state := request(rest, "admin", "GET", configPath, "", 200)
	snap := request(web, "admin", "GET", "/api/snapshot", "", 200)
	if state["hash"] != snap["committed_hash"] || state["hash"] == nil || state["hash"] == "" {
		t.Fatal("REST/Web hash mismatch")
	}
	views := map[string]string{
		"CLI": cli("admin", show, "", true), "gRPC": rpc("admin", show, true),
		"NETCONF": n("<get-config><source><running/></source></get-config>", "<data>"),
		"REST":    state["set"].(string), "Web": snap["committed"].(string),
		"gNMI": string(got.Notification[0].Update[0].Val.GetJsonIetfVal()),
	}
	for name, text := range views {
		for _, key := range []string{"cli-zone", "web-zone", "matrix-nc", "grpc-zone", "rest-zone", "gnmi-zone", "allow-web", "deny-dns"} {
			if !strings.Contains(text, key) {
				t.Errorf("%s missing %s", name, key)
			}
		}
		if strings.Contains(text, "denied") || strings.Contains(text, "blocked") || strings.Index(text, "allow-web") >= strings.Index(text, "deny-dns") {
			t.Errorf("%s unexpected policy order or rejected mutation", name)
		}
	}
	cli("admin", "set zone pending-zone", "", true)
	cli("admin", "commit confirmed 2", "", true)
	// The candidate can be edited while the confirmation is pending. REST and
	// gNMI write the committed configuration directly and stay refused.
	n(edit, "<ok")
	rpc("admin", "set zone later-zone", true)
	request(rest, "admin", "PUT", zonePath, "{}", 409)
	gnSet("admin", "blocked", codes.Aborted)
	if running := rpc("admin", show, true); !strings.Contains(running, "pending-zone") || strings.Contains(running, "later-zone") {
		t.Fatal("an uncommitted edit is in the running configuration of a pending confirmation")
	}
	cli("admin", "commit", "", true)
	if running := rpc("admin", show, true); !strings.Contains(running, "pending-zone") || !strings.Contains(running, "later-zone") || strings.Contains(running, "blocked") {
		t.Fatal("confirmation lost pending config")
	}
	t.Log("6 transports: RBAC, shared candidate, ordered policies, lock and pending conflicts")
}

func TestManagementCommitValidation(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	defer e.Close()
	before, calls := e.Committed.Clone(), dp.applyCalls
	bad := before.Clone()
	bad.Suricata.Enabled = true
	bad.Suricata.Mode = config.SuricataModeInline
	bad.Suricata.VerdictCommand = filepath.Join(t.TempDir(), "missing")
	mustMgmt(t, bad.Validate())
	want := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "evaluator") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	r, err := e.RESTValidate("admin", bad)
	mustMgmt(t, err)
	if r.Valid || !strings.Contains(r.Error, "evaluator") {
		t.Fatalf("REST validate: %+v", r)
	}
	_, err = e.RESTApply("admin", bad, "")
	want("REST", err)
	mutate := func(cfg *config.Config) error { *cfg = bad.Clone(); return nil }
	_, err = e.RESTPartialApply("admin", "", mutate, "")
	want("REST partial", err)
	_, _, _, err = e.GNMIApply("admin", mutate, "")
	want("gNMI", err)
	mustMgmt(t, e.SetCandidate("test", bad))
	want("NETCONF", e.ValidateCandidate())
	_, err = e.WebCheck("test", "admin", candidateHashLocked(bad))
	want("web", err)
	_, err = e.ExecuteForAuthorContext("test", "admin", "commit check", "configure", nil)
	want("CLI/gRPC", err)
	if dp.applyCalls != calls || !sameConfig(before, e.Committed) {
		t.Fatal("invalid evaluator reached apply")
	}
}

func TestManagementConcurrentEdits(t *testing.T) {
	e := setupWebRBACEngine(t, &fakeDP{})
	defer e.Close()
	const count = 16
	start := make(chan struct{})
	results := make(chan error, count)
	before := len(e.Candidate.Zones)
	for i := 0; i < count; i++ {
		go func() {
			<-start
			name := fmt.Sprintf("zone%d", i)
			results <- e.EditCandidateAs(name, "admin", func(c config.Config) (config.Config, error) {
				c.Zones = append(c.Zones, name)
				return c, nil
			})
		}()
	}
	close(start)
	for i := 0; i < count; i++ {
		mustMgmt(t, <-results)
	}
	if len(e.Candidate.Zones) != before+count {
		t.Fatal("partial edit lost a concurrent zone")
	}
}

func TestManagementPendingIntegrity(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	defer e.Close()
	backup, err := e.Backup()
	mustMgmt(t, err)
	_, err = e.ExecuteForAuthorContext("cli", "admin", "set zone temporary", "configure", nil)
	mustMgmt(t, err)
	mustMgmt(t, e.CommitConfirmedAs("cli", "admin", 2))
	deadline, calls, rev := e.Pending.Deadline, dp.applyCalls, e.currentRevisionLocked()
	cfg := e.Committed.Clone()
	applied := e.Pending.Applied.Clone()
	intact := func() bool {
		return e.Pending != nil && e.Pending.Deadline == deadline && dp.applyCalls == calls && rev == e.currentRevisionLocked() &&
			sameConfig(e.Committed, cfg) && sameConfig(e.Pending.Previous, cfg) && sameConfig(e.Pending.Applied, applied) && sameConfig(dp.applied, applied)
	}
	// A write that replaces the committed configuration without the candidate
	// is refused while the confirmation is pending.
	for _, kind := range []string{"full", "partial", "gnmi", "restore"} {
		switch kind {
		case "full":
			_, err = e.RESTApply("admin", cfg, "")
		case "partial":
			_, err = e.RESTPartialApply("admin", "", nil, "")
		case "gnmi":
			_, _, _, err = e.GNMIApply("admin", nil, "")
		case "restore":
			_, err = e.RestoreForAuthor("cli", "admin", backup)
		}
		if err == nil || !strings.Contains(err.Error(), "conflict") || !intact() || !sameConfig(e.Candidate, applied) {
			t.Fatalf("%s pending integrity: %v", kind, err)
		}
	}
	// An edit of the candidate is accepted. It changes the candidate only:
	// the data plane, the confirmed configuration, the restore target, the
	// deadline and the revision stay as they are.
	for _, step := range []struct {
		kind string
		zone string
		want bool
	}{
		{"load", "loaded", true}, {"web", "web-edit", true}, {"set zone cli-edit", "cli-edit", true},
		{"candidate", "loaded", false}, {"set zone again", "again", true}, {"discard", "again", false},
		{"set zone more", "more", true}, {"rollback 0", "more", false}, {"rollback 1", "temporary", false},
	} {
		switch step.kind {
		case "load":
			_, err = e.LoadForAuthor("cli", "admin", "load set", "set zone loaded")
		case "web":
			_, err = e.WebApply("web", "admin", "set zone web-edit")
		case "candidate":
			err = e.SetCandidate("nc", cfg)
		case "discard":
			err = e.DiscardCandidate("nc")
		default:
			_, err = e.ExecuteForAuthorContext("cli", "admin", step.kind, "configure", nil)
		}
		if err != nil || !intact() {
			t.Fatalf("%s pending integrity: %v", step.kind, err)
		}
		if got := strings.Contains(e.Candidate.RenderSet(), "security-zone "+step.zone+"\n"); got != step.want {
			t.Fatalf("%s: candidate holds zone %s = %v, want %v", step.kind, step.zone, got, step.want)
		}
	}
	// rollback 1 left the confirmed configuration in the candidate. Another
	// commit confirmed applies it and starts the time again; the restore
	// target is the same.
	mustMgmt(t, e.DiscardCandidate("nc"))
	if !sameConfig(e.Candidate, applied) {
		t.Fatal("discard did not return the candidate to the running configuration")
	}
	mustMgmt(t, e.CommitConfirmedAs("cli", "admin", 5))
	if e.Pending == nil || !e.Pending.Deadline.After(deadline) || e.Pending.Minutes != 5 || dp.applyCalls != calls+1 || rev != e.currentRevisionLocked() ||
		!sameConfig(e.Committed, cfg) || !sameConfig(e.Pending.Previous, cfg) || !sameConfig(dp.applied, applied) {
		t.Fatal("renewed confirmed commit changed more than the deadline")
	}
	mustMgmt(t, e.CancelCommit("cli"))
	if !sameConfig(e.Committed, cfg) || !sameConfig(dp.applied, cfg) || !sameConfig(e.Candidate, cfg) {
		t.Fatal("rollback mismatch")
	}
}

func TestManagementRestore(t *testing.T) {
	dp := &fakeDP{}
	e, dir := newTestEngine(t, dp)
	setBasic(t, e)
	for _, line := range []string{
		"set address-book corp-nets address 192.0.2.0/24",
		"set policy trust untrust second match source-address-book corp-nets then permit",
		"set policy trust untrust last then deny",
		"commit",
	} {
		_, err := e.Execute(line, "configure")
		mustMgmt(t, err)
	}
	want := e.Committed.Clone()
	backup, err := e.Backup()
	mustMgmt(t, err)
	_, err = e.LoadFor("", "load override", "set zone changed")
	mustMgmt(t, err)
	mustMgmt(t, e.Commit(""))
	_, err = e.Restore(backup)
	mustMgmt(t, err)
	if !sameConfig(dp.applied, want) || !sameConfig(e.Candidate, want) {
		t.Fatal("restored backend/candidate mismatch")
	}
	e.Close()
	reopened, err := NewEngine(filepath.Join(dir, "config.json"), filepath.Join(dir, "state.json"), &fakeDP{}, nil)
	mustMgmt(t, err)
	defer reopened.Close()
	if !sameConfig(reopened.Committed, want) {
		t.Fatal("restored configuration changed across restart")
	}
	mustMgmt(t, reopened.Committed.Validate())
}

func TestManagementIaC(t *testing.T) {
	if os.Getenv("ARCA_TEST_IAC") != "1" {
		t.Skip("run scripts/management-iac.sh with Terraform and ansible-core")
	}
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	defer e.Close()
	s := httptest.NewTLSServer(restapi.NewServer("", "", "", map[string]string{"admin": "pw"}, e, e.Logger).Handler())
	defer s.Close()
	dir := t.TempDir()
	cfg := e.Committed.Clone()
	for _, tool := range []string{"terraform", "ansible"} {
		cfg.Hostname = "iac-" + tool
		raw, err := cfg.Marshal()
		mustMgmt(t, err)
		mustMgmt(t, os.WriteFile(filepath.Join(dir, "config.json"), raw, 0600))
		before, err := e.RESTConfig("admin", false)
		mustMgmt(t, err)
		calls := dp.applyCalls
		for i := 1; i <= 2; i++ {
			cmd := exec.Command("bash", "../../scripts/management-iac.sh", tool, dir, s.URL)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s #%d: %v\n%s", tool, i, err, out)
			}
			after, err := e.RESTConfig("admin", false)
			mustMgmt(t, err)
			if after.Revision != before.Revision+1 || after.Hash != candidateHashLocked(cfg) || dp.applyCalls != calls+1 {
				t.Fatalf("%s #%d revision=%d apply delta=%d", tool, i, after.Revision, dp.applyCalls-calls)
			}
			t.Logf("%s #%d revision=%d apply delta=%d", tool, i, after.Revision, dp.applyCalls-calls)
		}
	}
}
