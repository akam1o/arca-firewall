package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/restapi"
)

// appidDP is a data plane that answers for application identification.
type appidDP struct {
	*fakeDP
	status dataplane.ApplicationIdentificationStatus
	err    error
}

func (d *appidDP) ApplicationIdentification() (dataplane.ApplicationIdentificationStatus, error) {
	return d.status, d.err
}

const appPolicy = "set security policies from-zone trust to-zone untrust policy "

var appidTestLines = []string{
	"set security zones security-zone trust interfaces eth1",
	"set security zones security-zone untrust interfaces eth2",
	appPolicy + "web match source-address 192.0.2.0/24 dynamic-application [ junos:HTTP junos:SSL ]",
	appPolicy + "web then permit",
	appPolicy + "nossh match dynamic-application junos:SSH application any",
	appPolicy + "nossh then deny",
	appPolicy + "nodns match dynamic-application junos:DNS application any",
	appPolicy + "nodns then deny",
	appPolicy + "all match dynamic-application any",
	appPolicy + "all then permit",
}

func appidEngine(t *testing.T) (*Engine, *fakeDP) {
	t.Helper()
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	t.Cleanup(e.Close)
	executeAll(t, e, appidTestLines...)
	executeAll(t, e, "commit")
	return e, dp
}

func TestDynamicApplicationIsCommittedAndApplied(t *testing.T) {
	e, dp := appidEngine(t)
	web, ok := dp.applied.FindPolicy("trust/untrust/web")
	if !ok || strings.Join(web.DynamicApplications, ",") != "junos:HTTP,junos:SSL" {
		t.Fatalf("the data plane got %+v", web)
	}
	out, err := e.Execute("show configuration | display set", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "display set", out, []string{
		appPolicy + "web match dynamic-application [junos:HTTP junos:SSL] source-address 192.0.2.0/24",
		appPolicy + "nossh match application any dynamic-application junos:SSH",
		appPolicy + "all match dynamic-application any",
	}, nil)
	// What is shown reads back into an empty candidate as the same policies.
	fresh, _ := newTestEngine(t, &fakeDP{})
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if _, err := fresh.Execute(line, "configure"); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	executeAll(t, fresh, "commit")
	again, err := fresh.Execute("show configuration | display set", "operational")
	if err != nil || again != out {
		t.Fatalf("read back differs (%v):\n%s\nwant:\n%s", err, again, out)
	}
	if a, b := fresh.Committed.Policies, e.Committed.Policies; len(a) != len(b) {
		t.Fatalf("%d policies read back, want %d", len(a), len(b))
	} else {
		for i := range a {
			if a[i].Key() != b[i].Key() || a[i].Action != b[i].Action || strings.Join(a[i].DynamicApplications, ",") != strings.Join(b[i].DynamicApplications, ",") {
				t.Fatalf("policy %d read back as %+v, want %+v", i, a[i], b[i])
			}
		}
	}
	// The hierarchy shows the same statement.
	out, err = e.Execute("show configuration security policies", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "hierarchy", out, []string{"dynamic-application [junos:HTTP junos:SSL] source-address 192.0.2.0/24;", "application any dynamic-application junos:SSH;", "dynamic-application any;"}, nil)
}

// The statement typed inside the hierarchy and the one typed from the top
// give the same candidate, and a rollback takes it away again.
func TestDynamicApplicationRelativeInputCommitAndRollback(t *testing.T) {
	top, _ := newTestEngine(t, &fakeDP{})
	executeAll(t, top, appidTestLines[:2]...)
	executeAll(t, top,
		appPolicy+"web match dynamic-application [ junos:HTTP junos:SSL ]",
		appPolicy+"web then permit",
	)
	dp := &fakeDP{}
	rel, _ := newTestEngine(t, dp)
	rel.Logger = log.New(io.Discard, "", 0)
	const owner = "cli-1"
	rel.BeginSession(owner)
	ctx := []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "web"}
	// The CLI sends an edit command with the level it was typed at.
	at := func(ctx []string, line string) (string, error) {
		return rel.ExecuteForContext(owner, cli.ApplyContext(line, ctx), "configure", ctx)
	}
	must := func(ctx []string, lines ...string) string {
		t.Helper()
		var out string
		for _, line := range lines {
			var err error
			if out, err = at(ctx, line); err != nil {
				t.Fatalf("%v: %s: %v", ctx, line, err)
			}
		}
		return out
	}
	must(nil, appidTestLines[:2]...)
	must(ctx, "set match dynamic-application [ junos:HTTP junos:SSL ]", "set then permit")
	if got := must(ctx, "show"); !strings.Contains(got, "dynamic-application [junos:HTTP junos:SSL];") {
		t.Fatalf("show inside the policy:\n%s", got)
	}
	want, err := top.Execute("show | display set", "configure")
	if err != nil {
		t.Fatal(err)
	}
	if got := must(nil, "show | display set"); got != want {
		t.Fatalf("relative input gives:\n%s\nwant:\n%s", got, want)
	}
	if got := must(nil, "show | compare"); !strings.Contains(got, "dynamic-application") {
		t.Fatalf("show | compare:\n%s", got)
	}
	must(nil, "commit")
	if p, ok := dp.applied.FindPolicy("trust/untrust/web"); !ok || len(p.DynamicApplications) != 2 {
		t.Fatalf("applied %+v", p)
	}

	// Replace, delete, and the keyword alone, one level further down.
	match := append(append([]string(nil), ctx...), "match")
	must(match, "set dynamic-application junos:SSH")
	if got := must(ctx, "show"); !strings.Contains(got, "dynamic-application junos:SSH;") || strings.Contains(got, "junos:HTTP") {
		t.Fatalf("set replaces the list:\n%s", got)
	}
	if _, err := at(match, "delete dynamic-application junos:SSH"); err == nil {
		t.Fatal("delete with a value was accepted")
	}
	must(match, "delete dynamic-application")
	if got := must(nil, "show | display set"); strings.Contains(got, "dynamic-application") {
		t.Fatalf("delete leaves:\n%s", got)
	}
	must(nil, "rollback 0")
	if got := must(nil, "show | display set"); got != want {
		t.Fatalf("rollback 0 gives:\n%s\nwant:\n%s", got, want)
	}

	// A statement that cannot be read is refused where it is typed.
	for _, bad := range []string{
		appPolicy + "web match dynamic-application [ ]",
		appPolicy + "web match dynamic-application",
		appPolicy + "web match dynamic-application junos:HTTP protocol tcp",
		"set policy trust untrust web match dynamic-application junos:HTTP then permit",
	} {
		if _, err := at(nil, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if got := must(nil, "show | display set"); got != want {
		t.Fatalf("a refused statement changed the candidate:\n%s", got)
	}
	// A name is checked by the commit, as the definition of an application
	// is, and a refused commit applies nothing.
	applied := dp.applyCalls
	for bad, reason := range map[string]string{
		"junos:FACEBOOK":          `unsupported dynamic-application "junos:FACEBOOK"`,
		"junos:web":               "application groups and custom signatures are not supported",
		"[ junos:HTTP any ]":      "dynamic-application any cannot be combined",
		"junos:UNKNOWN":           "junos:UNKNOWN has no default ports",
		"[ junos:SSL junos:SSL ]": "listed twice",
	} {
		must(nil, appPolicy+"web match dynamic-application "+bad)
		for _, check := range []string{"commit check", "commit"} {
			if out, err := at(nil, check); err == nil || !strings.Contains(err.Error(), reason) {
				t.Errorf("%s with %s: %q, %v; want %q", check, bad, out, err, reason)
			}
		}
		must(nil, "rollback 0")
	}
	if dp.applyCalls != applied {
		t.Fatalf("a refused commit reached the data plane %d times", dp.applyCalls-applied)
	}
	if got := must(nil, "show | display set"); got != want {
		t.Fatalf("after the refused commits:\n%s", got)
	}
	// Committing without the statement and rolling back to the revision before.
	must(nil, "delete security policies from-zone trust to-zone untrust policy web match dynamic-application", "commit")
	if p, _ := dp.applied.FindPolicy("trust/untrust/web"); p.UsesDynamicApplication() {
		t.Fatalf("applied %+v", p)
	}
	must(nil, "rollback 1", "commit")
	if p, _ := dp.applied.FindPolicy("trust/untrust/web"); len(p.DynamicApplications) != 2 {
		t.Fatalf("rollback 1 applied %+v", p)
	}
}

func TestMatchPoliciesWithDynamicApplication(t *testing.T) {
	e, _ := appidEngine(t)
	const flow = "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 source-port 40000 "
	for _, tc := range []struct {
		name, args string
		want       []string
		unwanted   []string
	}{
		{
			name: "identified TCP",
			args: flow + "destination-port 443 protocol tcp dynamic-application junos:SSL",
			want: []string{"Action: permit", "Applied rule: trust/untrust/web"},
		},
		{
			name: "the application outside its default port falls to the next policy",
			args: flow + "destination-port 8443 protocol tcp dynamic-application junos:SSL",
			want: []string{"Action: permit", "Applied rule: trust/untrust/all"},
		},
		{
			name: "denied application on any port",
			args: flow + "destination-port 2222 protocol tcp dynamic-application junos:SSH",
			want: []string{"Action: deny", "Applied rule: trust/untrust/nossh"},
		},
		{
			name: "TCP before identification",
			args: flow + "destination-port 443 protocol tcp",
			want: []string{"Action: permit", "Applied rule: " + config.PreIDDefaultPolicy, "until the application is identified", "Add dynamic-application <application>"},
		},
		{
			name:     "UDP is decided by its first packet",
			args:     flow + "destination-port 53 protocol udp",
			want:     []string{"Action: " + config.UndecidedAction, "junos:DNS: deny by trust/untrust/nodns", "permit by trust/untrust/all", "Add dynamic-application <application>"},
			unwanted: []string{config.PreIDDefaultPolicy},
		},
		{
			name: "identified UDP",
			args: flow + "destination-port 53 protocol udp dynamic-application junos:DNS",
			want: []string{"Action: deny", "Applied rule: trust/untrust/nodns"},
		},
		{
			name:     "other protocols are junos:UNKNOWN",
			args:     "from-zone trust to-zone untrust source-ip 192.0.2.10 destination-ip 198.51.100.10 protocol icmp",
			want:     []string{"Action: permit", "Applied rule: trust/untrust/all", "junos:UNKNOWN"},
			unwanted: []string{config.PreIDDefaultPolicy, config.UndecidedAction},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := e.Execute("show security match-policies "+tc.args, "operational")
			if err != nil {
				t.Fatal(err)
			}
			wantText(t, tc.args, out, tc.want, tc.unwanted)
		})
	}
	// policy-match is the same lookup.
	junos, err := e.Execute("show security match-policies "+flow+"destination-port 443 protocol tcp dynamic-application junos:SSL", "operational")
	if err != nil {
		t.Fatal(err)
	}
	native, err := e.Execute("show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 dynamic-application junos:SSL", "operational")
	if err != nil || native != junos {
		t.Fatalf("policy-match (%v):\n%s\nmatch-policies:\n%s", err, native, junos)
	}
	for _, bad := range []string{
		"show security match-policies " + flow + "destination-port 443 protocol tcp dynamic-application junos:FACEBOOK",
		"show security match-policies " + flow + "destination-port 443 protocol tcp dynamic-application any",
		"show security match-policies " + flow + "destination-port 443 protocol tcp dynamic-application",
		"show security policy-match from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 dynamic-application none",
	} {
		if out, err := e.Execute(bad, "operational"); err == nil {
			t.Errorf("%s: accepted:\n%s", bad, out)
		}
	}
}

func appidSessions() []dataplane.Session {
	return []dataplane.Session{
		{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/web", Application: "junos:SSL", Expires: 100, Packets: 10, Bytes: 1000},
		{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40001", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/web", Identifying: true, Expires: 20, Packets: 2, Bytes: 120},
		{Protocol: "udp", Src: "192.0.2.10", SrcPort: "40002", Dst: "198.51.100.10", DstPort: "123", Rule: "trust/untrust/all", Application: "junos:NTP", Expires: 30, Packets: 1, Bytes: 76},
	}
}

func TestSessionsShowTheApplication(t *testing.T) {
	e, dp := appidEngine(t)
	dp.sessions = appidSessions()
	out, err := e.Execute("show security flow session", "operational")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], "RULE") || !strings.Contains(lines[0], "APPLICATION") {
		t.Fatalf("table:\n%s", out)
	}
	for i, want := range [][]string{
		{"192.0.2.10:40000", "trust/untrust/web", "junos:SSL"},
		{"192.0.2.10:40001", config.PreIDDefaultPolicy, "junos:UNKNOWN"},
		{"192.0.2.10:40002", "trust/untrust/all", "junos:NTP"},
	} {
		for _, w := range want {
			if !strings.Contains(lines[i+1], w) {
				t.Errorf("line %d lacks %q: %s", i+1, w, lines[i+1])
			}
		}
	}
	// The session being identified is not shown under the policy it may end in.
	if strings.Contains(lines[2], "trust/untrust/web") {
		t.Errorf("a session being identified names a policy: %s", lines[2])
	}

	out, err = e.Execute("show security flow session dynamic-application junos:SSL", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "filter", out, []string{"192.0.2.10:40000"}, []string{"192.0.2.10:40001", "192.0.2.10:40002"})
	out, err = e.Execute("show security flow session dynamic-application junos:UNKNOWN", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "filter on junos:UNKNOWN", out, []string{"192.0.2.10:40001"}, []string{"192.0.2.10:40000", "192.0.2.10:40002"})
	out, err = e.Execute("show security flow session dynamic-application junos:SSH", "operational")
	if err != nil || !strings.Contains(out, "No active sessions") {
		t.Fatalf("%v:\n%s", err, out)
	}
	for _, bad := range []string{"show security flow session dynamic-application junos:FACEBOOK", "show security flow session dynamic-application"} {
		if out, err := e.Execute(bad, "operational"); err == nil {
			t.Errorf("%s: accepted:\n%s", bad, out)
		}
	}

	out, err = e.Execute("show security flow session | display json", "operational")
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("%v:\n%s", err, out)
	}
	if rows[0]["dynamic_application"] != "junos:SSL" || rows[1]["dynamic_application"] != "junos:UNKNOWN" || rows[1]["rule"] != config.PreIDDefaultPolicy || rows[2]["dynamic_application"] != "junos:NTP" {
		t.Fatalf("json rows: %+v", rows)
	}
	out, err = e.Execute("show security flow session | display xml", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "xml", out, []string{"<dynamic_application>junos:SSL</dynamic_application>", "<rule>" + config.PreIDDefaultPolicy + "</rule>"}, nil)
}

// A firewall without a policy on the application keeps the table it had.
func TestSessionsWithoutAnApplicationKeepTheirTable(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	dp.sessions = []dataplane.Session{
		{Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-https", Expires: 100, Packets: 10, Bytes: 1000},
	}
	out, err := e.Execute("show security flow session", "operational")
	if err != nil || strings.Contains(out, "APPLICATION") {
		t.Fatalf("%v:\n%s", err, out)
	}
	out, err = e.Execute("show security flow session | display json", "operational")
	if err != nil || strings.Contains(out, "dynamic_application") {
		t.Fatalf("%v:\n%s", err, out)
	}
}

func TestShowServicesApplicationIdentification(t *testing.T) {
	base := &fakeDP{}
	dp := &appidDP{fakeDP: base, status: dataplane.ApplicationIdentificationStatus{
		Applications: []dataplane.ApplicationSessions{
			{Name: "junos:UNKNOWN", Sessions: 4}, {Name: "junos:HTTP", Sessions: 10}, {Name: "junos:SSL", Sessions: 25},
			{Name: "junos:SSH", Sessions: 1}, {Name: "junos:DNS", Sessions: 300}, {Name: "junos:QUIC", Sessions: 7}, {Name: "junos:NTP", Sessions: 2},
		},
		Pending: 3, Denied: 5, NoSynDrops: 11, OutOfOrderDrops: 2, FragmentDrops: 1,
	}}
	e, err := NewEngine(t.TempDir()+"/config.json", t.TempDir()+"/state.json", dp, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	out, err := e.Execute("show services application-identification statistics applications", "operational")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 8 || strings.Join(strings.Fields(lines[0]), " ") != "APPLICATION SESSIONS" ||
		strings.Join(strings.Fields(lines[3]), " ") != "junos:SSL 25" || strings.Join(strings.Fields(lines[5]), " ") != "junos:DNS 300" {
		t.Fatalf("statistics:\n%s", out)
	}
	out, err = e.Execute("show services application-identification counter", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "counter", out, []string{
		"sessions-being-identified: 3",
		"sessions-closed-by-policy-after-identification: 5",
		"tcp-packets-without-syn-dropped: 11",
		"out-of-order-data-dropped: 2",
		"fragments-dropped: 1",
	}, nil)
	// Abbreviations resolve as everywhere else.
	short, err := e.Execute("show services application-identification stat app", "operational")
	if err != nil || !strings.Contains(short, "junos:QUIC") {
		t.Fatalf("%v:\n%s", err, short)
	}
	for _, bad := range []string{
		"show services",
		"show services application-identification",
		"show services application-identification statistics",
		"show services application-identification statistics applications extra",
		"show services application-identification counter extra",
		"show services application-identification application-system-cache",
		"show services unified-access-control",
	} {
		if out, err := e.Execute(bad, "operational"); err == nil {
			t.Errorf("%s: accepted:\n%s", bad, out)
		}
	}
	dp.err = errors.New("vppctl: connection refused")
	if _, err := e.Execute("show services application-identification counter", "operational"); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("a data plane error is reported as %v", err)
	}
	// A data plane that does not identify applications says so.
	plain, _ := newTestEngine(t, base)
	if _, err := plain.Execute("show services application-identification counter", "operational"); err == nil || !strings.Contains(err.Error(), "does not identify applications") {
		t.Fatalf("got %v", err)
	}
}

func TestSessionLogCarriesTheApplication(t *testing.T) {
	e, dp := appidEngine(t)
	var buf bytes.Buffer
	e.Logger = log.New(&buf, "", 0)
	dp.events = []dataplane.SessionEvent{
		{Kind: "START", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", TransSrc: "192.0.2.10", TransSrcPort: "40000", TransDst: "198.51.100.10", TransDstPort: "443", Rule: "trust/untrust/web", Application: "junos:SSL"},
		{Kind: "CLOSE", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/web", Reason: "close", Application: "junos:SSL"},
		{Kind: "START", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40003", Dst: "198.51.100.10", DstPort: "25", TransSrc: "192.0.2.10", TransSrcPort: "40003", TransDst: "198.51.100.10", TransDstPort: "25", Rule: "trust/untrust/legacy"},
	}
	e.PollEvents()
	var start, closed, legacy string
	for _, line := range strings.Split(buf.String(), "\n") {
		switch {
		case strings.HasPrefix(line, "session start rule=trust/untrust/web "):
			start = line
		case strings.HasPrefix(line, "session close rule=trust/untrust/web "):
			closed = line
		case strings.HasPrefix(line, "session start rule=trust/untrust/legacy "):
			legacy = line
		}
	}
	if !strings.HasSuffix(start, " application=junos:SSL") || !strings.HasSuffix(closed, " reason=close application=junos:SSL") {
		t.Fatalf("log:\n%s", buf.String())
	}
	if legacy == "" || strings.Contains(legacy, "application=") {
		t.Fatalf("a session without an application is logged as %q", legacy)
	}
}

func TestLogicalSystemAndApplicationIdentification(t *testing.T) {
	base := &fakeDP{}
	e := lsysEngine(t, base)
	alice := beginSession(t, e, "alice")
	const policy = "set security policies from-zone trust to-zone untrust policy "
	alice.must("configure",
		policy+"web match dynamic-application junos:HTTP",
		policy+"web then permit",
		"insert security policies from-zone trust to-zone untrust policy web before policy p",
		"commit",
	)
	// The statement is the logical system's own and the root keeps its policies.
	if p, ok := base.applied.FindPolicy("LS1.trust/LS1.untrust/web"); !ok || strings.Join(p.DynamicApplications, ",") != "junos:HTTP" {
		t.Fatalf("applied %+v", p)
	}
	if p, _ := base.applied.FindPolicy("trust/untrust/p"); p.UsesDynamicApplication() {
		t.Fatalf("the root policy changed: %+v", p)
	}
	wantText(t, "alice's configuration", alice.mustOp("show configuration | display set"),
		[]string{policy + "web match dynamic-application junos:HTTP"}, []string{"logical-systems"})
	base.sessions = append(base.sessions,
		dataplane.Session{Protocol: "tcp", Src: "10.1.0.6", SrcPort: "2000", Dst: "10.1.0.10", DstPort: "80", Rule: "LS1.trust/LS1.untrust/web", Application: "junos:HTTP"},
		dataplane.Session{Protocol: "tcp", Src: "10.1.0.7", SrcPort: "2001", Dst: "10.1.0.10", DstPort: "80", Rule: "LS1.trust/LS1.untrust/web", Identifying: true},
		dataplane.Session{Protocol: "tcp", Src: "10.3.0.6", SrcPort: "2002", Dst: "10.3.0.10", DstPort: "80", Rule: "LS2.trust/LS2.untrust/p", Application: "junos:HTTP"},
	)
	out := alice.mustOp("show security flow session")
	wantText(t, "alice's sessions", out, []string{"10.1.0.6", "trust/untrust/web", "junos:HTTP", "10.1.0.7", config.PreIDDefaultPolicy}, []string{"10.3.0.6", "10.0.0.5", "LS1.", "LS2."})
	wantText(t, "alice's filter", alice.mustOp("show security flow session dynamic-application junos:HTTP"), []string{"10.1.0.6"}, []string{"10.1.0.7", "10.3.0.6"})
	wantText(t, "alice's lookup",
		alice.mustOp("show security match-policies from-zone trust to-zone untrust source-ip 10.1.0.6 destination-ip 10.1.0.10 source-port 2000 destination-port 80 protocol tcp dynamic-application junos:HTTP"),
		[]string{"Action: permit", "Applied rule: trust/untrust/web"}, []string{"LS1."})
	// The counters are the firewall's, not one system's.
	alice.denied("operational", "show services application-identification statistics applications")
	alice.denied("operational", "show services application-identification counter")
}

func TestWebSnapshotShowsTheApplication(t *testing.T) {
	e, dp := appidEngine(t)
	dp.sessions = appidSessions()
	snap, err := e.WebSnapshot("admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Sessions) != 3 {
		t.Fatalf("sessions: %+v", snap.Sessions)
	}
	if s := snap.Sessions[0]; s.Rule != "trust/untrust/web" || s.Application != "junos:SSL" || s.PolicyAction != "permit" || !strings.Contains(s.PolicyMatch, "dynamic-application") {
		t.Errorf("identified session: %+v", s)
	}
	// The session being identified is not described by the policy it may end in.
	if s := snap.Sessions[1]; s.Rule != config.PreIDDefaultPolicy || s.Application != config.UnknownDynamicApplication || s.PolicyAction != "" || s.PolicyMatch != "" ||
		s.FromZone != "trust" || s.ToZone != "untrust" || !strings.Contains(s.Reason, "not identified yet") {
		t.Errorf("session being identified: %+v", s)
	}
	if s := snap.Sessions[2]; s.Rule != "trust/untrust/all" || s.Application != "junos:NTP" || s.PolicyAction != "permit" {
		t.Errorf("UDP session: %+v", s)
	}
}

// A trace is asked without the application, so it names the decision before
// identification and accepts a session under any policy the flow may end in.
func TestPacketTraceBeforeIdentification(t *testing.T) {
	e, dp := appidEngine(t)
	const tcp = "show security packet-trace in-interface eth1 to-zone untrust protocol tcp source 192.0.2.10 source-port 40000 destination 198.51.100.10 destination-port 443"
	out, err := e.Execute(tcp, "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "no session", out, []string{"Predicted action: permit", "Applied rule: " + config.PreIDDefaultPolicy, "until the application is identified", "Observed match: no active session"}, nil)
	for _, tc := range []struct {
		session dataplane.Session
		want    []string
	}{
		{dataplane.Session{Rule: "trust/untrust/web", Identifying: true}, []string{"rule=" + config.PreIDDefaultPolicy, "application=junos:UNKNOWN", "Observed match: yes"}},
		{dataplane.Session{Rule: "trust/untrust/web", Application: "junos:SSL"}, []string{"rule=trust/untrust/web", "application=junos:SSL", "Observed match: yes"}},
		{dataplane.Session{Rule: "trust/untrust/all", Application: "junos:UNKNOWN"}, []string{"rule=trust/untrust/all", "Observed match: yes"}},
		// No policy of this configuration puts the flow there.
		{dataplane.Session{Rule: "trust/untrust/other", Application: "junos:SSL"}, []string{"Observed match: no (observed session differs from prediction)"}},
	} {
		s := tc.session
		s.Protocol, s.Src, s.SrcPort, s.Dst, s.DstPort = "tcp", "192.0.2.10", "40000", "198.51.100.10", "443"
		dp.sessions = []dataplane.Session{s}
		out, err := e.Execute(tcp, "operational")
		if err != nil {
			t.Fatal(err)
		}
		wantText(t, s.Rule, out, tc.want, nil)
	}
	// UDP is decided by its first packet, and the trace does not know it.
	dp.sessions = []dataplane.Session{{Protocol: "udp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "53", Rule: "trust/untrust/all", Application: "junos:UNKNOWN"}}
	out, err = e.Execute("show security packet-trace in-interface eth1 to-zone untrust protocol udp source 192.0.2.10 source-port 40000 destination 198.51.100.10 destination-port 53", "operational")
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "udp", out, []string{
		"Predicted action: " + config.UndecidedAction,
		"Applied rule: trust/untrust/all or trust/untrust/nodns",
		"junos:DNS: deny by trust/untrust/nodns",
		"Observed match: yes",
	}, []string{config.PreIDDefaultPolicy})
}

// The REST API carries the statement in the policy object, and a policy the
// commit refuses changes nothing.
func TestRESTPolicyWithDynamicApplication(t *testing.T) {
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	defer e.Close()
	srv := httptest.NewTLSServer(restapi.NewServer("", "", "", map[string]string{"admin": "pw"}, e, e.Logger).Handler())
	defer srv.Close()
	call := func(method, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+"/api/v1/config/policies/trust/untrust/web", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "pw")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := call("PUT", `{"dynamic_applications":["junos:HTTP","junos:SSL"],"action":"permit"}`); code != 200 {
		t.Fatalf("PUT: %d %s", code, body)
	}
	p, ok := dp.applied.FindPolicy("trust/untrust/web")
	if !ok || strings.Join(p.DynamicApplications, ",") != "junos:HTTP,junos:SSL" || p.EffectiveApplication() != config.JunosDefaultsApplication {
		t.Fatalf("applied %+v", p)
	}
	out, err := e.Execute("show configuration | display set", "operational")
	if err != nil || !strings.Contains(out, "policy web match dynamic-application [junos:HTTP junos:SSL]\n") {
		t.Fatalf("%v:\n%s", err, out)
	}
	code, body := call("GET", "")
	var got struct {
		Policy struct {
			DynamicApplications []string `json:"dynamic_applications"`
		} `json:"policy"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != 200 || strings.Join(got.Policy.DynamicApplications, ",") != "junos:HTTP,junos:SSL" {
		t.Fatalf("GET: %d %v %s", code, err, body)
	}
	applied := dp.applyCalls
	for body, reason := range map[string]string{
		`{"dynamic_applications":["junos:FACEBOOK"],"action":"permit"}`:                                    "unsupported dynamic-application",
		`{"dynamic_applications":["junos:HTTP"],"protocol":"tcp","destination_port":80,"action":"permit"}`: "cannot be combined with protocol/destination-port",
		`{"dynamic_applications":["junos:HTTP"],"action":"permit","inspect":true}`:                         "cannot be combined with then permit inspect",
	} {
		if code, out := call("PUT", body); code != 400 || !strings.Contains(out, reason) {
			t.Errorf("PUT %s: %d %s; want 400 with %q", body, code, out, reason)
		}
	}
	if p, _ := dp.applied.FindPolicy("trust/untrust/web"); dp.applyCalls != applied || len(p.DynamicApplications) != 2 {
		t.Fatalf("a refused policy changed the data plane: %d applies, %+v", dp.applyCalls-applied, p)
	}
}
