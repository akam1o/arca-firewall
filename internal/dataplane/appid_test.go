package dataplane

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func appidConfig(t *testing.T, lines ...string) config.Config {
	t.Helper()
	c := config.NewDefault()
	all := append([]string{
		"set security zones security-zone trust interfaces host-eth1",
		"set security zones security-zone untrust interfaces host-eth2",
	}, lines...)
	for _, line := range all {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func ruleLines(out string) []string {
	var rules []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "RULE ") {
			rules = append(rules, line)
		}
	}
	return rules
}

// A policy that names dynamic applications hands the plugin a tenth field;
// every other rule keeps the nine fields an older plugin reads.
func TestDynamicApplicationRendersTheTenthRuleField(t *testing.T) {
	const policy = "set security policies from-zone trust to-zone untrust policy "
	c := appidConfig(t,
		policy+"web match dynamic-application [ junos:HTTP junos:SSL ] source-address 192.0.2.0/24",
		policy+"web then permit",
		policy+"nossh match dynamic-application junos:SSH application any",
		policy+"nossh then deny",
		policy+"names match dynamic-application [ junos:DNS junos:NTP ] application any",
		policy+"names then permit",
		policy+"all match dynamic-application any",
		policy+"all then permit",
		policy+"legacy match dynamic-application none",
		policy+"legacy match protocol tcp destination-port 25",
		policy+"legacy then deny",
	)
	got := ruleLines(RenderVPPConfig(c))
	want := []string{
		// junos-defaults: one rule for each default port, for its own application.
		"RULE trust untrust trust|untrust|web permit tcp 80 192.0.2.0/24 any junos:HTTP",
		"RULE trust untrust trust|untrust|web permit tcp 3128 192.0.2.0/24 any junos:HTTP",
		"RULE trust untrust trust|untrust|web permit tcp 8000 192.0.2.0/24 any junos:HTTP",
		"RULE trust untrust trust|untrust|web permit tcp 8080 192.0.2.0/24 any junos:HTTP",
		"RULE trust untrust trust|untrust|web permit tcp 443 192.0.2.0/24 any junos:SSL",
		"RULE trust untrust trust|untrust|nossh deny any 0 any any junos:SSH",
		"RULE trust untrust trust|untrust|names permit any 0 any any junos:DNS,junos:NTP",
		"RULE trust untrust trust|untrust|all permit any 0 any any any",
		"RULE trust untrust trust|untrust|legacy deny tcp 25 any any",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("rules:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Without a dynamic application nothing in the file changes.
	plain := appidConfig(t, policy+"out then permit")
	for _, line := range ruleLines(RenderVPPConfig(plain)) {
		if len(strings.Fields(line)) != 9 {
			t.Errorf("rule has %d fields: %s", len(strings.Fields(line)), line)
		}
	}
	none := appidConfig(t, policy+"out match dynamic-application none", policy+"out then permit")
	if a, b := RenderVPPConfig(none), RenderVPPConfig(plain); a != b {
		t.Fatalf("dynamic-application none changes the data plane:\n%s\nwant:\n%s", a, b)
	}
}

func TestParseVPPSessionsWithApplication(t *testing.T) {
	sessions := parseVPPSessions(`SESSION tcp 192.0.2.10 40000 198.51.100.10 443 192.0.2.10 40000 198.51.100.10 443 trust|untrust|web 3599 12 3456 junos:SSL
SESSION tcp 192.0.2.10 40001 198.51.100.10 443 192.0.2.10 40001 198.51.100.10 443 trust|untrust|web 20 3 180 pending
SESSION udp 192.0.2.10 40002 198.51.100.10 53 192.0.2.10 40002 198.51.100.10 53 trust|untrust|all 30 1 80 junos:UNKNOWN
SESSION tcp 192.0.2.10 40003 198.51.100.10 25 192.0.2.10 40003 198.51.100.10 25 trust|untrust|legacy 30 1 80
SESSION tcp 192.0.2.10 40004 198.51.100.10 25 192.0.2.10 40004 198.51.100.10 25 trust|untrust|legacy 30 1 80 junos:NOPE
END
`)
	if len(sessions) != 4 {
		t.Fatalf("want 4 sessions (a line with an unknown application is not one), got %d: %+v", len(sessions), sessions)
	}
	if s := sessions[0]; s.Application != "junos:SSL" || s.Identifying || s.PolicyName() != "trust/untrust/web" || s.DynamicApplication() != "junos:SSL" || s.Packets != 12 || s.Bytes != 3456 {
		t.Errorf("identified session: %+v", s)
	}
	// Until the application is known the session is under no configured
	// policy, whatever rule the data plane attached it to.
	if s := sessions[1]; !s.Identifying || s.Application != "" || s.Rule != "trust/untrust/web" ||
		s.PolicyName() != config.PreIDDefaultPolicy || s.DynamicApplication() != config.UnknownDynamicApplication {
		t.Errorf("session being identified: %+v", s)
	}
	if s := sessions[2]; s.Application != "junos:UNKNOWN" || s.Identifying {
		t.Errorf("unknown application: %+v", s)
	}
	if s := sessions[3]; s.Application != "" || s.Identifying || s.PolicyName() != "trust/untrust/legacy" || s.DynamicApplication() != "" {
		t.Errorf("session without an application: %+v", s)
	}
}

func TestParseVPPEventsWithApplication(t *testing.T) {
	events := parseVPPEvents(`EVENT 7 START tcp 192.0.2.10 40000 198.51.100.10 443 192.0.2.10 40000 198.51.100.10 443 trust|untrust|web - 123 junos:SSL
EVENT 8 CLOSE tcp 192.0.2.10 40000 198.51.100.10 443 192.0.2.10 40000 198.51.100.10 443 trust|untrust|web close 124 junos:SSL
EVENT 9 START tcp 192.0.2.10 40003 198.51.100.10 25 192.0.2.10 40003 198.51.100.10 25 trust|untrust|legacy - 125
END
`)
	if len(events) != 3 {
		t.Fatalf("want 3 events, got %d", len(events))
	}
	if e := events[0]; e.Kind != "START" || e.Application != "junos:SSL" || e.Rule != "trust/untrust/web" || e.Timestamp != 123 {
		t.Errorf("start: %+v", e)
	}
	if e := events[1]; e.Kind != "CLOSE" || e.Application != "junos:SSL" || e.Reason != "close" {
		t.Errorf("close: %+v", e)
	}
	if e := events[2]; e.Application != "" {
		t.Errorf("event without an application: %+v", e)
	}
}

func TestSessionDeltaCarriesTheApplication(t *testing.T) {
	const row = "SYNC tcp 10.0.0.1 1234 198.51.100.1 443 203.0.113.1 5000 198.51.100.1 443 a|b|web 60 1 2 3 0"
	rows, err := parseSessionDeltas(row + " junos:SSL\n" + row + "\n" + row + " junos:UNKNOWN\nEND\n")
	if err != nil || len(rows) != 3 {
		t.Fatalf("%+v %v", rows, err)
	}
	if rows[0].Application != 3 || rows[1].Application != 0 || rows[2].Application != 1 {
		t.Fatalf("applications = %d %d %d", rows[0].Application, rows[1].Application, rows[2].Application)
	}
	if rows[0].FromVrf != 2 || rows[0].ToVrf != 3 || rows[0].TransSrcPort != 5000 {
		t.Fatalf("the other fields moved: %+v", rows[0])
	}
	// A session that is still being identified is not exported, and a name
	// this version does not know is refused rather than dropped silently.
	for _, bad := range []string{row + " pending", row + " junos:NOPE", row + " any", row + " junos:SSL extra"} {
		if _, err := parseSessionDeltas(bad + "\nEND\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestBinarySessionApplication(t *testing.T) {
	for id, want := range map[uint8][3]string{
		0:   {"", "trust/untrust/web", ""},
		1:   {"junos:UNKNOWN", "trust/untrust/web", "junos:UNKNOWN"},
		2:   {"junos:HTTP", "trust/untrust/web", "junos:HTTP"},
		7:   {"junos:NTP", "trust/untrust/web", "junos:NTP"},
		255: {"", config.PreIDDefaultPolicy, config.UnknownDynamicApplication},
		// A number from a newer plugin names nothing here.
		8: {"", "trust/untrust/web", ""},
	} {
		s := Session{Rule: "trust/untrust/web"}
		sessionApplication(&s, id)
		if s.Application != want[0] || s.PolicyName() != want[1] || s.DynamicApplication() != want[2] || s.Identifying != (id == 255) {
			t.Errorf("application %d: %+v", id, s)
		}
	}
	host := func(last byte) [16]byte { return [16]byte{12: 192, 13: 0, 14: 2, 15: last} }
	row := func(port uint16, app uint8) VPPBinarySession {
		return VPPBinarySession{
			Protocol: 6, Src: host(10), Dst: host(20), TransSrc: host(10), TransDst: host(20),
			SrcPort: port, DstPort: 443, TransSrcPort: port, TransDstPort: 443,
			RuleKey: "trust|untrust|web", Expires: 60, Application: app,
		}
	}
	reader := NewVPPRPCReader(&fakeRPC{sessions: []VPPBinarySession{row(40000, 3), row(40001, 255), row(40002, 0)}})
	rows, err := reader.Sessions(context.Background())
	if err != nil || len(rows) != 3 {
		t.Fatalf("%+v %v", rows, err)
	}
	if rows[0].Application != "junos:SSL" || rows[0].Identifying || !rows[1].Identifying || rows[1].Application != "" || rows[2].Application != "" || rows[2].Identifying {
		t.Fatalf("rows = %+v", rows)
	}
}

// A policy that names applications is one plugin rule for each default port,
// and its hits are those of all of them.
func TestPolicyHitsAddUpOverItsRules(t *testing.T) {
	counters, _, ok := parseVPPShowRules("RULE trust|untrust|web 4\nRULE trust|untrust|web 0\nRULE trust|untrust|web 3\n" +
		"RULE trust|untrust|names 2\nSTATS 0 0 0 1 100000\n")
	if !ok {
		t.Fatal("missing stats")
	}
	if got := counters[RuleCommentPrefix+"trust|untrust|web"]; got != 7 {
		t.Fatalf("hits of web = %d, want 7", got)
	}
	if got := counters[DenyCommentPrefix+"trust|untrust|names"]; got != 2 {
		t.Fatalf("hits of names = %d, want 2", got)
	}
}

func TestParseVPPShowAppID(t *testing.T) {
	st, ok := ParseVPPShowAppID(`APP junos:UNKNOWN 4
APP junos:HTTP 10
APP junos:SSL 25
APP junos:SSH 1
APP junos:DNS 300
APP junos:QUIC 7
APP junos:NTP 2
APPID 3 5 11 2 1
END
`)
	if !ok {
		t.Fatal("not parsed")
	}
	if len(st.Applications) != 7 || st.Applications[2] != (ApplicationSessions{Name: "junos:SSL", Sessions: 25}) || st.Applications[6].Name != "junos:NTP" {
		t.Fatalf("applications = %+v", st.Applications)
	}
	if st.Pending != 3 || st.Denied != 5 || st.NoSynDrops != 11 || st.OutOfOrderDrops != 2 || st.FragmentDrops != 1 {
		t.Fatalf("counters = %+v", st)
	}
	// The order and names are those of the configuration's table.
	for i, a := range config.DynamicApplications() {
		if st.Applications[i].Name != a.Name {
			t.Errorf("line %d is %s, want %s", i, st.Applications[i].Name, a.Name)
		}
	}
	for _, bad := range []string{"", "END\n", "APP junos:SSL 25\nEND\n", "APPID 3 5 11 2\nEND\n", "APPID 3 5 x 2 1\nEND\n", "APP junos:SSL many\nAPPID 3 5 11 2 1\nEND\n", "unknown command\n"} {
		if _, ok := ParseVPPShowAppID(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	dp := NewVPPDataPlane()
	dp.Runner = func(_ string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "arca-fw show appid" {
			t.Fatalf("command = %v", args)
		}
		return []byte("APP junos:UNKNOWN 1\nAPPID 0 0 0 0 0\nEND\n"), nil
	}
	if st, err := dp.ApplicationIdentification(); err != nil || len(st.Applications) != 1 || st.Applications[0].Sessions != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	// An older plugin does not know the command.
	dp.Runner = func(string, ...string) ([]byte, error) { return []byte("usage: arca-fw load <file>\n"), nil }
	if _, err := dp.ApplicationIdentification(); err == nil {
		t.Fatal("an answer without the APPID line was accepted")
	}
}

// Reads the sessions of an isolated VPP through the Binary API socket and
// through its CLI, and reports how many carry each application. The caller
// knows what traffic it sent and checks the numbers.
func TestVPPApplicationLive(t *testing.T) {
	apiPath, cliPath := isolatedSockets(t, "ARCA_TEST_ISOLATED_APPID_DIR")
	m := NewVPPSocketMonitor(apiPath)
	defer m.Close()
	binary, err := m.Sessions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "vppctl", "-s", cliPath, "arca-fw", "show", "sessions").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	cli := parseVPPSessions(string(out))
	if len(binary) != len(cli) || sessionListKey(binary) != sessionListKey(cli) {
		t.Fatalf("the Binary API and the CLI differ:\n%s\n--\n%s", sessionListKey(binary), sessionListKey(cli))
	}
	count := map[string]int{}
	for _, s := range binary {
		switch {
		case s.Identifying && s.Application == "":
			count["identifying"]++
		case s.Identifying:
			t.Fatalf("a session that is still being identified has an application: %+v", s)
		case s.Application == "":
			count["none"]++
		default:
			if _, ok := config.LookupDynamicApplication(s.Application); !ok {
				t.Fatalf("unknown application: %+v", s)
			}
			count[s.Application]++
		}
	}
	var parts []string
	for name, n := range count {
		parts = append(parts, fmt.Sprintf("%s=%d", name, n))
	}
	sort.Strings(parts)
	t.Logf("binary API applications: sessions=%d %s", len(binary), strings.Join(parts, " "))
	if want := os.Getenv("ARCA_TEST_APPID_EXPECT"); want != "" && want != strings.Join(parts, " ") {
		t.Fatalf("applications = %q, want %q", strings.Join(parts, " "), want)
	}
}

// Sends a session delta to an isolated VPP through the Binary API socket and
// reads the sessions back the same way: every session the delta adds has the
// application of its row, and every session it removes is gone.
func TestVPPApplicationDeltaLive(t *testing.T) {
	path, _ := isolatedSockets(t, "ARCA_TEST_ISOLATED_APPID_DIR")
	text, err := os.ReadFile(os.Getenv("ARCA_TEST_APPID_DELTA"))
	if err != nil {
		t.Fatal(err)
	}
	dp := NewVPPDataPlane()
	defer dp.Close()
	dp.delta.path = path
	dp.binary = NewVPPSocketMonitor(path)
	dp.Runner = func(string, ...string) ([]byte, error) { t.Fatal("unexpected CLI fallback"); return nil, nil }
	if err := dp.SyncSessions(string(text)); err != nil {
		t.Fatal(err)
	}
	sessions, err := dp.binary.Sessions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]Session{}
	for _, s := range sessions {
		found[s.Protocol+" "+s.Src+" "+s.SrcPort] = s
	}
	rows := 0
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			t.Fatalf("delta row %q", line)
		}
		rows++
		s, ok := found[f[1]+" "+f[2]+" "+f[3]]
		if f[0] == "DEL" {
			if ok {
				t.Fatalf("removed session is still there: %+v", s)
			}
			t.Logf("binary API delta: removed %s %s:%s", f[1], f[2], f[3])
			continue
		}
		application := ""
		if len(f) == 17 {
			application = f[16]
		}
		if !ok || s.Identifying || s.Application != application {
			t.Fatalf("row %q became %+v (found %v)", line, s, ok)
		}
		if application == "" {
			application = "none"
		}
		t.Logf("binary API delta: %s %s:%s application=%s", f[1], f[2], f[3], application)
	}
	t.Logf("binary API delta rows=%d sessions=%d", rows, len(sessions))
}
