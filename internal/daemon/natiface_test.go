package daemon

import (
	"errors"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/cli"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

const natIfaceRule = "security nat source rule-set out rule r1"

func natIfaceEngine(t *testing.T, dp *fakeDP) *Engine {
	t.Helper()
	e := quietEngine(t)
	e.DP = dp
	executeAll(t, e,
		"set security zones security-zone trust interfaces host-eth1",
		"set security zones security-zone untrust interfaces host-eth2",
		"set interfaces host-eth1 unit 0 family inet address 192.0.2.1/24",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.20/24",
		"set interfaces host-eth2 unit 0 family inet address 198.51.100.3/24",
		"set security policies from-zone trust to-zone untrust policy allow then permit",
		"set security nat source rule-set out from zone trust",
		"set security nat source rule-set out to zone untrust",
		"set "+natIfaceRule+" match source-address 192.0.2.0/24",
	)
	return e
}

func TestSourceNATInterfaceThroughTheCLI(t *testing.T) {
	dp := &fakeDP{}
	e := natIfaceEngine(t, dp)

	// The statement entered below the rule and the one entered from the top
	// give the same candidate.
	ctx := strings.Fields(natIfaceRule)
	full := cli.ApplyContext("set then source-nat interface", ctx)
	if full != "set "+natIfaceRule+" then source-nat interface" {
		t.Fatalf("ApplyContext = %q", full)
	}
	if _, err := e.ExecuteForContext("", full, "configure", ctx); err != nil {
		t.Fatalf("set below the rule: %v", err)
	}
	relative := e.Candidate.RenderSet()
	executeAll(t, e,
		"delete "+natIfaceRule+" then",
		"set "+natIfaceRule+" then source-nat interface",
	)
	if e.Candidate.RenderSet() != relative {
		t.Fatalf("the two forms differ:\n%s\n---\n%s", relative, e.Candidate.RenderSet())
	}
	if !strings.Contains(relative, "set "+natIfaceRule+" then source-nat interface\n") {
		t.Fatalf("candidate lacks the statement:\n%s", relative)
	}
	if out := mustShow(t, e, "show | compare", "configure"); !strings.Contains(out, "+                        source-nat {\n+                            interface;\n") {
		t.Fatalf("show | compare lacks the statement:\n%s", out)
	}

	executeAll(t, e, "commit")
	if len(dp.applied.NATRules) != 1 || !dp.applied.NATRules[0].TranslateSourceInterface {
		t.Fatalf("the data plane did not get the rule: %+v", dp.applied.NATRules)
	}
	if !strings.Contains(dataplane.RenderVPPConfig(dp.applied), "SNAT_IFACE r1 trust untrust any 0 192.0.2.0/24 any 1024 65535\n") {
		t.Fatalf("the VPP configuration lacks the rule:\n%s", dataplane.RenderVPPConfig(dp.applied))
	}
	out := mustShow(t, e, "show security nat", "operational")
	if !strings.Contains(out, "source interface:1024-65535") {
		t.Fatalf("show security nat:\n%s", out)
	}
	out = mustShow(t, e, "show configuration security nat source rule-set out rule r1 then", "operational")
	if out != "source-nat {\n    interface;\n}\n" {
		t.Fatalf("show configuration at the path: %q", out)
	}
	if out = mustShow(t, e, "show configuration | display set", "operational"); !strings.Contains(out, "set "+natIfaceRule+" then source-nat interface\n") {
		t.Fatalf("display set:\n%s", out)
	}

	// An address replaces the interface; rollback brings the interface back.
	executeAll(t, e, "set "+natIfaceRule+" then source-nat address 198.51.100.9", "commit")
	if n := dp.applied.NATRules[0]; n.TranslateSourceInterface || n.TranslateSource != "198.51.100.9" {
		t.Fatalf("after the address: %+v", n)
	}
	executeAll(t, e, "rollback 1", "commit")
	if n := dp.applied.NATRules[0]; !n.TranslateSourceInterface || n.TranslateSource != "" {
		t.Fatalf("after rollback: %+v", n)
	}

	// What show configuration prints loads back without a change.
	text := mustShow(t, e, "show configuration", "operational")
	if _, err := e.LoadFor("", "load override", text); err != nil {
		t.Fatalf("load override: %v", err)
	}
	if out := mustShow(t, e, "show | compare", "configure"); strings.TrimSpace(out) != "No changes." {
		t.Fatalf("load override of show configuration left a difference:\n%s", out)
	}
}

func TestSourceNATInterfaceCommitRejectsARuleOutsideARuleSet(t *testing.T) {
	dp := &fakeDP{}
	e := natIfaceEngine(t, dp)
	executeAll(t, e, "set "+natIfaceRule+" then source-nat interface", "commit")
	calls := dp.applyCalls
	if _, err := e.Execute("set security nat snat flat from-zone trust to-zone untrust translate source interface", "configure"); err == nil {
		if _, err := e.Execute("commit", "configure"); err == nil {
			t.Fatal("a flat rule with the word interface as its address was committed")
		}
	}
	if dp.applyCalls != calls {
		t.Fatal("the rejected configuration reached the data plane")
	}
}

func TestTraceOfSourceNATInterface(t *testing.T) {
	dp := &fakeDP{}
	e := natIfaceEngine(t, dp)
	executeAll(t, e, "set "+natIfaceRule+" then source-nat interface", "commit")
	const query = "show security flow trace from-zone trust to-zone untrust protocol tcp source 192.0.2.10 source-port 40000 destination 203.0.113.5 destination-port 443"
	const unnamed = "NAT prediction: rule=r1 kind=snat source=interface"

	// The configuration has addresses for the interface, but it is the data
	// plane that knows which one the interface has.
	if out := mustShow(t, e, query, "operational"); !strings.Contains(out, unnamed) {
		t.Fatalf("trace without a report of the data plane:\n%s", out)
	}

	// One interface in the output zone: the address the data plane reports,
	// which is not the lowest of the configuration here.
	reporting := &natIfaceDP{fakeDP: dp, status: dataplane.SourceNATInterfaceStatus{
		Interfaces: []dataplane.SourceNATInterface{{Interface: "host-eth2", Zone: "untrust", Address: "198.51.100.2"}},
	}}
	e.DP = reporting
	out := mustShow(t, e, query, "operational")
	if !strings.Contains(out, "NAT prediction: rule=r1 kind=snat source=198.51.100.2") {
		t.Fatalf("trace with one output interface:\n%s", out)
	}
	// A session that was given another address of the interface is not a
	// mismatch.
	dp.sessions = []dataplane.Session{{
		Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "203.0.113.5", DstPort: "443",
		Rule: "trust/untrust/allow", TransSrc: "198.51.100.20", TransSrcPort: "1024",
	}}
	if out := mustShow(t, e, query, "operational"); !strings.Contains(out, "Observed match: yes") {
		t.Fatalf("a session with an earlier address:\n%s", out)
	}
	dp.sessions = nil
	// The candidate is not what the data plane runs.
	if out := mustShow(t, e, query, "configure"); !strings.Contains(out, unnamed) {
		t.Fatalf("trace of the candidate:\n%s", out)
	}
	// An interface without an address, and a query that fails.
	reporting.status.Interfaces[0].Address = ""
	if out := mustShow(t, e, query, "operational"); !strings.Contains(out, unnamed) {
		t.Fatalf("trace without an address:\n%s", out)
	}
	reporting.status.Interfaces[0].Address = "198.51.100.2"
	reporting.err = errors.New("vppctl: connection refused")
	if out := mustShow(t, e, query, "operational"); !strings.Contains(out, unnamed) {
		t.Fatalf("trace with a failed query:\n%s", out)
	}
	reporting.err = nil

	// A second interface: the route decides, so the trace names no address
	// and accepts the address of the session it observes.
	executeAll(t, e,
		"set security zones security-zone untrust interfaces host-eth3",
		"set interfaces host-eth3 unit 0 family inet address 203.0.113.1/24",
		"commit",
	)
	reporting.status.Interfaces = append(reporting.status.Interfaces,
		dataplane.SourceNATInterface{Interface: "host-eth3", Zone: "untrust", Address: "203.0.113.1"})
	dp.sessions = []dataplane.Session{{
		Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "203.0.113.5", DstPort: "443",
		Rule: "trust/untrust/allow", TransSrc: "203.0.113.1", TransSrcPort: "1024",
	}}
	out = mustShow(t, e, query, "operational")
	if !strings.Contains(out, unnamed) {
		t.Fatalf("trace with two output interfaces:\n%s", out)
	}
	if !strings.Contains(out, "translated-source=203.0.113.1:1024") || strings.Contains(out, "differs from prediction") {
		t.Fatalf("the observed session was not accepted:\n%s", out)
	}
}

// natIfaceDP is a data plane that reports the addresses of source-nat
// interface, as the VPP plugin does.
type natIfaceDP struct {
	*fakeDP
	status dataplane.SourceNATInterfaceStatus
	err    error
}

func (d *natIfaceDP) SourceNATInterfaces() (dataplane.SourceNATInterfaceStatus, error) {
	return d.status, d.err
}

func TestShowSecurityNATListsTheInterfaceAddresses(t *testing.T) {
	dp := &fakeDP{}
	e := natIfaceEngine(t, dp)
	const heading = "Source NAT interface addresses:"

	// No rule uses the interface: nothing is added to the answer.
	executeAll(t, e, "set "+natIfaceRule+" then source-nat address 198.51.100.9", "commit")
	if out := mustShow(t, e, "show security nat", "operational"); strings.Contains(out, heading) {
		t.Fatalf("the addresses are listed without a rule that uses them:\n%s", out)
	}

	// A data plane that cannot tell says so instead of showing nothing.
	executeAll(t, e, "set "+natIfaceRule+" then source-nat interface", "commit")
	out := mustShow(t, e, "show security nat", "operational")
	if !strings.Contains(out, heading+"\n  not reported by this data plane\n") {
		t.Fatalf("a data plane without the report:\n%s", out)
	}

	reporting := &natIfaceDP{fakeDP: dp, status: dataplane.SourceNATInterfaceStatus{
		Interfaces: []dataplane.SourceNATInterface{
			{Interface: "host-eth2", Zone: "untrust", Address: "198.51.100.3"},
			{Interface: "host-eth3", Zone: "untrust"},
		},
		NoAddressDrops: 7,
	}}
	e.DP = reporting
	out = mustShow(t, e, "show security nat", "operational")
	for _, want := range []string{
		heading + "\nINTERFACE  ZONE     ADDRESS\n",
		"host-eth2  untrust  198.51.100.3\n",
		"host-eth3  untrust  none (packets are dropped)\n",
		"Packets dropped without an interface address: 7\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("show security nat lacks %q:\n%s", want, out)
		}
	}

	reporting.err = errors.New("vppctl: connection refused")
	out = mustShow(t, e, "show security nat", "operational")
	if !strings.Contains(out, heading+"\n  unavailable: vppctl: connection refused\n") {
		t.Fatalf("a failed query:\n%s", out)
	}
}
