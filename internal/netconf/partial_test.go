package netconf

import (
	"io"
	"log"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/yang"
)

func partialBaseConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces eth1 zone trust",
		"set interfaces eth2 zone untrust",
		"set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 80",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func doNetconfRPC(s *Server, msg string) string {
	reply, _ := s.handleRPC("nf-1", "admin", msg)
	return reply
}

func TestNETCONFHelloAdvertisesYANG(t *testing.T) {
	if !strings.Contains(serverHelloPrefix, yang.Capability()) {
		t.Fatalf("hello does not advertise YANG capability %q:\n%s", yang.Capability(), serverHelloPrefix)
	}
	if !strings.Contains(serverHelloPrefix, "urn:ietf:params:netconf:capability:candidate:1.0") {
		t.Fatal("hello missing candidate capability")
	}
}

func TestPartialEditConfigZonesPoliciesPreserveUnrelatedAndIdempotent(t *testing.T) {
	eng := newFakeEngine(partialBaseConfig(t))
	s := NewServer(Config{}, eng, log.New(io.Discard, "", 0))
	merge := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><candidate/></target><default-operation>merge</default-operation><config><zones><zone>dmz</zone></zones><policies><policy name="allow-ssh" from-zone="trust" to-zone="untrust" protocol="tcp" destination-port="22" action="permit"/></policies></config></edit-config></rpc>`
	reply := doNetconfRPC(s, merge)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("partial merge failed: %s", reply)
	}
	cand, _ := eng.GetDatastore("candidate")
	for _, want := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone dmz",
		"set security zones security-zone trust interfaces eth1",
		"set security policies from-zone trust to-zone untrust policy allow-web",
		"set security policies from-zone trust to-zone untrust policy allow-ssh match protocol tcp destination-port 22",
	} {
		if !strings.Contains(cand.RenderSet(), want) {
			t.Errorf("partial merge missing %q:\n%s", want, cand.RenderSet())
		}
	}
	// Idempotent reapply.
	first := cand.RenderSet()
	reply = doNetconfRPC(s, merge)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("idempotent merge failed: %s", reply)
	}
	cand, _ = eng.GetDatastore("candidate")
	if cand.RenderSet() != first {
		t.Fatalf("idempotent merge changed candidate:\n%s\nvs\n%s", first, cand.RenderSet())
	}
	// CLI consistency: applying equivalent commands to the same base produces the same config.
	cliCfg := partialBaseConfig(t)
	for _, line := range []string{
		"set security zones security-zone dmz",
		"set security policies from-zone trust to-zone untrust policy allow-ssh match protocol tcp destination-port 22",
		"set security policies from-zone trust to-zone untrust policy allow-ssh then permit",
	} {
		if err := cliCfg.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	cliCfg.Normalize()
	if cliCfg.RenderSet() != first {
		t.Fatalf("NETCONF partial differs from CLI:\nnetconf:\n%s\ncli:\n%s", first, cliCfg.RenderSet())
	}
	// Partial delete only specified objects; unrelated config remains.
	del := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><edit-config><target><candidate/></target><default-operation>merge</default-operation><config><zones><zone operation="delete">dmz</zone></zones><policies><policy operation="delete" name="allow-ssh" from-zone="trust" to-zone="untrust"/></policies></config></edit-config></rpc>`
	reply = doNetconfRPC(s, del)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("partial delete failed: %s", reply)
	}
	cand, _ = eng.GetDatastore("candidate")
	if strings.Contains(cand.RenderSet(), "dmz") || strings.Contains(cand.RenderSet(), "allow-ssh") {
		t.Fatalf("partial delete did not remove objects:\n%s", cand.RenderSet())
	}
	if !strings.Contains(cand.RenderSet(), "allow-web") || !strings.Contains(cand.RenderSet(), "set security zones security-zone trust") {
		t.Fatalf("partial delete removed unrelated config:\n%s", cand.RenderSet())
	}
}

func TestPartialEditConfigReplaceAndConflictRejection(t *testing.T) {
	eng := newFakeEngine(partialBaseConfig(t))
	s := NewServer(Config{}, eng, log.New(io.Discard, "", 0))
	// Container replace replaces only policies, preserving zones and interfaces.
	replace := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><candidate/></target><default-operation>merge</default-operation><config><policies operation="replace"><policy name="deny-all" from-zone="trust" to-zone="untrust" protocol="any" action="deny"/></policies></config></edit-config></rpc>`
	reply := doNetconfRPC(s, replace)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("replace policies failed: %s", reply)
	}
	cand, _ := eng.GetDatastore("candidate")
	if strings.Contains(cand.RenderSet(), "allow-web") || !strings.Contains(cand.RenderSet(), "deny-all") || !strings.Contains(cand.RenderSet(), "set security zones security-zone trust interfaces eth1") {
		t.Fatalf("replace policies changed unrelated config or kept old policy:\n%s", cand.RenderSet())
	}
	// create on existing zone is rejected as conflict.
	conflict := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><edit-config><target><candidate/></target><default-operation>merge</default-operation><config><zones><zone operation="create">trust</zone></zones></config></edit-config></rpc>`
	reply = doNetconfRPC(s, conflict)
	if !strings.Contains(reply, "data-exists") || !strings.Contains(reply, "conflict") {
		t.Fatalf("expected conflict error: %s", reply)
	}
	// delete missing policy is rejected.
	missing := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="3"><edit-config><target><candidate/></target><default-operation>merge</default-operation><config><policies><policy operation="delete" name="missing" from-zone="trust" to-zone="untrust"/></policies></config></edit-config></rpc>`
	reply = doNetconfRPC(s, missing)
	if !strings.Contains(reply, "not found") {
		t.Fatalf("expected not-found error: %s", reply)
	}
	// Legacy full replacement still works without operation/default-operation.
	legacy := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="4"><edit-config><target><candidate/></target><config><zones><zone>only</zone></zones></config></edit-config></rpc>`
	reply = doNetconfRPC(s, legacy)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("legacy full replace failed: %s", reply)
	}
	cand, _ = eng.GetDatastore("candidate")
	if strings.Join(cand.Zones, ",") != "only" {
		t.Fatalf("legacy edit-config should replace full candidate, zones=%v", cand.Zones)
	}
}
