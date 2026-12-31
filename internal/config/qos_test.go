package config

import (
	"strings"
	"testing"
)

func TestClassOfServiceConfigParseRenderValidate(t *testing.T) {
	c := NewDefault()
	c.EnsureDefaults()
	cmds := []string{
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort queue 0 priority 0 dscp 10 rate 200 burst 8000 police-rate 300 police-burst 4000 queue-limit 6000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 source-address 192.0.2.0/24 forwarding-class voice",
	}
	for _, cmd := range cmds {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.QoS == nil || c.QoS.LineRate != 1000 || len(c.QoS.ForwardingClasses) != 2 || len(c.QoS.Classifiers) != 2 {
		t.Fatalf("QoS config: %+v", c.QoS)
	}
	bulk := c.QoS.ForwardingClasses["best-effort"]
	if bulk == nil || bulk.DSCP == nil || *bulDSCP(bulk) != 10 || bulk.Rate != 200 || bulk.PoliceRate != 300 || bulk.QueueLimit != 6000 {
		t.Fatalf("bulk class: %+v", bulk)
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set class-of-service line-rate 1000",
		"set class-of-service default-forwarding-class best-effort",
		"set class-of-service forwarding-class best-effort dscp 10 rate 200 burst 8000 police-rate 300 police-burst 4000 queue-limit 6000",
		"set class-of-service forwarding-class voice queue 1 priority 7 dscp 46",
		"set class-of-service classifier bulk-tcp protocol tcp destination-port 443 forwarding-class best-effort",
		"set class-of-service classifier voice-udp protocol udp destination-port 5060 source-address 192.0.2.0/24 forwarding-class voice",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	human := c.Render()
	for _, want := range []string{"class-of-service {", "line-rate 1000;", "forwarding-class voice {", "classifier bulk-tcp {", "forwarding-class best-effort;"} {
		if !strings.Contains(human, want) {
			t.Errorf("Render missing %q:\n%s", want, human)
		}
	}
	// Round-trip set rendering.
	c2 := NewDefault()
	c2.EnsureDefaults()
	for _, line := range strings.Split(strings.TrimSpace(set), "\n") {
		if !strings.HasPrefix(line, "set class-of-service ") {
			continue
		}
		if err := c2.Set(strings.Fields(line)[1:]); err != nil {
			t.Fatalf("replay %q: %v", line, err)
		}
	}
	c2.Normalize()
	if err := c2.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c2.QoS.ForwardingClasses["best-effort"]; got == nil || got.DSCP == nil || *got.DSCP != 10 || got.PoliceBurst != 4000 {
		t.Fatalf("round-tripped QoS: %+v", c2.QoS)
	}
	// Delete and empty cleanup.
	if err := c2.Delete([]string{"class-of-service", "classifier", "bulk-tcp"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c2.QoS.Classifiers["bulk-tcp"]; ok {
		t.Fatal("classifier not deleted")
	}
	for _, args := range [][]string{
		{"class-of-service", "classifier", "voice-udp"},
		{"class-of-service", "forwarding-class", "best-effort"},
		{"class-of-service", "forwarding-class", "voice"},
		{"class-of-service", "default-forwarding-class"},
		{"class-of-service", "line-rate"},
	} {
		if err := c2.Delete(args); err != nil {
			t.Fatalf("delete %v: %v", args, err)
		}
	}
	if c2.QoS != nil {
		t.Fatalf("empty QoS should be nil: %+v", c2.QoS)
	}
	// Validation failures.
	bad := c.Clone()
	bad.QoS.DefaultForwardingClass = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "undefined forwarding-class") {
		t.Fatalf("default class validation: %v", err)
	}
	bad = c.Clone()
	bad.QoS.Classifiers["bulk-tcp"].ForwardingClass = "missing"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "references undefined forwarding-class") {
		t.Fatalf("classifier class validation: %v", err)
	}
	bad = c.Clone()
	d := 64
	bad.QoS.ForwardingClasses["voice"].DSCP = &d
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "dscp must be 0..63") {
		t.Fatalf("dscp validation: %v", err)
	}
	bad = c.Clone()
	bad.QoS.ForwardingClasses["voice"].Queue = 8
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "queue must be 0..7") {
		t.Fatalf("queue validation: %v", err)
	}
	bad = c.Clone()
	bad.QoS.Classifiers["voice-udp"].Protocol = "icmp"
	bad.QoS.Classifiers["voice-udp"].DestinationPort = 5060
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "only valid for tcp/udp/any") {
		t.Fatalf("port validation: %v", err)
	}
}

func bulDSCP(b *ForwardingClass) *int { return b.DSCP }
