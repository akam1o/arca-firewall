package routing

import (
	"errors"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func wanMonitorConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set interfaces host-eth1 unit 0 zone trust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces host-eth3 unit 0 zone untrust",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1 probe 192.0.2.254 interval 1 failure-threshold 2 success-threshold 2 priority 10 table 1001",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 probe 198.51.100.254 interval 1 failure-threshold 2 success-threshold 2 priority 20 table 1002",
		"set routing-options policy-based-route web from-zone trust source-address 192.0.2.0/24 destination-address 203.0.113.0/24 protocol tcp destination-port 443 then wan-link wan1",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWANMonitorHealthFallbackRecoveryAndRoutes(t *testing.T) {
	c := wanMonitorConfig(t)
	m := NewWANMonitor()
	now := time.Unix(1700000000, 0)
	failWan1 := false
	probe := func(link config.WANLink) error {
		if link.Name == "wan1" && failWan1 {
			return errors.New("probe timeout")
		}
		return nil
	}
	if !m.Poll(c, now, probe) {
		t.Fatal("initial poll should change state")
	}
	st1, _ := m.State("wan1")
	st2, _ := m.State("wan2")
	if !st1.Healthy || !st2.Healthy {
		t.Fatalf("initial health: %+v %+v", st1, st2)
	}
	link, ok := m.HealthyWAN(c, "wan1")
	if !ok || link.Name != "wan1" {
		t.Fatalf("preferred WAN: %+v %v", link, ok)
	}
	pbr := m.EffectivePolicyRoutes(c)
	if len(pbr) != 1 || pbr[0].Table != 1001 || pbr[0].WANLink != "wan1" {
		t.Fatalf("initial pbr: %+v", pbr)
	}
	routes := m.RouteEntries(c)
	if len(routes) != 1 || routes[0].Prefix != "0.0.0.0/0" || len(routes[0].Paths) != 3 {
		t.Fatalf("initial WAN routes: %+v", routes)
	}
	if routes[0].Paths[0].Interface != "host-eth2" || routes[0].Paths[0].Table != 0 {
		t.Fatalf("main default path should use wan1: %+v", routes[0].Paths)
	}
	// Two failures within threshold keep wan1 healthy.
	failWan1 = true
	now = now.Add(2 * time.Second)
	m.Poll(c, now, probe)
	if st, _ := m.State("wan1"); !st.Healthy || st.ConsecutiveFailures != 1 {
		t.Fatalf("first failure: %+v", st)
	}
	now = now.Add(2 * time.Second)
	if !m.Poll(c, now, probe) {
		t.Fatal("second failure should change health")
	}
	if st, _ := m.State("wan1"); st.Healthy {
		t.Fatalf("wan1 should be down: %+v", st)
	}
	pbr = m.EffectivePolicyRoutes(c)
	if len(pbr) != 1 || pbr[0].Table != 1002 || pbr[0].WANLink != "wan2" {
		t.Fatalf("fallback pbr: %+v", pbr)
	}
	routes = m.RouteEntries(c)
	if routes[0].Paths[0].Interface != "host-eth3" || routes[0].Paths[0].Table != 0 {
		t.Fatalf("main default path should fail over to wan2: %+v", routes[0].Paths)
	}
	foundWan1Table := false
	for _, p := range routes[0].Paths {
		if p.Interface == "host-eth2" && p.Table == 1001 {
			foundWan1Table = true
		}
	}
	if !foundWan1Table {
		t.Fatalf("per-WAN table route for established sessions missing: %+v", routes[0].Paths)
	}
	// Recovery requires success-threshold 2.
	failWan1 = false
	now = now.Add(2 * time.Second)
	m.Poll(c, now, probe)
	if st, _ := m.State("wan1"); st.Healthy {
		t.Fatalf("wan1 should still be down after one success: %+v", st)
	}
	now = now.Add(2 * time.Second)
	m.Poll(c, now, probe)
	if st, _ := m.State("wan1"); !st.Healthy {
		t.Fatalf("wan1 should recover: %+v", st)
	}
	pbr = m.EffectivePolicyRoutes(c)
	if pbr[0].Table != 1001 {
		t.Fatalf("recovered pbr: %+v", pbr)
	}
}

func TestWANMonitorDisabledAndNoProbeLinks(t *testing.T) {
	c := config.NewDefault()
	for _, line := range []string{
		"set security zones security-zone untrust",
		"set interfaces host-eth2 unit 0 zone untrust",
		"set interfaces host-eth3 unit 0 zone untrust",
		"set routing-options wan-link wan1 interface host-eth2 gateway 198.51.100.1",
		"set routing-options wan-link wan2 interface host-eth3 gateway 203.0.113.1 disabled",
	} {
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	m := NewWANMonitor()
	m.Poll(c, time.Unix(1700000000, 0), func(config.WANLink) error { t.Fatal("disabled/no-probe link should not probe"); return nil })
	st1, _ := m.State("wan1")
	st2, _ := m.State("wan2")
	if !st1.Healthy || st2.Healthy || st2.LastError != "disabled" {
		t.Fatalf("states: %+v %+v", st1, st2)
	}
	routes := m.RouteEntries(c)
	if len(routes) != 1 || len(routes[0].Paths) != 2 || routes[0].Paths[0].Interface != "host-eth2" || routes[0].Paths[1].Interface != "host-eth2" {
		t.Fatalf("routes should only contain enabled WAN: %+v", routes)
	}
}
