package dataplane

import (
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

func TestScreenProfileIsActiveWheneverItCarriesAnEnforcedOption(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options []string
		want    string
	}{
		{"land alone", []string{"tcp land"}, "SCREEN untrust edge 0 0 0 1 1"},
		{"syn flood rate", []string{"tcp syn-flood attack-threshold 200"}, "SCREEN untrust edge 200 0 0 0 1"},
		{"udp flood rate", []string{"udp flood threshold 300"}, "SCREEN untrust edge 0 0 300 0 1"},
		{"ip sweep rate", []string{"icmp ip-sweep threshold 40"}, "SCREEN untrust edge 0 40 0 0 1"},
		{"land with rates", []string{"tcp land", "tcp syn-flood attack-threshold 200", "udp flood threshold 300"}, "SCREEN untrust edge 200 0 300 1 1"},
		{"nothing the plugin acts on", []string{"icmp ping-of-death", "ip spoofing"}, "SCREEN untrust edge 0 0 0 520 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.NewDefault()
			lines := []string{"set security zones security-zone untrust"}
			for _, opt := range tc.options {
				lines = append(lines, "set security screen ids-option edge "+opt)
			}
			lines = append(lines, "set security zones security-zone untrust screen edge")
			for _, line := range lines {
				if err := c.ApplyConfigLine(line); err != nil {
					t.Fatalf("%s: %v", line, err)
				}
			}
			c.Normalize()
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, line := range strings.Split(RenderVPPConfig(c), "\n") {
				if strings.HasPrefix(line, "SCREEN ") {
					got = append(got, line)
				}
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("screen lines = %q, want %q", got, tc.want)
			}
		})
	}
}
