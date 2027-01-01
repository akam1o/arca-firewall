package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestVPPCoverageHooksAndDocumentation(t *testing.T) {
	srcData, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(srcData)
	for _, want := range []string{
		"arca_fw_prerouting_fn", "arca_fw_postrouting_fn",
		"arca_fw_prerouting_v6_fn", "arca_fw_postrouting_v6_fn",
		"arca_fw_l2_ip4_fn", "arca_fw_l2_ip6_fn",
		"clib_spinlock_lock (&sh->lock)", "clib_spinlock_lock (&fw_main.hash_lock)",
		"clib_spinlock_lock (&fw_main.nat_port_lock)", "qos_apply",
		"inline_verdict_allow", "clib_spinlock_lock (&fw_main.qos_lock)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing coverage hook %q", want)
		}
	}
	docData, err := os.ReadFile("../../docs/vpp-coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(docData)
	for _, want := range []string{
		"Routed IPv4", "Routed IPv6", "Bridged IPv4", "Bridged IPv6",
		"**0 (main thread only), 1, 2 and 4**", "hash_lock", "nat_port_lock",
		"inline_verdict_allow", "queue-based shaping", "scripts/vpp-performance-baseline.sh",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("vpp coverage doc missing %q", want)
		}
	}
}
