package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestVPPPluginModuleSplitAndOwnershipDocs(t *testing.T) {
	cData, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cData), `#include "arca_fw_modules.h"`) {
		t.Error("arca_fw.c does not include arca_fw_modules.h")
	}
	for _, m := range []string{"sessions", "nat", "qos", "ips", "stats", "api"} {
		data, err := os.ReadFile("../../vpp-plugin/arca_fw_" + m + ".h")
		if err != nil {
			t.Fatalf("missing module header %s: %v", m, err)
		}
		text := string(data)
		if !strings.Contains(text, "Owner:") || !strings.Contains(text, "Locks:") || !strings.Contains(text, "Buffers:") {
			t.Errorf("module %s header lacks ownership documentation", m)
		}
	}
	docData, err := os.ReadFile("../../docs/vpp-modules.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(docData)
	for _, want := range []string{
		"| Module |", "Sessions", "NAT", "QoS", "IPS", "Statistics", "API",
		"Lock ownership", "Buffer ownership", "before/after", "vpp-performance-baseline.sh",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("vpp modules doc missing %q", want)
		}
	}
}
