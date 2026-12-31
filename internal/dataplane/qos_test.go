package dataplane

import (
	"os"
	"strings"
	"testing"
)

func TestRenderVPPConfigQoSAndPluginHooks(t *testing.T) {
	c := sampleConfig(t)
	for _, args := range [][]string{
		{"class-of-service", "line-rate", "1000"},
		{"class-of-service", "default-forwarding-class", "best-effort"},
		{"class-of-service", "forwarding-class", "best-effort", "queue", "0", "priority", "0", "dscp", "10", "rate", "200", "burst", "8000", "queue-limit", "6000"},
		{"class-of-service", "forwarding-class", "voice", "queue", "1", "priority", "7", "dscp", "46", "police-rate", "500", "police-burst", "4000"},
		{"class-of-service", "classifier", "bulk-tcp", "protocol", "tcp", "destination-port", "443", "source-address", "192.0.2.0/24", "forwarding-class", "best-effort"},
		{"class-of-service", "classifier", "voice-udp", "protocol", "udp", "destination-port", "5060", "dscp", "0", "forwarding-class", "voice"},
	} {
		if err := c.Set(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := RenderVPPConfig(c)
	for _, want := range []string{
		"QOS_LINE 1000",
		"QOS_DEFAULT best-effort",
		"QOS_CLASS best-effort 0 0 10 200 8000 0 0 6000",
		"QOS_CLASS voice 1 7 46 0 0 500 4000 65536",
		"QOS_CLASSIFIER bulk-tcp tcp 443 192.0.2.0/24 any -1 best-effort",
		"QOS_CLASSIFIER voice-udp udp 5060 any any 0 voice",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("vpp config missing %q:\n%s", want, out)
		}
	}
	// Plugin source hooks verify QoS parsing, marking/policing and status.
	data, err := os.ReadFile("../../vpp-plugin/arca_fw.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		"QOS_CLASS", "QOS_CLASSIFIER", "QOS_LINE", "QOS_DEFAULT",
		"qos_apply", "ip4->type_of_service", "police_tokens", "show_qos",
		"show qos", "clib_spinlock_init (&fw_main.qos_lock)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("vpp plugin missing QoS hook %q", want)
		}
	}
}
