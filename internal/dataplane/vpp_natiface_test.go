package dataplane

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseVPPShowNATInterfaceAndSourceNATInterfaces(t *testing.T) {
	out := "NATIF host-ens20 untrust 10.10.2.1\nNATIF host-ens21.7 untrust -\nNATIF_DROPS 12\n"
	want := SourceNATInterfaceStatus{
		Interfaces: []SourceNATInterface{
			{Interface: "host-ens20", Zone: "untrust", Address: "10.10.2.1"},
			{Interface: "host-ens21.7", Zone: "untrust"},
		},
		NoAddressDrops: 12,
	}
	st, ok := ParseVPPShowNATInterface(out)
	if !ok || !reflect.DeepEqual(st, want) {
		t.Fatalf("parse: %+v %v", st, ok)
	}
	d := &VPPDataPlane{VppctlPath: "vppctl"}
	var calls []string
	d.Runner = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte(out), nil
	}
	got, err := d.SourceNATInterfaces()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("SourceNATInterfaces: %+v %v", got, err)
	}
	if len(calls) != 1 || calls[0] != "vppctl arca-fw show nat-interface" {
		t.Fatalf("unexpected command: %v", calls)
	}
}

func TestParseVPPShowNATInterfaceRejectsWhatIsNotAnAnswer(t *testing.T) {
	// No rule translates to an interface: the answer is the counter alone.
	st, ok := ParseVPPShowNATInterface("NATIF_DROPS 0\n")
	if !ok || len(st.Interfaces) != 0 || st.NoAddressDrops != 0 {
		t.Fatalf("empty answer: %+v %v", st, ok)
	}
	for _, out := range []string{
		"",
		"usage: arca-fw show config-digest|rules|sessions\n",
		"NATIF host-ens20 untrust 10.10.2.1\n",
		"NATIF host-ens20 untrust not-an-address\nNATIF_DROPS 0\n",
		"NATIF host-ens20 untrust 2001:db8::1\nNATIF_DROPS 0\n",
		"NATIF_DROPS many\n",
	} {
		if st, ok := ParseVPPShowNATInterface(out); ok {
			t.Errorf("%q parsed as an answer: %+v", out, st)
		}
	}
	// A plugin without the command answers with its usage text.
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(string, ...string) ([]byte, error) {
		return []byte("usage: arca-fw show config-digest|rules|sessions|qos\n"), nil
	}}
	if _, err := d.SourceNATInterfaces(); err == nil {
		t.Fatal("SourceNATInterfaces accepted the usage text")
	}
}
