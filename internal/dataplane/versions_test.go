package dataplane

import (
	"errors"
	"strings"
	"testing"
)

const showPluginsOutput = ` Plugin path is: /usr/lib/x86_64-linux-gnu/vpp_plugins

     Plugin                                   Version                          Description
  1. af_packet_plugin.so                      26.10-release                    Linux AF_PACKET Host Interface
  2. arca_fw_plugin.so                        26.10-rc1~3-g0123abc             arca-firewall stateful firewall and NAT
  3. wireguard_plugin.so                      26.10-release                    Wireguard Protocol
`

func TestVersionsFromTheRunningVPP(t *testing.T) {
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch strings.Join(args, " ") {
		case "show version":
			return []byte("vpp v26.10-release built by root on build01 at 2026-10-28T12:00:00\n"), nil
		case "show plugins":
			return []byte(showPluginsOutput), nil
		}
		return nil, errors.New("unexpected command")
	}}
	v, err := d.Versions()
	if err != nil {
		t.Fatal(err)
	}
	if v.VPP != "26.10-release" || v.Plugin != "26.10-rc1~3-g0123abc" {
		t.Fatalf("Versions = %+v", v)
	}
	if strings.Join(calls, "; ") != "vppctl show version; vppctl show plugins" {
		t.Fatalf("commands run: %v", calls)
	}
}

func TestVersionsWhenThePluginIsNotLoaded(t *testing.T) {
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "show version" {
			return []byte("vpp v26.10-release built by root on build01 at 2026-10-28T12:00:00\n"), nil
		}
		return []byte(strings.Replace(showPluginsOutput, "arca_fw_plugin.so", "other_fw_plugin.so", 1)), nil
	}}
	v, err := d.Versions()
	if err != nil {
		t.Fatal(err)
	}
	if v.VPP != "26.10-release" || v.Plugin != "" {
		t.Fatalf("Versions = %+v", v)
	}
}

func TestVersionsWhenVPPDoesNotAnswer(t *testing.T) {
	calls := 0
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(name string, args ...string) ([]byte, error) {
		calls++
		return nil, errors.New("exit status 1")
	}}
	if v, err := d.Versions(); err == nil {
		t.Fatalf("Versions = %+v without an error", v)
	}
	if calls != 1 {
		t.Fatalf("%d commands were run against a VPP that does not answer", calls)
	}
}
