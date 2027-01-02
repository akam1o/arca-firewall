package dataplane

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

const (
	testPSK       = "Sup3r/Secret+PSK=="
	testWGPrivate = "aPrivateKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	testWGPeerPSK = "aPeerSharedKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	testWGPeerPub = "aPeerPublicKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	// failingCommand accepts "ikev2 profile add" and fails everything else,
	// repeating its whole command line on both output streams.
	failingCommand = "#!/bin/sh\ncase \"$*\" in 'ikev2 profile add '*) exit 0 ;; esac\n" +
		"echo \"vppctl: cannot run: $*\" >&2\necho \"partial: $*\"\nexit 1\n"
)

func secretTestProfile() config.IPsecProfile {
	return config.IPsecProfile{
		Name: "site-a", Interface: "eth1", LocalAddress: "198.51.100.1", RemoteAddress: "203.0.113.1",
		LocalTrafficSelector: "10.1.0.0/24", RemoteTrafficSelector: "10.2.0.0/24",
		PreSharedKey: testPSK,
	}
}

func secretTestWireGuard() config.WireGuardInterface {
	return config.WireGuardInterface{
		Name: "wg0", ListenPort: 51820, PrivateKey: testWGPrivate, SourceAddress: "198.51.100.1", Address: "10.9.0.1/24",
		Peers: map[string]*config.WireGuardPeer{"branch": {
			Name: "branch", PublicKey: testWGPeerPub, PreSharedKey: testWGPeerPSK,
			Endpoint: "203.0.113.9", EndpointPort: 51820, AllowedIPs: []string{"10.9.0.2/32"},
		}},
	}
}

func failingVppctl(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vppctl")
	if err := os.WriteFile(path, []byte(failingCommand), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertNoSecret(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Errorf("%s contains the secret %q:\n%s", what, secret, text)
		}
	}
}

func TestFailedIKEv2AuthCommandDoesNotReportPreSharedKey(t *testing.T) {
	d := &VPPDataPlane{VppctlPath: failingVppctl(t)}
	err := d.configureIPsecProfile(secretTestProfile())
	if err == nil {
		t.Fatal("expected the auth step to fail")
	}
	assertNoSecret(t, "error", err.Error(), testPSK)
	for _, want := range []string{"ikev2 profile set site-a auth shared-key-mic string " + redactedValue, "exit status 1", "cannot run"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}

func TestFailedVppctlProcessErrorHidesSecretArguments(t *testing.T) {
	d := &VPPDataPlane{VppctlPath: failingVppctl(t)}

	// The process receives the real value; the error and the returned output
	// carry the placeholder in its place.
	out, err := d.vppctlLine(newCommandLine("ikev2", "profile", "set", "site-a", "auth", "shared-key-mic", "string").addSecret(testPSK))
	if err == nil {
		t.Fatal("expected a failure")
	}
	assertNoSecret(t, "error", err.Error(), testPSK)
	assertNoSecret(t, "output", out, testPSK)
	want := d.VppctlPath + " ikev2 profile set site-a auth shared-key-mic string " + redactedValue + ": exit status 1: vppctl: cannot run: ikev2 profile set site-a auth shared-key-mic string " + redactedValue
	if err.Error() != want {
		t.Errorf("error = %q\nwant    %q", err, want)
	}
	if out != "partial: ikev2 profile set site-a auth shared-key-mic string "+redactedValue {
		t.Errorf("output = %q", out)
	}

	err = d.createWireGuardInterface(secretTestWireGuard())
	if err == nil {
		t.Fatal("expected wireguard create to fail")
	}
	assertNoSecret(t, "error", err.Error(), testWGPrivate)
	if !strings.Contains(err.Error(), "wireguard create listen-port 51820 private-key "+redactedValue+" src 198.51.100.1") {
		t.Errorf("error does not show the command with the key replaced:\n%v", err)
	}

	// A command without secret arguments is reported in full.
	_, err = d.vppctl("set", "interface", "state", "wg0", "up")
	if err == nil || !strings.Contains(err.Error(), "set interface state wg0 up: exit status 1") {
		t.Errorf("plain command error = %v", err)
	}
}

func TestSecretArgumentsReachVppctlUnchanged(t *testing.T) {
	var calls []string
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: func(name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if len(args) > 1 && args[0] == "wireguard" && args[1] == "create" {
			return []byte("wg0\n"), nil
		}
		return nil, nil
	}}
	if err := d.configureIPsecProfile(secretTestProfile()); err != nil {
		t.Fatal(err)
	}
	if err := d.createWireGuardInterface(secretTestWireGuard()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"ikev2 profile set site-a auth shared-key-mic string " + testPSK,
		"wireguard create listen-port 51820 private-key " + testWGPrivate + " src 198.51.100.1",
		"wireguard peer add wg0 preshared-key " + testWGPeerPSK + " public-key " + testWGPeerPub + " endpoint 203.0.113.9 allowed-ip 10.9.0.2/32 dst-port 51820",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing command %q in:\n%s", want, joined)
		}
	}
}

func TestVPPRefusalEchoingSecretIsScrubbed(t *testing.T) {
	// VPP repeats the unparsed input in its refusal, and a Runner error may
	// repeat the whole command line.
	echo := func(fail bool) func(string, ...string) ([]byte, error) {
		return func(name string, args ...string) ([]byte, error) {
			line := strings.Join(args, " ")
			if len(args) > 1 && args[0] == "ikev2" && args[1] == "profile" && args[2] == "add" {
				return nil, nil
			}
			if fail {
				return nil, fmt.Errorf("%s %s: exit status 1", name, line)
			}
			return []byte("ikev2 profile set: parse error: '" + line + "'\n"), nil
		}
	}
	for _, fail := range []bool{false, true} {
		d := &VPPDataPlane{VppctlPath: "vppctl", Runner: echo(fail)}
		err := d.configureIPsecProfile(secretTestProfile())
		if err == nil {
			t.Fatalf("fail=%v: expected an error", fail)
		}
		assertNoSecret(t, "ipsec error", err.Error(), testPSK)
		if !strings.Contains(err.Error(), "shared-key-mic string "+redactedValue) {
			t.Errorf("fail=%v: error lost the command context:\n%v", fail, err)
		}
	}

	peerFails := func(name string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(line, "wireguard create"):
			return []byte("wg0\n"), nil
		case strings.HasPrefix(line, "wireguard peer add"):
			return []byte("wireguard peer add: unknown input `" + line + "'\n"), nil
		}
		return nil, nil
	}
	d := &VPPDataPlane{VppctlPath: "vppctl", Runner: peerFails}
	err := d.createWireGuardInterface(secretTestWireGuard())
	if err == nil {
		t.Fatal("expected the peer add to fail")
	}
	assertNoSecret(t, "wireguard error", err.Error(), testWGPeerPSK)
	if !strings.Contains(err.Error(), "preshared-key "+redactedValue+" public-key "+testWGPeerPub) {
		t.Errorf("error lost the command context:\n%v", err)
	}
}

func TestCommandLineKeepsSecretPositions(t *testing.T) {
	line := newCommandLine("a", "b").addSecret("s1").add("c").addSecret("s2")
	if got := strings.Join(line.args, " "); got != "a b s1 c s2" {
		t.Fatalf("args = %q", got)
	}
	if got := strings.Join(line.shown(), " "); got != "a b "+redactedValue+" c "+redactedValue {
		t.Fatalf("shown = %q", got)
	}
	// An argument that merely equals a secret elsewhere is left alone in the
	// command, and an empty secret does not blank the text.
	line = newCommandLine("s1").addSecret("s1").addSecret("")
	if got := strings.Join(line.shown(), " "); got != "s1 "+redactedValue+" "+redactedValue {
		t.Fatalf("shown = %q", got)
	}
	if got := line.scrub("x s1 y"); got != "x "+redactedValue+" y" {
		t.Fatalf("scrub = %q", got)
	}
}
