package netconf

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/akam1o/arca-firewall/internal/config"
)

type fakeEngine struct {
	mu          sync.Mutex
	running     config.Config
	candidate   config.Config
	pending     bool
	previous    config.Config
	commitCalls int
	lockOwner   string
	allowed     []string
	deny        map[string]bool
	authorized  []string
	audits      []string
}

func newFakeEngine(c config.Config) *fakeEngine {
	return &fakeEngine{running: c.Clone(), candidate: c.Clone()}
}
func (f *fakeEngine) EditCandidateAs(owner, author string, edit func(config.Config) (config.Config, error)) error {
	base, err := f.GetDatastore("candidate")
	if err != nil {
		return err
	}
	cfg, err := edit(base)
	if err != nil {
		return err
	}
	return f.SetCandidate(owner, cfg)
}
func (f *fakeEngine) GetDatastore(name string) (config.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch name {
	case "running":
		return f.running.Clone(), nil
	case "candidate":
		return f.candidate.Clone(), nil
	}
	return config.Config{}, fmt.Errorf("unknown datastore")
}
func (f *fakeEngine) SetCandidate(owner string, c config.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	c.EnsureDefaults()
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	f.candidate = c.Clone()
	return nil
}
func (f *fakeEngine) ValidateCandidate() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.candidate.Validate()
}
func (f *fakeEngine) Commit(owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	if err := f.candidate.Validate(); err != nil {
		return err
	}
	f.running = f.candidate.Clone()
	f.commitCalls++
	f.pending = false
	return nil
}
func (f *fakeEngine) CommitConfirmed(owner string, minutes int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	if minutes <= 0 {
		return fmt.Errorf("bad timeout")
	}
	if err := f.candidate.Validate(); err != nil {
		return err
	}
	f.previous = f.running.Clone()
	f.running = f.candidate.Clone()
	f.pending = true
	return nil
}
func (f *fakeEngine) DiscardCandidate(owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	f.candidate = f.running.Clone()
	return nil
}
func (f *fakeEngine) CancelCommit(owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	if !f.pending {
		return fmt.Errorf("no pending confirmed commit")
	}
	f.running = f.previous.Clone()
	f.candidate = f.running.Clone()
	f.pending = false
	return nil
}
func (f *fakeEngine) AcquireLock(owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	f.lockOwner = owner
	return nil
}
func (f *fakeEngine) ReleaseLock(owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockOwner == "" {
		return fmt.Errorf("configuration is not locked")
	}
	if f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	f.lockOwner = ""
	return nil
}
func (f *fakeEngine) AllowedManagementSources() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.allowed...)
}
func (f *fakeEngine) Authorize(author, action string) error {
	f.mu.Lock()
	f.authorized = append(f.authorized, author+":"+action)
	f.mu.Unlock()
	if f.deny != nil && f.deny[action] {
		return fmt.Errorf("permission denied: user %q cannot perform %q", author, action)
	}
	return nil
}
func (f *fakeEngine) RecordAudit(author, action, detail string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, author+":"+action+":"+detail)
}

func testConfig() config.Config {
	c := config.NewDefault()
	c.Hostname = "fw1"
	c.Zones = []string{"mgmt", "trust", "untrust"}
	c.Interfaces = map[string]string{"eth0": "mgmt", "host-eth1": "trust", "host-eth2": "untrust"}
	c.Policies = []config.Policy{
		{Name: "allow-ssh", FromZone: "mgmt", ToZone: "local", Protocol: "tcp", DestinationPort: 22, Action: "permit"},
		{Name: "allow-web", FromZone: "trust", ToZone: "untrust", Protocol: "tcp", DestinationPort: 443, Action: "permit"},
	}
	c.AddressBooks = map[string][]string{"corp": {"192.0.2.10/32", "192.0.2.0/24"}}
	c.Applications = map[string]config.Application{"https": {Protocol: "tcp", DestinationPort: 443}}
	c.ApplicationSets = map[string]config.ApplicationSet{"web": {Members: []string{"https"}}}
	c.NATRules = []config.NATRule{{Name: "snat1", Kind: "snat", FromZone: "trust", ToZone: "untrust", Protocol: "udp", DestinationPort: 5000, TranslateSource: "198.51.100.1"}}
	c.IPsecProfiles = []config.IPsecProfile{{Name: "site_b", Zone: "untrust", Interface: "host-eth2", LocalAddress: "192.0.2.1", RemoteAddress: "198.51.100.2", LocalTrafficSelector: "192.0.2.0/24", RemoteTrafficSelector: "10.20.0.0/24", PreSharedKey: "test-psk-12345", Initiator: true}}
	c.Suricata = config.SuricataConfig{Enabled: true, EveLog: "/var/log/suricata/test.json", BlockAlerts: true, BlockTimeout: 60}
	c.Management = &config.ManagementConfig{AllowedSources: []string{"192.0.2.0/24", "2001:db8::/32"}}
	c.Flow = config.DefaultFlow()
	c.Normalize()
	return c
}

func TestConfigXMLRoundTrip(t *testing.T) {
	c := testConfig()
	x := ConfigToXML(c)
	out := ConfigFromXML(x)
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
	a, _ := c.Marshal()
	b, _ := out.Marshal()
	if string(a) != string(b) {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", a, b)
	}
}

func TestServerSSHAndRPCs(t *testing.T) {
	dir := t.TempDir()
	// Server host key and authorized client key.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostBlock, err := ssh.MarshalPrivateKey(hostPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKeyPath := filepath.Join(dir, "hostkey")
	if err := os.WriteFile(hostKeyPath, pem.EncodeToMemory(hostBlock), 0600); err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	authKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeys, ssh.MarshalAuthorizedKey(sshPub), 0600); err != nil {
		t.Fatal(err)
	}

	eng := newFakeEngine(testConfig())
	srv := NewServer(Config{Addr: "127.0.0.1:0", HostKeyPath: hostKeyPath, AuthorizedKeysPath: authKeys}, eng, log.New(io.Discard, "", 0))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "netconf",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem("netconf"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdout)
	writer := bufio.NewWriter(stdin)
	hello, err := readMessage(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hello, "netconf:capability:candidate:1.0") {
		t.Fatalf("server hello missing candidate capability: %s", hello)
	}
	clientHello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>`
	if err := writeMessage(writer, clientHello); err != nil {
		t.Fatal(err)
	}
	rpc := func(id, body string) string {
		t.Helper()
		msg := fmt.Sprintf(`<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="%s">%s</rpc>`, id, body)
		if err := writeMessage(writer, msg); err != nil {
			t.Fatal(err)
		}
		reply, err := readMessage(reader)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}

	reply := rpc("1", `<get-config><source><running/></source></get-config>`)
	if !strings.Contains(reply, "message-id=\"1\"") || !strings.Contains(reply, "<hostname>fw1</hostname>") || !strings.Contains(reply, `name="site_b"`) {
		t.Fatalf("unexpected get-config reply: %s", reply)
	}

	// Edit candidate: change hostname and remove one policy.
	c2 := testConfig()
	c2.Hostname = "fw2"
	c2.Policies = c2.Policies[:1]
	cfgXML, err := marshalConfigXML(c2)
	if err != nil {
		t.Fatal(err)
	}
	reply = rpc("2", `<edit-config><target><candidate/></target>`+cfgXML+`</edit-config>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("edit-config failed: %s", reply)
	}
	reply = rpc("3", `<validate><source><candidate/></source></validate>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("validate failed: %s", reply)
	}
	reply = rpc("4", `<commit/>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("commit failed: %s", reply)
	}
	eng.mu.Lock()
	if eng.running.Hostname != "fw2" || len(eng.running.Policies) != 1 {
		t.Fatalf("running not updated: %+v", eng.running)
	}
	eng.mu.Unlock()

	// Invalid edit returns rpc-error.
	c3 := testConfig()
	c3.Policies = append(c3.Policies, config.Policy{Name: "bad", FromZone: "missing", ToZone: "untrust", Protocol: "tcp", DestinationPort: 80, Action: "permit"})
	badXML, _ := marshalConfigXML(c3)
	reply = rpc("5", `<edit-config><target><candidate/></target>`+badXML+`</edit-config>`)
	if !strings.Contains(reply, "<rpc-error>") || !strings.Contains(reply, "invalid-value") {
		t.Fatalf("expected invalid-value rpc-error: %s", reply)
	}

	// discard-changes resets candidate to running.
	reply = rpc("6", `<discard-changes/>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("discard failed: %s", reply)
	}
	eng.mu.Lock()
	if eng.candidate.Hostname != "fw2" {
		t.Fatalf("candidate not reset: %+v", eng.candidate)
	}
	eng.mu.Unlock()

	// confirmed commit + cancel-commit.
	reply = rpc("7", `<commit><confirmed/><confirm-timeout>5</confirm-timeout></commit>`)
	if !strings.Contains(reply, "<ok/>") || !eng.pending {
		t.Fatalf("confirmed commit failed: %s", reply)
	}
	reply = rpc("8", `<cancel-commit/>`)
	if !strings.Contains(reply, "<ok/>") || eng.pending {
		t.Fatalf("cancel-commit failed: %s", reply)
	}

	// get returns running config.
	reply = rpc("9", `<get/>`)
	if !strings.Contains(reply, "<data>") || !strings.Contains(reply, "<hostname>fw2</hostname>") {
		t.Fatalf("get failed: %s", reply)
	}

	// lock/unlock and lock conflict
	reply = rpc("10", `<lock><target><candidate/></target></lock>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("lock failed: %s", reply)
	}
	reply = rpc("11", `<unlock><target><candidate/></target></unlock>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("unlock failed: %s", reply)
	}
	eng.mu.Lock()
	eng.lockOwner = "cli-1"
	eng.mu.Unlock()
	reply = rpc("12", `<lock><target><candidate/></target></lock>`)
	if !strings.Contains(reply, "<rpc-error>") || !strings.Contains(reply, "lock-denied") {
		t.Fatalf("expected lock-denied: %s", reply)
	}
	reply = rpc("13", `<edit-config><target><candidate/></target>`+cfgXML+`</edit-config>`)
	if !strings.Contains(reply, "lock-denied") {
		t.Fatalf("expected edit-config lock-denied: %s", reply)
	}
	eng.mu.Lock()
	eng.lockOwner = ""
	eng.mu.Unlock()

	reply = rpc("14", `<close-session/>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("close-session failed: %s", reply)
	}
	_, _ = io.Copy(io.Discard, reader)
	_ = sess.Wait()
}

func TestSourceAllowed(t *testing.T) {
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1234}
	if !sourceAllowed(addr, nil) {
		t.Fatal("empty allowlist should allow all")
	}
	if !sourceAllowed(addr, []string{"192.0.2.0/24"}) {
		t.Fatal("matching CIDR should allow")
	}
	if sourceAllowed(addr, []string{"198.51.100.0/24", "2001:db8::/32"}) {
		t.Fatal("non-matching allowlist should reject")
	}
}

func TestNETCONFRBACDenied(t *testing.T) {
	eng := newFakeEngine(testConfig())
	eng.deny = map[string]bool{"set": true}
	srv := NewServer(Config{}, eng, log.New(io.Discard, "", 0))
	c2 := testConfig()
	c2.Hostname = "fw2"
	cfgXML, err := marshalConfigXML(c2)
	if err != nil {
		t.Fatal(err)
	}
	msg := `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><candidate/></target>` + cfgXML + `</edit-config></rpc>`
	reply, _ := srv.handleRPC("owner", "readonly", msg)
	if !strings.Contains(reply, "access-denied") || !strings.Contains(reply, "permission denied") {
		t.Fatalf("expected access-denied: %s", reply)
	}
	eng.mu.Lock()
	if eng.candidate.Hostname != "fw1" {
		t.Fatalf("candidate changed despite denial: %+v", eng.candidate)
	}
	eng.mu.Unlock()
}

func TestConfigXMLIPsecV021RoundTrip(t *testing.T) {
	c := testConfig()
	c.IPsecLocalKey = "/etc/arca/local.key"
	c.IPsecProfiles = []config.IPsecProfile{{
		Name: "site6", Zone: "untrust", Interface: "host-eth2",
		LocalAddress: "2001:db8:1::1", RemoteAddress: "2001:db8:2::1",
		LocalTrafficSelector: "2001:db8:10::/64", RemoteTrafficSelector: "2001:db8:20::/64",
		TrafficSelectors: []config.IPsecTrafficSelector{
			{Local: "2001:db8:10::/64", Remote: "2001:db8:20::/64"},
			{Local: "2001:db8:11::/64", Remote: "2001:db8:21::/64"},
		},
		AuthMethod: "rsa-sig", CertificateFile: "/etc/arca/peer.pem",
		DisableNATTraversal: true, UDPEncapsulation: true,
	}}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := ConfigFromXML(ConfigToXML(c))
	out.Normalize()
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
	a, _ := c.Marshal()
	b, _ := out.Marshal()
	if string(a) != string(b) {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", a, b)
	}
}

func TestConfigXMLSuricataIPSAndThreatFeedRoundTrip(t *testing.T) {
	c := testConfig()
	c.Suricata.Mode = "ips"
	c.Suricata.FailurePolicy = "drop"
	c.ThreatFeeds = map[string]config.ThreatFeed{
		"badhosts": {URL: "https://192.0.2.10/feed.txt", Interval: 120},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := ConfigFromXML(ConfigToXML(c))
	out.Normalize()
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
	a, _ := c.Marshal()
	b, _ := out.Marshal()
	if string(a) != string(b) {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", a, b)
	}
}

func TestConfigXMLRoutingRoundTrip(t *testing.T) {
	c := testConfig()
	c.Zones = []string{"backup", "mgmt", "trust", "untrust"}
	c.Interfaces["host-eth3"] = "backup"
	c.Routing = &config.RoutingConfig{
		FRR: config.FRRConfig{Enabled: true, ConfigFile: "/etc/frr/frr.conf", ReloadCommand: "/usr/lib/frr/frr-reload.py"},
		BGP: &config.BGPConfig{
			LocalAS: 65001, RouterID: "192.0.2.1",
			Neighbors: []config.BGPNeighbor{{Address: "203.0.113.2", RemoteAS: 65002, Password: "bgpsecret123", BFD: true}},
			Networks:  []config.BGPNetwork{{Prefix: "10.10.1.0/24"}},
		},
		OSPF: &config.OSPFConfig{RouterID: "192.0.2.1", Interfaces: []config.OSPFInterface{{Name: "host-eth2", Area: "0.0.0.0", BFD: true, Cost: 10}}},
		BFD:  &config.BFDConfig{Enabled: true, MinRX: 200, MinTX: 250, Multiplier: 4},
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	out := ConfigFromXML(ConfigToXML(c))
	out.Normalize()
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
	a, _ := c.Marshal()
	b, _ := out.Marshal()
	if string(a) != string(b) {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", a, b)
	}
}
