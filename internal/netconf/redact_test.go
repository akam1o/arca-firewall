package netconf

import (
	"io"
	"log"
	"strings"
	"testing"
)

func TestNETCONFGetConfigRedactsSecrets(t *testing.T) {
	eng := newFakeEngine(testConfig())
	srv := NewServer(Config{}, eng, log.New(io.Discard, "", 0))
	reply := doNetconfRPC(srv, `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><get-config><source><running/></source></get-config></rpc>`)
	if !strings.Contains(reply, `name="site_b"`) {
		t.Fatalf("get-config missing non-secret profile: %s", reply)
	}
	if strings.Contains(reply, "test-psk-12345") {
		t.Fatalf("get-config leaked pre-shared key: %s", reply)
	}
	// Full edit-config still accepts secrets and can restore them.
	c := testConfig()
	cfgXML, err := marshalConfigXML(c)
	if err != nil {
		t.Fatal(err)
	}
	reply = doNetconfRPC(srv, `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><edit-config><target><candidate/></target>`+cfgXML+`</edit-config></rpc>`)
	if !strings.Contains(reply, "<ok/>") {
		t.Fatalf("edit-config with secrets failed: %s", reply)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.candidate.IPsecProfiles) != 1 || eng.candidate.IPsecProfiles[0].PreSharedKey != "test-psk-12345" {
		t.Fatalf("edit-config did not store secret: %+v", eng.candidate.IPsecProfiles)
	}
}
