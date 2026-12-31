package gnmi_test

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/akam1o/arca-firewall/internal/config"
	gnmisrv "github.com/akam1o/arca-firewall/internal/gnmi"
)

type fakeEngine struct {
	cfg      config.Config
	hash     string
	revision int
	applies  int
	lastUser string
}

func (f *fakeEngine) GNMIConfig(author string) (config.Config, string, int, error) {
	f.lastUser = author
	return f.cfg.Clone(), f.hash, f.revision, nil
}

func (f *fakeEngine) GNMIApply(author string, mutate func(*config.Config) error, comment string) (bool, string, int, error) {
	f.lastUser = author
	next := f.cfg.Clone()
	if err := mutate(&next); err != nil {
		return false, "", 0, err
	}
	next.EnsureDefaults()
	next.Normalize()
	if err := next.Validate(); err != nil {
		return false, "", 0, err
	}
	old, _ := f.cfg.Marshal()
	nw, _ := next.Marshal()
	if string(old) == string(nw) {
		return false, f.hash, f.revision, nil
	}
	f.cfg = next
	f.applies++
	f.revision++
	f.hash = "hash-" + string(rune('0'+f.revision))
	return true, f.hash, f.revision, nil
}

func startGNMI(t *testing.T, eng *fakeEngine) (gnmi.GNMIClient, func()) {
	t.Helper()
	srv := gnmisrv.NewServer("127.0.0.1:0", eng, log.New(io.Discard, "", 0))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		_ = srv.Close()
		t.Fatal(err)
	}
	return gnmi.NewGNMIClient(conn), func() {
		_ = conn.Close()
		_ = srv.Close()
	}
}

func path(elems ...string) *gnmi.Path {
	return &gnmi.Path{Element: elems}
}

func jsonVal(v any) *gnmi.TypedValue {
	b, _ := json.Marshal(v)
	return &gnmi.TypedValue{Value: &gnmi.TypedValue_JsonIetfVal{JsonIetfVal: b}}
}

func TestGNMICapabilitiesGetSetIdempotentAndDelete(t *testing.T) {
	cfg := config.NewDefault()
	cfg.Zones = []string{"trust", "untrust"}
	cfg.Interfaces = map[string]string{"eth1": "trust", "eth2": "untrust"}
	cfg.Policies = []config.Policy{{Name: "allow-web", FromZone: "trust", ToZone: "untrust", Protocol: "tcp", DestinationPort: 80, Action: "permit"}}
	cfg.Normalize()
	eng := &fakeEngine{cfg: cfg, hash: "hash-1", revision: 1}
	client, stop := startGNMI(t, eng)
	defer stop()
	ctx := context.Background()

	caps, err := client.Capabilities(ctx, &gnmi.CapabilityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.SupportedModels) != 1 || caps.SupportedModels[0].Name != "arca-firewall" || caps.SupportedModels[0].Version != "2026-12-31" {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	hasJSON := false
	for _, enc := range caps.SupportedEncodings {
		if enc == gnmi.Encoding_JSON_IETF {
			hasJSON = true
		}
	}
	if !hasJSON {
		t.Fatalf("JSON_IETF encoding not advertised: %v", caps.SupportedEncodings)
	}

	get, err := client.Get(ctx, &gnmi.GetRequest{Path: []*gnmi.Path{path("zones", "trust")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(get.Notification) != 1 || !strings.Contains(string(get.Notification[0].Update[0].Val.GetJsonIetfVal()), `"exists":true`) {
		t.Fatalf("unexpected zone get: %+v", get)
	}

	set, err := client.Set(ctx, &gnmi.SetRequest{Update: []*gnmi.Update{{Path: path("zones", "dmz"), Val: jsonVal("dmz")}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Response) != 1 || set.Response[0].Op != gnmi.UpdateResult_UPDATE || eng.applies != 1 || eng.revision != 2 {
		t.Fatalf("zone set: %+v applies=%d rev=%d", set, eng.applies, eng.revision)
	}
	found := false
	for _, z := range eng.cfg.Zones {
		if z == "dmz" {
			found = true
		}
	}
	if !found {
		t.Fatalf("zone not applied: %v", eng.cfg.Zones)
	}
	// Idempotent reapply of the same zone is a no-op.
	set, err = client.Set(ctx, &gnmi.SetRequest{Update: []*gnmi.Update{{Path: path("zones", "dmz"), Val: jsonVal("dmz")}}})
	if err != nil {
		t.Fatal(err)
	}
	if eng.applies != 1 || eng.revision != 2 {
		t.Fatalf("idempotent set changed state: applies=%d rev=%d", eng.applies, eng.revision)
	}

	// Set policy via JSON_IETF value.
	policy := map[string]any{"protocol": "tcp", "destination_port": 443, "source_address": "192.0.2.0/24", "action": "permit", "inspect": true}
	if _, err := client.Set(ctx, &gnmi.SetRequest{Replace: []*gnmi.Update{{Path: path("policies", "trust", "dmz", "allow-https"), Val: jsonVal(policy)}}}); err != nil {
		t.Fatal(err)
	}
	if eng.applies != 2 {
		t.Fatalf("policy set did not apply: applies=%d", eng.applies)
	}
	foundPolicy := false
	for _, p := range eng.cfg.Policies {
		if p.Key() == "trust/dmz/allow-https" && p.DestinationPort == 443 && p.Inspect {
			foundPolicy = true
		}
	}
	if !foundPolicy {
		t.Fatalf("policy not applied: %+v", eng.cfg.Policies)
	}
	get, err = client.Get(ctx, &gnmi.GetRequest{Path: []*gnmi.Path{path("policies", "trust", "dmz", "allow-https")}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(get.Notification[0].Update[0].Val.GetJsonIetfVal()), `"allow-https"`) {
		t.Fatalf("policy get: %+v", get)
	}
	// Delete policy and zone.
	if _, err := client.Set(ctx, &gnmi.SetRequest{Delete: []*gnmi.Path{path("policies", "trust", "dmz", "allow-https"), path("zones", "dmz")}}); err != nil {
		t.Fatal(err)
	}
	if eng.applies != 3 {
		t.Fatalf("delete did not apply: applies=%d", eng.applies)
	}
	for _, p := range eng.cfg.Policies {
		if p.Key() == "trust/dmz/allow-https" {
			t.Fatalf("policy still present: %+v", eng.cfg.Policies)
		}
	}
	for _, z := range eng.cfg.Zones {
		if z == "dmz" {
			t.Fatalf("zone still present: %v", eng.cfg.Zones)
		}
	}
	// Invalid path returns InvalidArgument.
	_, err = client.Set(ctx, &gnmi.SetRequest{Update: []*gnmi.Update{{Path: path("bogus"), Val: jsonVal("x")}}})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid path code = %v err=%v", status.Code(err), err)
	}
}

func TestGNMISubscribeOnceAndFullConfigGet(t *testing.T) {
	cfg := config.NewDefault()
	cfg.Zones = []string{"trust"}
	cfg.Normalize()
	eng := &fakeEngine{cfg: cfg, hash: "hash-1", revision: 1}
	client, stop := startGNMI(t, eng)
	defer stop()
	ctx := context.Background()
	stream, err := client.Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&gnmi.SubscribeRequest{Request: &gnmi.SubscribeRequest_Subscribe{Subscribe: &gnmi.SubscriptionList{
		Mode:         gnmi.SubscriptionList_ONCE,
		Subscription: []*gnmi.Subscription{{Path: path("zones")}},
	}}}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetUpdate() == nil || !strings.Contains(string(resp.GetUpdate().Update[0].Val.GetJsonIetfVal()), "trust") {
		t.Fatalf("subscribe update: %+v", resp)
	}
	syncResp, err := stream.Recv()
	if err != nil || !syncResp.GetSyncResponse() {
		t.Fatalf("subscribe sync: %+v err=%v", syncResp, err)
	}
	get, err := client.Get(ctx, &gnmi.GetRequest{Path: []*gnmi.Path{path("config")}})
	if err != nil || len(get.Notification) != 1 || !strings.Contains(string(get.Notification[0].Update[0].Val.GetJsonIetfVal()), `"zones"`) {
		t.Fatalf("full config get: %+v err=%v", get, err)
	}
}
