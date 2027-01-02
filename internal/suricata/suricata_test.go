package suricata

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

type fakeEngine struct {
	settings     config.SuricataConfig
	alerts       []Alert
	healthOK     bool
	healthReason string
	healthCalls  int
}

func (f *fakeEngine) SuricataSettings() config.SuricataConfig { return f.settings }
func (f *fakeEngine) HandleSuricataAlert(a Alert) error {
	f.alerts = append(f.alerts, a)
	return nil
}
func (f *fakeEngine) SetSuricataInspectionHealth(ok bool, reason string) {
	f.healthOK = ok
	f.healthReason = reason
	f.healthCalls++
}

func TestWatcherReplacementAfterOutage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	eng := &fakeEngine{settings: config.SuricataConfig{Enabled: true, EveLog: path}}
	w := NewWatcher(eng, nil)
	w.PollOnce()
	if err := os.WriteFile(path, []byte(`{"event_type":`), 0600); err != nil {
		t.Fatal(err)
	}
	w.PollOnce()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	w.PollOnce()
	if eng.healthOK || eng.healthCalls != 3 {
		t.Fatalf("invalid log reported healthy: %+v", eng)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"event_type\":\"alert\",\"alert\":{\"signature_id\":42}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w.PollOnce()
	w.PollOnce()
	if !eng.healthOK || len(eng.alerts) != 1 || eng.alerts[0].SignatureID != 42 {
		t.Fatalf("replacement log: %+v", eng)
	}
}

func TestWatcherTailsEVELog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.json")
	eng := &fakeEngine{settings: config.SuricataConfig{Enabled: true, EveLog: path, BlockAlerts: true, BlockTimeout: 60}}
	w := NewWatcher(eng, log.New(io.Discard, "", 0))
	w.PollOnce() // path does not exist yet: initialize at offset 0
	if eng.healthOK || !strings.Contains(eng.healthReason, "not found") {
		t.Fatalf("missing eve log should report unavailable health: %+v", eng)
	}

	line1 := `{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert","src_ip":"192.0.2.10","src_port":12345,"dest_ip":"198.51.100.10","dest_port":443,"proto":"TCP","alert":{"action":"allowed","signature_id":1000001,"signature":"TEST alert","category":"Test","severity":2}}`
	if err := os.WriteFile(path, []byte(line1[:50]), 0644); err != nil {
		t.Fatal(err)
	}
	w.PollOnce()
	if len(eng.alerts) != 0 {
		t.Fatal("partial line should not be dispatched")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(line1[50:] + "\n")
	_, _ = f.WriteString(`{"event_type":"dns","src_ip":"192.0.2.10","dest_ip":"198.51.100.53"}` + "\n")
	_, _ = f.WriteString(`{"event_type":"drop","src_ip":"192.0.2.20","dest_ip":"198.51.100.10","proto":"UDP","alert":{"action":"blocked","signature_id":1000002,"signature":"DROP alert","category":"Drop","severity":1}}` + "\n")
	_ = f.Close()
	w.PollOnce()
	if len(eng.alerts) != 2 {
		t.Fatalf("expected 2 alerts, got %d: %+v", len(eng.alerts), eng.alerts)
	}
	if !eng.healthOK || eng.healthReason != "ok" {
		t.Fatalf("readable eve log should report available health: %+v", eng)
	}
	a := eng.alerts[0]
	if a.Signature != "TEST alert" || a.SrcIP != "192.0.2.10" || a.DstPort != 443 || a.Severity != 2 || a.Action != "allowed" {
		t.Fatalf("unexpected alert: %+v", a)
	}
	if eng.alerts[1].EventType != "drop" || eng.alerts[1].SignatureID != 1000002 {
		t.Fatalf("unexpected drop alert: %+v", eng.alerts[1])
	}
	// Disabled watcher ignores appended data.
	eng.settings.Enabled = false
	f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"event_type":"alert","src_ip":"192.0.2.30","dest_ip":"198.51.100.10","proto":"TCP","alert":{"action":"allowed","signature_id":1000003,"signature":"late alert","category":"Test","severity":2}}` + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	w.PollOnce()
	if len(eng.alerts) != 2 {
		t.Fatal("disabled watcher should not dispatch")
	}
}
