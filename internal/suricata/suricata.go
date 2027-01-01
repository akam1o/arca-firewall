// Package suricata tails Suricata EVE JSON logs and forwards alert events to
// the firewall engine.
package suricata

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Alert is a normalized Suricata EVE alert event.
type Alert struct {
	Timestamp   string
	EventType   string
	SrcIP       string
	SrcPort     int
	DstIP       string
	DstPort     int
	Proto       string
	InIface     string
	FlowID      int64
	Signature   string
	SignatureID int
	Category    string
	Severity    int
	Action      string
}

// Engine receives Suricata settings and alert events.
type Engine interface {
	SuricataSettings() config.SuricataConfig
	HandleSuricataAlert(Alert) error
}

type healthReporter interface {
	SetSuricataInspectionHealth(ok bool, reason string)
}

func (w *Watcher) reportHealth(ok bool, reason string) {
	if h, okReporter := w.engine.(healthReporter); okReporter {
		h.SetSuricataInspectionHealth(ok, reason)
	}
}

// Watcher tails the configured EVE JSON file.
type Watcher struct {
	engine   Engine
	logger   *log.Logger
	interval time.Duration

	mu          sync.Mutex
	path        string
	file        os.FileInfo
	offset      int64
	partial     string
	initialized bool

	stopCh chan struct{}
	doneCh chan struct{}
	start  sync.Once
}

// NewWatcher creates a Suricata EVE watcher.
func NewWatcher(engine Engine, logger *log.Logger) *Watcher {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-suricata: ", log.LstdFlags)
	}
	return &Watcher{engine: engine, logger: logger, interval: 500 * time.Millisecond, stopCh: make(chan struct{}), doneCh: make(chan struct{})}
}

// Start begins polling in the background.
func (w *Watcher) Start() {
	w.start.Do(func() {
		go func() {
			defer close(w.doneCh)
			ticker := time.NewTicker(w.interval)
			defer ticker.Stop()
			for {
				select {
				case <-w.stopCh:
					return
				case <-ticker.C:
					w.PollOnce()
				}
			}
		}()
	})
}

// Stop stops the background poller.
func (w *Watcher) Stop() {
	select {
	case <-w.stopCh:
		return
	default:
		close(w.stopCh)
	}
	w.start.Do(func() {})
	select {
	case <-w.doneCh:
	default:
	}
}

type eveEvent struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DstIP     string `json:"dest_ip"`
	DstPort   int    `json:"dest_port"`
	Proto     string `json:"proto"`
	InIface   string `json:"in_iface"`
	FlowID    int64  `json:"flow_id"`
	Alert     struct {
		Action      string `json:"action"`
		GID         int    `json:"gid"`
		SignatureID int    `json:"signature_id"`
		Rev         int    `json:"rev"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
}

func parseEVE(line string) (Alert, bool) {
	var ev eveEvent
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return Alert{}, false
	}
	if ev.EventType != "alert" && ev.EventType != "drop" {
		return Alert{}, false
	}
	return Alert{
		Timestamp: ev.Timestamp, EventType: ev.EventType,
		SrcIP: ev.SrcIP, SrcPort: ev.SrcPort, DstIP: ev.DstIP, DstPort: ev.DstPort,
		Proto: ev.Proto, InIface: ev.InIface, FlowID: ev.FlowID,
		Signature: ev.Alert.Signature, SignatureID: ev.Alert.SignatureID,
		Category: ev.Alert.Category, Severity: ev.Alert.Severity, Action: ev.Alert.Action,
	}, true
}

// PollOnce reads newly appended EVE lines and dispatches alerts.
func (w *Watcher) PollOnce() {
	settings := w.engine.SuricataSettings()
	if !settings.Enabled || strings.TrimSpace(settings.EveLog) == "" {
		w.mu.Lock()
		w.path = ""
		w.file = nil
		w.offset = 0
		w.partial = ""
		w.initialized = false
		w.mu.Unlock()
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if settings.EveLog != w.path {
		w.path = settings.EveLog
		w.file = nil
		w.offset = 0
		w.partial = ""
		w.initialized = false
	}
	// A FIFO substituted during rotation must not stall health reporting.
	f, err := os.OpenFile(w.path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			if !w.initialized {
				w.initialized = true
				w.offset = 0
			}
			w.reportHealth(false, "eve log not found")
			return
		}
		w.logger.Printf("open %s: %v", w.path, err)
		w.reportHealth(false, "open eve log: "+err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		w.logger.Printf("stat %s: %v", w.path, err)
		w.reportHealth(false, "stat eve log: "+err.Error())
		return
	}
	if !st.Mode().IsRegular() {
		w.reportHealth(false, "eve log is not a regular file")
		return
	}
	if w.file != nil && !os.SameFile(w.file, st) {
		w.offset = 0
		w.partial = ""
	}
	w.file = st
	if !w.initialized {
		// Existing log at startup/enable: tail from the end, do not replay old alerts.
		w.initialized = true
		w.offset = st.Size()
		w.reportHealth(true, "ok")
		return
	}
	if st.Size() < w.offset {
		// Rotated/truncated file.
		w.offset = 0
		w.partial = ""
	}
	if st.Size() == w.offset {
		w.reportHealth(true, "ok")
		return
	}
	if _, err := f.Seek(w.offset, io.SeekStart); err != nil {
		w.logger.Printf("seek %s: %v", w.path, err)
		w.reportHealth(false, "seek eve log: "+err.Error())
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		w.logger.Printf("read %s: %v", w.path, err)
		w.reportHealth(false, "read eve log: "+err.Error())
		return
	}
	w.reportHealth(true, "ok")
	w.offset += int64(len(data))
	text := w.partial + string(data)
	lines := strings.Split(text, "\n")
	w.partial = lines[len(lines)-1]
	for _, line := range lines[:len(lines)-1] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		alert, ok := parseEVE(line)
		if !ok {
			continue
		}
		if err := w.engine.HandleSuricataAlert(alert); err != nil {
			w.logger.Printf("handle suricata alert: %v", err)
		}
	}
}
