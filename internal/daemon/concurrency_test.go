package daemon

import (
	"fmt"
	"io"
	"log"
	"sync"
	"testing"
)

func TestConcurrentConfigUpdatesAndStatisticsReads(t *testing.T) {
	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	setBasic(t, e)
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var updateMu sync.Mutex
	errs := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := e.Execute("show security flow session", "operational"); err != nil {
					errs <- fmt.Errorf("session read: %w", err)
					return
				}
				if _, err := e.Execute("show security suricata", "operational"); err != nil {
					errs <- fmt.Errorf("suricata read: %w", err)
					return
				}
				if _, err := e.Metrics(); err != nil {
					errs <- fmt.Errorf("metrics read: %w", err)
					return
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				updateMu.Lock()
				cmd := fmt.Sprintf("set security policies from-zone trust to-zone untrust policy p%d match protocol tcp destination-port %d", i, 8000+i)
				if _, err := e.Execute(cmd, "configure"); err != nil {
					updateMu.Unlock()
					errs <- fmt.Errorf("edit: %w", err)
					return
				}
				if _, err := e.Execute("set security policies from-zone trust to-zone untrust policy p"+fmt.Sprint(i)+" then permit", "configure"); err != nil {
					updateMu.Unlock()
					errs <- fmt.Errorf("edit then: %w", err)
					return
				}
				if _, err := e.Execute("commit", "configure"); err != nil {
					updateMu.Unlock()
					errs <- fmt.Errorf("commit: %w", err)
					return
				}
				if _, err := e.Execute("rollback 0", "configure"); err != nil {
					updateMu.Unlock()
					errs <- fmt.Errorf("rollback: %w", err)
					return
				}
				updateMu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
