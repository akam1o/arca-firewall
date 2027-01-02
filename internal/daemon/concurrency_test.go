package daemon

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Run with -race: CLI commits, REST applies, readers and the periodic pollers
// share one engine with no locking in the test.
func TestConcurrentCommitsAppliesReadsAndPollers(t *testing.T) {
	const (
		cliWriters, cliCommits   = 4, 6
		restWriters, restApplies = 3, 6
		readers, reads           = 6, 20
	)
	dp := &fakeDP{}
	e := setupWebRBACEngine(t, dp)
	base, err := e.GetDatastore("running")
	if err != nil {
		t.Fatal(err)
	}
	baseRevision := e.currentRevisionLocked()

	var wg sync.WaitGroup
	errs := make(chan error, cliWriters+restWriters+readers+1)
	start := make(chan struct{})
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := fn(); err != nil {
				errs <- err
			}
		}()
	}

	var want []string
	for i := 0; i < cliWriters; i++ {
		for j := 0; j < cliCommits; j++ {
			want = append(want, fmt.Sprintf("cli-%d-%d", i, j))
		}
		run(func() error {
			for j := 0; j < cliCommits; j++ {
				set := fmt.Sprintf("set policy trust untrust cli-%d-%d match protocol tcp destination-port %d then permit", i, j, 8000+10*i+j)
				for _, cmd := range []string{set, "commit"} {
					if _, err := e.ExecuteForAuthorContext("", "admin", cmd, "configure", nil); err != nil {
						return fmt.Errorf("%s: %w", cmd, err)
					}
				}
			}
			return nil
		})
	}

	var revMu sync.Mutex
	restRevisions := map[int]string{}
	for i := 0; i < restWriters; i++ {
		for j := 0; j < restApplies; j++ {
			want = append(want, fmt.Sprintf("rest-%d-%d", i, j))
		}
		run(func() error {
			for j := 0; j < restApplies; j++ {
				name := fmt.Sprintf("rest-%d-%d", i, j)
				for {
					res, err := e.RESTPartialApply("admin", "", func(cfg *config.Config) error {
						cfg.Policies = append(cfg.Policies, config.Policy{Name: name, FromZone: "trust", ToZone: "untrust", Protocol: "udp", DestinationPort: 9000 + 10*i + j, Action: "permit"})
						return nil
					}, name)
					if err != nil {
						// A CLI writer holds uncommitted changes; the API refuses to overwrite them.
						if strings.Contains(err.Error(), "configuration conflict") {
							runtime.Gosched()
							continue
						}
						return fmt.Errorf("%s: %w", name, err)
					}
					if !res.Changed {
						return fmt.Errorf("%s: apply reported no change", name)
					}
					revMu.Lock()
					other, dup := restRevisions[res.Revision]
					restRevisions[res.Revision] = name
					revMu.Unlock()
					if dup {
						return fmt.Errorf("%s and %s were both assigned revision %d", name, other, res.Revision)
					}
					break
				}
			}
			return nil
		})
	}

	for i := 0; i < readers; i++ {
		run(func() error {
			policies, revision := uint64(0), 0
			for j := 0; j < reads; j++ {
				for _, cmd := range []string{"show security flow session", "show security policies", "show configuration", "show security suricata"} {
					if _, err := e.ExecuteForAuthorContext("", "viewer", cmd, "operational", nil); err != nil {
						return fmt.Errorf("%s: %w", cmd, err)
					}
				}
				if _, err := e.Metrics(); err != nil {
					return fmt.Errorf("metrics: %w", err)
				}
				if _, err := e.WebSnapshot("viewer"); err != nil {
					return fmt.Errorf("web snapshot: %w", err)
				}
				// Policies are only ever added, so a reader must never see the
				// committed policy count or the revision go backwards.
				n := e.SNMPData()[snmpOIDPrefix+".2.6.0"].Uint
				if n < policies {
					return fmt.Errorf("committed policy count went from %d to %d", policies, n)
				}
				policies = n
				res, err := e.RESTConfig("viewer", false)
				if err != nil {
					return fmt.Errorf("REST config: %w", err)
				}
				if res.Revision < revision {
					return fmt.Errorf("revision went from %d to %d", revision, res.Revision)
				}
				revision = res.Revision
			}
			return nil
		})
	}

	run(func() error {
		for j := 0; j < reads; j++ {
			e.PollEvents()
			e.PollRouting()
			e.PollWAN()
			e.RefreshDynamic()
			e.CheckNATFailures()
			e.ExpireSuricataBlocks()
			e.ExportTelemetry()
		}
		return nil
	})

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		t.FailNow()
	}

	running, err := e.GetDatastore("running")
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := e.GetDatastore("candidate")
	if err != nil {
		t.Fatal(err)
	}
	if !sameConfig(running, candidate) {
		t.Fatalf("candidate differs from running after every writer committed:\n%s", config.Diff(running, candidate))
	}
	committed := map[string]int{}
	for _, p := range running.Policies {
		committed[p.Name]++
	}
	for _, name := range want {
		if committed[name] != 1 {
			t.Errorf("policy %s committed %d times, want 1", name, committed[name])
		}
	}
	if got, wantN := len(running.Policies), len(base.Policies)+len(want); got != wantN {
		t.Errorf("running has %d policies, want %d", got, wantN)
	}
	if got, wantSet := dp.applied.RenderSet(), running.RenderSet(); got != wantSet {
		t.Errorf("data plane holds a different configuration than running:\n%s", config.Diff(running, dp.applied))
	}
	// Each REST apply is one revision; CLI commits may batch several writers' policies.
	added := e.currentRevisionLocked() - baseRevision
	if min, max := restWriters*restApplies+1, len(want); added < min || added > max {
		t.Errorf("%d revisions recorded, want between %d and %d", added, min, max)
	}
}
