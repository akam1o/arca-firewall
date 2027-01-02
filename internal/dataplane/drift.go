package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Drift records content fingerprints only. Raw configuration may include secrets.
type Drift struct {
	Target, Expected, Actual, Error string
}

func fingerprint(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

func (d *VPPDataPlane) desiredVPP(cfg config.Config) string {
	if d.policyRoutesSynced {
		return RenderVPPConfigWithPolicyRoutes(cfg, d.policyRoutes)
	}
	return RenderVPPConfig(cfg)
}

func (d *VPPDataPlane) ConfigurationDrift(cfg config.Config) []Drift {
	v := Drift{Target: "vpp", Expected: fingerprint(d.desiredVPP(cfg))}
	raw, err := d.probe(d.VppctlPath, "arca-fw", "show", "config-digest")
	v.Actual = strings.TrimSpace(string(raw))
	if b, decodeErr := hex.DecodeString(v.Actual); err != nil || decodeErr != nil || len(b) != 32 {
		v.Actual = ""
		v.Error = "cannot read active plugin digest"
	}
	rows := []Drift{v, d.nftDrift(cfg)}
	if routingEnabled(cfg) {
		rows = append(rows, d.frrDrift(cfg)...)
	}
	return rows
}

func materialize(text string) (string, error) {
	f, err := os.CreateTemp("", "arca-diff-*")
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(text)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (d *VPPDataPlane) nftDrift(cfg config.Config) Drift {
	row := Drift{Target: "nftables"}
	// Let the kernel normalize sets, protocols and expressions in a private
	// network namespace. Stateless listing omits packet and byte counters.
	path, err := materialize(RenderLocalRuleset(cfg))
	if err != nil {
		row.Error = "cannot stage desired rules"
		return row
	}
	defer os.Remove(path)
	expected, err := d.probe("unshare", "--net", "--", "sh", "-ec", `"$1" -f "$2"; "$1" -s list table inet "$3"`, "drift", d.NftPath, path, LocalManagementTable)
	if err != nil || !strings.Contains(string(expected), "table inet "+LocalManagementTable+" {") {
		row.Error = "cannot normalize nftables in private network namespace"
		return row
	}
	row.Expected = fingerprint(string(expected))
	raw, err := d.probe(d.NftPath, "-s", "list", "table", "inet", LocalManagementTable)
	if err != nil {
		tables, listErr := d.probe(d.NftPath, "list", "tables")
		if listErr == nil && !strings.Contains(string(tables), "table inet "+LocalManagementTable+"\n") {
			row.Actual = "missing"
			return row
		}
	}
	if err != nil || !strings.Contains(string(raw), "table inet "+LocalManagementTable+" {") {
		row.Error = "cannot read managed nftables table"
		return row
	}
	row.Actual = fingerprint(string(raw))
	return row
}

func (d *VPPDataPlane) frrDrift(cfg config.Config) []Drift {
	desired := renderFRRForApply(cfg)
	file := Drift{Target: "frr-file", Expected: fingerprint(desired)}
	path := cfg.Routing.FRR.ConfigFile
	if path == "" {
		path = config.DefaultFRRConfigFile
	}
	data, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		file.Actual = "missing"
	case err != nil:
		file.Error = "cannot read managed FRR file"
	default:
		file.Actual = fingerprint(string(data))
	}
	live := Drift{Target: "frr-running", Expected: fingerprint(desired)}
	if status := d.frrCapability(cfg); !status.Available {
		live.Error = status.Reason
		return []Drift{file, live}
	}
	// Use only the packaged, read-only diff tool, never a candidate-supplied command.
	tmp, err := materialize(desired)
	if err == nil {
		defer os.Remove(tmp)
		var out []byte
		out, err = d.probe(config.DefaultFRRReloadCommand, "--test", "--log-level", "error", tmp)
		if err == nil {
			diff := strings.TrimSpace(string(out))
			switch {
			case diff == "":
				live.Actual = live.Expected
			case strings.Contains(diff, "Lines To Add") || strings.Contains(diff, "Lines To Delete"):
				live.Actual = fingerprint(diff)
			default:
				live.Error = "unrecognized FRR diff output"
			}
		}
	}
	if err != nil {
		live.Error = "cannot compare FRR running configuration"
	}
	return []Drift{file, live}
}

// ReconcileTarget only touches the selected backend. The engine serializes
// review, mutation and post-apply verification with commits.
func (d *VPPDataPlane) ReconcileTarget(cfg config.Config, target string) error {
	switch target {
	case "vpp":
		return d.loadVPPConfigMode(d.ConfigPath, d.desiredVPP(cfg), true)
	case "nftables":
		return d.applyLocal(cfg, cfg)
	case "frr":
		return d.writeRouting(cfg, cfg, true)
	}
	return fmt.Errorf("unknown reconcile target")
}
