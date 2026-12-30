package daemon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// SupportBundleOptions controls optional sensitive content.
type SupportBundleOptions struct {
	IncludeSecrets  bool
	IncludeCaptures bool
}

type supportManifest struct {
	Format          string   `json:"format"`
	Version         int      `json:"version"`
	GeneratedAt     string   `json:"generated_at"`
	VersionString   string   `json:"product_version,omitempty"`
	IncludeSecrets  bool     `json:"include_secrets"`
	IncludeCaptures bool     `json:"include_captures"`
	Files           []string `json:"files"`
}

// SupportBundle returns a tar.gz diagnostic archive. Secrets and packet
// captures are excluded by default; include flags must be explicitly requested.
func (e *Engine) SupportBundle(author string, opts SupportBundleOptions) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.authorizeLocked(author, "support-bundle"); err != nil {
		return nil, err
	}
	if opts.IncludeSecrets {
		role, enabled := e.roleForAuthorLocked(author)
		if !enabled || config.RoleRank(role) < config.RoleRank("admin") {
			return nil, fmt.Errorf("permission denied: include-secrets requires admin role with RBAC enabled")
		}
	}
	return e.supportBundleLocked(opts)
}

func (e *Engine) supportBundleLocked(opts SupportBundleOptions) ([]byte, error) {
	files := map[string][]byte{}
	cfg := e.Committed.Clone()
	setText := redactSecrets(cfg.RenderSet())
	if opts.IncludeSecrets {
		setText = cfg.RenderSet()
	}
	files["config.set"] = []byte(setText)
	files["config.render"] = []byte(redactSecrets(cfg.Render()))
	status, _ := e.showStatusLocked()
	files["status.txt"] = []byte(redactSecrets(status))
	audit, _ := json.MarshalIndent(e.AuditLog, "", "  ")
	files["audit.json"] = []byte(redactSecrets(string(audit)))
	if sessions, err := e.showLocked([]string{"show", "security", "flow", "session"}, "operational", nil); err == nil {
		files["sessions.txt"] = []byte(redactSecrets(sessions))
	}
	if opts.IncludeCaptures {
		dir := e.CaptureDir
		if dir == "" {
			dir = "/var/lib/arca-firewall/captures"
		}
		entries, _ := os.ReadDir(dir)
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pcap") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
			if err != nil {
				continue
			}
			files["captures/"+ent.Name()] = data
		}
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	manifest := supportManifest{
		Format: "arca-firewall-support-bundle", Version: 1,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339), VersionString: e.Version,
		IncludeSecrets: opts.IncludeSecrets, IncludeCaptures: opts.IncludeCaptures,
		Files: names,
	}
	mdata, _ := json.MarshalIndent(manifest, "", "  ")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	writeFile := func(name string, data []byte) error {
		hdr := &tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), ModTime: time.Now().UTC()}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := writeFile("manifest.json", append(mdata, '\n')); err != nil {
		return nil, err
	}
	for _, name := range names {
		if err := writeFile(name, files[name]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
