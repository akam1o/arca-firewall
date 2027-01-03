package config

import (
	"strings"
	"testing"
)

func TestSystemHostNameAndItsEarlierSpelling(t *testing.T) {
	for _, line := range []string{
		"set system host-name fw1",
		"set system hostname fw1",
		"set system host fw1",
		"set system h fw1",
		"set system host- fw1",
		"set system hostn fw1",
	} {
		c := NewDefault()
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if c.Hostname != "fw1" {
			t.Fatalf("%s: Hostname = %q", line, c.Hostname)
		}
		if got := c.RenderSet(); !strings.Contains(got, "set system host-name fw1\n") || strings.Contains(got, "hostname") {
			t.Fatalf("%s: RenderSet:\n%s", line, got)
		}
		if got := c.Render(); !strings.HasPrefix(got, "system {\n    host-name fw1;\n}\n") {
			t.Fatalf("%s: Render:\n%s", line, got)
		}
		if got := c.RenderSetSubtree([]string{"system"}); !strings.Contains(got, "set host-name fw1\n") {
			t.Fatalf("%s: RenderSetSubtree(system):\n%s", line, got)
		}
		data, err := c.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"hostname": "fw1"`) || strings.Contains(string(data), "host-name") {
			t.Fatalf("%s: the saved field is no longer hostname:\n%s", line, data)
		}
	}
	for _, line := range []string{"delete system host-name", "delete system hostname", "delete system host", "delete system host-name fw1", "delete system hostname fw1"} {
		c := NewDefault()
		if err := c.ApplyConfigLine("set system host-name fw1"); err != nil {
			t.Fatal(err)
		}
		if err := c.ApplyConfigLine(line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if c.Hostname != "" || strings.Contains(c.RenderSet(), "host-name") {
			t.Fatalf("%s: the host name remains: %q", line, c.Hostname)
		}
	}
	c := NewDefault()
	if err := c.ApplyConfigLine("set system host-name fw1"); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyConfigLine("delete system host-name other"); err == nil || c.Hostname != "fw1" {
		t.Fatalf("deleting another value: err=%v Hostname=%q", err, c.Hostname)
	}
	if err := c.ApplyConfigLine("set system host-name"); err == nil {
		t.Fatal("host-name without a value was accepted")
	}
	if err := c.ApplyConfigLine("set system host-name a b"); err == nil {
		t.Fatal("host-name with two values was accepted")
	}
	c.Hostname = "bad name"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "host-name") {
		t.Fatalf("Validate: %v", err)
	}
}

func TestSystemHostNameReadsBothSpellingsFromFiles(t *testing.T) {
	saved, err := Parse([]byte(`{"schema_version": 1, "hostname": "fw-old"}`))
	if err != nil {
		t.Fatal(err)
	}
	if saved.Hostname != "fw-old" {
		t.Fatalf("a saved configuration with hostname: %q", saved.Hostname)
	}
	for _, text := range []string{
		"system {\n    host-name fw2;\n}\n",
		"system {\n    hostname fw2;\n}\n",
	} {
		stmts, err := ParseHierarchy(text)
		if err != nil {
			t.Fatal(err)
		}
		c := NewDefault()
		for _, s := range stmts {
			if err := c.ApplyConfigLine(s.Text); err != nil {
				t.Fatalf("%q: %v", s.Text, err)
			}
		}
		if c.Hostname != "fw2" {
			t.Fatalf("%q: Hostname = %q", text, c.Hostname)
		}
	}
	a, b := NewDefault(), NewDefault()
	if err := a.ApplyConfigContent("set system hostname fw3\n"); err != nil {
		t.Fatal(err)
	}
	if err := b.ApplyConfigContent("set system host-name fw3\n"); err != nil {
		t.Fatal(err)
	}
	if Diff(a, b) != "" {
		t.Fatalf("the two spellings differ:\n%s", Diff(a, b))
	}
}
