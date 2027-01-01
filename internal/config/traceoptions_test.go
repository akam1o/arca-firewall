package config

import (
	"strings"
	"testing"
)

func TestFlowTraceOptionsConfigAndValidation(t *testing.T) {
	c := NewDefault()
	c.EnsureDefaults()
	for _, cmd := range []string{
		"set security flow traceoptions file /var/log/arca-flow.log match 198.51.100.10 records 20 duration 30 max-size 4096",
	} {
		if err := c.Set(strings.Fields(cmd)[1:]); err != nil {
			t.Fatal(err)
		}
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	tOpts := c.Flow.TraceOptions
	if tOpts == nil || tOpts.Records != 20 || tOpts.Duration != 30 || tOpts.MaxBytes != 4096 || tOpts.Match != "198.51.100.10" {
		t.Fatalf("trace options: %+v", tOpts)
	}
	set := c.RenderSet()
	if !strings.Contains(set, "set security flow traceoptions file /var/log/arca-flow.log match 198.51.100.10 records 20 duration 30 max-size 4096") {
		t.Fatalf("RenderSet missing traceoptions:\n%s", set)
	}
	human := c.Render()
	if !strings.Contains(human, "traceoptions {") || !strings.Contains(human, "max-size 4096;") {
		t.Fatalf("Render missing traceoptions:\n%s", human)
	}
	if err := c.Delete([]string{"security", "flow", "traceoptions"}); err != nil {
		t.Fatal(err)
	}
	if c.Flow.TraceOptions != nil {
		t.Fatal("traceoptions not deleted")
	}
	bad := NewDefault()
	bad.EnsureDefaults()
	if err := bad.Set(strings.Fields("set security flow traceoptions file /tmp/x match [bad records 20 duration 30 max-size 4096")[1:]); err != nil {
		t.Fatal(err)
	}
	bad.Normalize()
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "match") {
		t.Fatalf("invalid regex accepted: %v", err)
	}
}
