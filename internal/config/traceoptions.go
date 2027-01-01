package config

import (
	"fmt"
	"regexp"
	"strings"
)

// FlowTraceOptions limits flow trace capture scope, record count, duration and
// output size.
type FlowTraceOptions struct {
	File     string `json:"file"`
	Match    string `json:"match,omitempty"`
	Records  int    `json:"records,omitempty"`
	Duration int    `json:"duration,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

const (
	DefaultTraceRecords  = 100
	DefaultTraceDuration = 60
	DefaultTraceMaxBytes = 65536
)

func (c *Config) setFlowTraceOptions(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: set security flow traceoptions file <path> [match <regex>] [records <n>] [duration <seconds>] [max-size <bytes>]")
	}
	t := c.Flow.TraceOptions
	if t == nil {
		t = &FlowTraceOptions{Records: DefaultTraceRecords, Duration: DefaultTraceDuration, MaxBytes: DefaultTraceMaxBytes}
	}
	i := 0
	for i < len(args) {
		kw, err := resolveKeyword(args[i], "file", "match", "records", "duration", "max-size")
		if err != nil {
			return err
		}
		i++
		if i >= len(args) {
			return fmt.Errorf("missing value for %s", kw)
		}
		val := args[i]
		i++
		switch kw {
		case "file":
			t.File = val
		case "match":
			t.Match = val
		case "records":
			n, err := parseIntRange(val, 1, 10000, "records")
			if err != nil {
				return err
			}
			t.Records = n
		case "duration":
			n, err := parseIntRange(val, 1, 86400, "duration")
			if err != nil {
				return err
			}
			t.Duration = n
		case "max-size":
			n, err := parseIntRange(val, 1024, 10485760, "max-size")
			if err != nil {
				return err
			}
			t.MaxBytes = n
		}
	}
	c.Flow.TraceOptions = t
	return nil
}

func (c *Config) deleteFlowTraceOptions() error {
	c.Flow.TraceOptions = nil
	return nil
}

func (c *Config) normalizeFlowTraceOptions() {
	if c.Flow.TraceOptions == nil {
		return
	}
	t := c.Flow.TraceOptions
	t.File = strings.TrimSpace(t.File)
	t.Match = strings.TrimSpace(t.Match)
	if t.Records == 0 {
		t.Records = DefaultTraceRecords
	}
	if t.Duration == 0 {
		t.Duration = DefaultTraceDuration
	}
	if t.MaxBytes == 0 {
		t.MaxBytes = DefaultTraceMaxBytes
	}
}

func (c Config) validateFlowTraceOptions() error {
	t := c.Flow.TraceOptions
	if t == nil {
		return nil
	}
	if strings.TrimSpace(t.File) == "" || strings.ContainsAny(t.File, " \t\r\n") {
		return fmt.Errorf("flow traceoptions file must be set without whitespace")
	}
	if t.Records < 1 || t.Records > 10000 {
		return fmt.Errorf("flow traceoptions records must be 1..10000")
	}
	if t.Duration < 1 || t.Duration > 86400 {
		return fmt.Errorf("flow traceoptions duration must be 1..86400 seconds")
	}
	if t.MaxBytes < 1024 || t.MaxBytes > 10485760 {
		return fmt.Errorf("flow traceoptions max-size must be 1024..10485760 bytes")
	}
	if t.Match != "" {
		if _, err := regexp.Compile(t.Match); err != nil {
			return fmt.Errorf("flow traceoptions match: %v", err)
		}
	}
	return nil
}

func (c Config) RenderFlowTraceOptionsSet() string {
	t := c.Flow.TraceOptions
	if t == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "set security flow traceoptions file %s", t.File)
	if t.Match != "" {
		fmt.Fprintf(&b, " match %s", t.Match)
	}
	fmt.Fprintf(&b, " records %d duration %d max-size %d\n", t.Records, t.Duration, t.MaxBytes)
	return b.String()
}
