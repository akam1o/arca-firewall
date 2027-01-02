package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ThreatFeed configures an external IP/CIDR blocklist source.
type ThreatFeed struct {
	URL      string `json:"url"`
	Interval int    `json:"interval,omitempty"`
}

const (
	DefaultThreatFeedInterval = 3600
	SuricataModeIDS           = "ids"
	SuricataModeIPS           = "ips"
	SuricataModeInline        = "inline"
	SuricataFailurePass       = "pass"
	SuricataFailureDrop       = "drop"
)

func validateThreatFeedURL(raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("invalid url %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		if !filepath.IsAbs(raw) {
			return fmt.Errorf("invalid url %q", raw)
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("invalid url %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return fmt.Errorf("invalid url %q", raw)
		}
	case "file":
		if u.Path == "" || !filepath.IsAbs(u.Path) {
			return fmt.Errorf("invalid file url %q", raw)
		}
	default:
		return fmt.Errorf("unsupported url scheme %q (want http, https, file or absolute path)", u.Scheme)
	}
	return nil
}

func (c Config) validateThreatFeeds() error {
	for name, feed := range c.ThreatFeeds {
		if !identRe.MatchString(name) {
			return fmt.Errorf("threat-feed %q: invalid name", name)
		}
		if err := validateThreatFeedURL(feed.URL); err != nil {
			return fmt.Errorf("threat-feed %q: %v", name, err)
		}
		if feed.Interval < 1 || feed.Interval > 86400 {
			return fmt.Errorf("threat-feed %q: interval must be 1..86400 seconds", name)
		}
	}
	return nil
}

func (c *Config) normalizeThreatFeeds() {
	if c.ThreatFeeds == nil {
		c.ThreatFeeds = map[string]ThreatFeed{}
	}
	for name, feed := range c.ThreatFeeds {
		feed.URL = strings.TrimSpace(feed.URL)
		if feed.Interval == 0 {
			feed.Interval = DefaultThreatFeedInterval
		}
		c.ThreatFeeds[name] = feed
	}
}

func (c *Config) setThreatFeed(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: set security threat-feed <name> url <url> [interval <seconds>]")
	}
	name := args[0]
	if !identRe.MatchString(name) {
		return fmt.Errorf("invalid threat-feed name %q", name)
	}
	feed, ok := c.ThreatFeeds[name]
	if !ok {
		feed = ThreatFeed{Interval: DefaultThreatFeedInterval}
	}
	i := 1
	for i < len(args) {
		if i+1 >= len(args) {
			return fmt.Errorf("missing value for %q", args[i])
		}
		key, val := args[i], args[i+1]
		i += 2
		switch key {
		case "url", "source":
			feed.URL = val
		case "interval", "refresh-interval":
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("interval must be an integer")
			}
			feed.Interval = n
		default:
			return fmt.Errorf("unknown threat-feed keyword %q", key)
		}
	}
	if feed.URL == "" {
		return fmt.Errorf("threat-feed url is required")
	}
	if c.ThreatFeeds == nil {
		c.ThreatFeeds = map[string]ThreatFeed{}
	}
	c.ThreatFeeds[name] = feed
	return nil
}

func (c *Config) deleteThreatFeed(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: delete security threat-feed <name>")
	}
	name := args[0]
	if _, ok := c.ThreatFeeds[name]; !ok {
		return fmt.Errorf("threat-feed %q not found", name)
	}
	delete(c.ThreatFeeds, name)
	return nil
}

// RenderThreatFeedsSet renders threat-feed set commands in sorted order.
func (c Config) RenderThreatFeedsSet() string {
	if len(c.ThreatFeeds) == 0 {
		return ""
	}
	names := make([]string, 0, len(c.ThreatFeeds))
	for name := range c.ThreatFeeds {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		feed := c.ThreatFeeds[name]
		fmt.Fprintf(&b, "set security threat-feed %s url %s interval %d\n", name, feed.URL, feed.Interval)
	}
	return b.String()
}

func normalizeSuricataConfig(s *SuricataConfig) {
	s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	switch s.Mode {
	case "", "ids", "detect", "alert":
		s.Mode = SuricataModeIDS
	case "ips", "prevent", "reactive":
		s.Mode = SuricataModeIPS
	case "inline", "sync", "synchronous", "inline-ips":
		s.Mode = SuricataModeInline
	}
	s.FailurePolicy = strings.ToLower(strings.TrimSpace(s.FailurePolicy))
	switch s.FailurePolicy {
	case "pass", "fail-open", "open":
		s.FailurePolicy = SuricataFailurePass
	case "", "drop", "fail-closed", "closed":
		s.FailurePolicy = SuricataFailureDrop
	}
}

// EffectiveFailurePolicy is what happens to inspected traffic when the
// inspection engine cannot give a verdict: drop unless pass is configured.
func (s SuricataConfig) EffectiveFailurePolicy() string {
	if strings.ToLower(strings.TrimSpace(s.FailurePolicy)) == SuricataFailurePass {
		return SuricataFailurePass
	}
	return SuricataFailureDrop
}

func validateSuricataConfig(s SuricataConfig) error {
	if s.Enabled && strings.TrimSpace(s.EveLog) == "" {
		return fmt.Errorf("suricata eve-log must be set when suricata is enabled")
	}
	if s.EveLog != "" && !filepath.IsAbs(s.EveLog) {
		return fmt.Errorf("suricata eve-log must be an absolute path")
	}
	if s.BlockTimeout < 1 || s.BlockTimeout > 86400 {
		return fmt.Errorf("suricata block-timeout must be 1..86400 seconds")
	}
	switch s.Mode {
	case "", SuricataModeIDS, SuricataModeIPS, SuricataModeInline:
	default:
		return fmt.Errorf("suricata mode must be ids, ips or inline")
	}
	if s.InspectionTimeout != 0 && (s.InspectionTimeout < 10 || s.InspectionTimeout > 60000) {
		return fmt.Errorf("suricata inspection-timeout must be 10..60000 milliseconds")
	}
	if s.VerdictSocket != "" && !filepath.IsAbs(s.VerdictSocket) {
		return fmt.Errorf("suricata verdict-socket must be an absolute path")
	}
	if s.VerdictCommand != "" && !filepath.IsAbs(s.VerdictCommand) {
		return fmt.Errorf("suricata verdict-command must be an absolute path")
	}
	if s.Enabled && s.Mode == SuricataModeInline && strings.TrimSpace(s.VerdictCommand) == "" {
		return fmt.Errorf("suricata mode inline requires verdict-command (missing IPS evaluator)")
	}
	switch s.FailurePolicy {
	case "", SuricataFailurePass, SuricataFailureDrop:
	default:
		return fmt.Errorf("suricata failure-policy must be pass or drop")
	}
	return nil
}
