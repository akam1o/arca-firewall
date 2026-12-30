// Package threatfeed fetches and parses IP/CIDR threat intelligence feeds.
package threatfeed

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// DefaultMaxBytes limits a single feed download/read.
const DefaultMaxBytes = 8 << 20

// DefaultTimeout is the HTTP fetch timeout.
const DefaultTimeout = 15 * time.Second

// Parse extracts IPv4/IPv6 addresses and CIDRs from a text feed. Blank lines,
// comments starting with # or ; and trailing comments are ignored.
func Parse(data []byte) ([]string, error) {
	if len(data) > DefaultMaxBytes {
		return nil, fmt.Errorf("feed exceeds %d bytes", DefaultMaxBytes)
	}
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		var norm string
		if strings.Contains(tok, "/") {
			_, network, err := net.ParseCIDR(tok)
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid CIDR %q", lineNo, tok)
			}
			norm = network.String()
		} else {
			ip := net.ParseIP(tok)
			if ip == nil {
				return nil, fmt.Errorf("line %d: invalid IP address %q", lineNo, tok)
			}
			norm = ip.String()
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("feed contains no IP or CIDR entries")
	}
	sort.Strings(out)
	return out, nil
}

// Fetch retrieves a feed from an http(s) URL, file:// URL or absolute path.
func Fetch(raw string) ([]byte, error) {
	return FetchWithClient(raw, &http.Client{Timeout: DefaultTimeout})
}

// FetchWithClient retrieves a feed using the provided HTTP client.
func FetchWithClient(raw string, client *http.Client) ([]byte, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("invalid feed URL %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return readFileLimited(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid feed URL %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "file":
		if u.Path == "" {
			return nil, fmt.Errorf("invalid file URL %q", raw)
		}
		return readFileLimited(u.Path)
	case "http", "https":
		if u.Host == "" {
			return nil, fmt.Errorf("invalid feed URL %q", raw)
		}
		if client == nil {
			client = &http.Client{Timeout: DefaultTimeout}
		}
		resp, err := client.Get(raw)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
		}
		return readLimited(resp.Body)
	default:
		return nil, fmt.Errorf("unsupported feed URL scheme %q", u.Scheme)
	}
}

func readFileLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f)
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, DefaultMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > DefaultMaxBytes {
		return nil, fmt.Errorf("feed exceeds %d bytes", DefaultMaxBytes)
	}
	return data, nil
}
