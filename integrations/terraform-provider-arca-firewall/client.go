package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type Client struct {
	Endpoint   string
	Username   string
	Password   string
	HTTPClient *http.Client
}

type ConfigResponse struct {
	Hash     string          `json:"hash"`
	Revision int             `json:"revision"`
	Set      string          `json:"set,omitempty"`
	Config   json.RawMessage `json:"config,omitempty"`
}

type ApplyResult struct {
	Changed  bool   `json:"changed"`
	Hash     string `json:"hash"`
	Revision int    `json:"revision"`
	Message  string `json:"message,omitempty"`
	Diff     string `json:"diff,omitempty"`
}

type ValidateResult struct {
	Valid   bool   `json:"valid"`
	Changed bool   `json:"changed"`
	Diff    string `json:"diff,omitempty"`
	Error   string `json:"error,omitempty"`
}

func newClient(endpoint, username, password string, insecure bool, caCert string) (*Client, error) {
	if strings.TrimSpace(endpoint) == "" {
		return nil, fmt.Errorf("endpoint is required")
	}
	if strings.TrimSpace(username) == "" || password == "" {
		return nil, fmt.Errorf("username and password are required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}
	if caCert != "" {
		pemData, err := os.ReadFile(caCert)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("ca_cert contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	return &Client{
		Endpoint: strings.TrimRight(endpoint, "/"), Username: username, Password: password,
		HTTPClient: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
	}, nil
}

func (c *Client) do(method, path string, body any, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.Endpoint+path, reader)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(c.Username, c.Password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &errResp)
		if errResp.Error != "" {
			return resp.StatusCode, fmt.Errorf("REST API %s %s: %s (status %d)", method, path, errResp.Error, resp.StatusCode)
		}
		return resp.StatusCode, fmt.Errorf("REST API %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode REST response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

func (c *Client) GetConfig(includeSecrets bool) (ConfigResponse, error) {
	var out ConfigResponse
	path := "/api/v1/config"
	if includeSecrets {
		path += "?include_secrets=true"
	}
	_, err := c.do(http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ApplyConfig(format, configuration, comment string) (ApplyResult, error) {
	var body map[string]any
	switch format {
	case "", "json":
		var raw json.RawMessage = json.RawMessage(configuration)
		if !json.Valid(raw) {
			return ApplyResult{}, fmt.Errorf("configuration is not valid JSON")
		}
		body = map[string]any{"format": "json", "config": raw}
	case "set":
		body = map[string]any{"format": "set", "content": configuration}
	default:
		return ApplyResult{}, fmt.Errorf("unsupported format %q (want json or set)", format)
	}
	if comment != "" {
		body["comment"] = comment
	}
	var out ApplyResult
	_, err := c.do(http.MethodPut, "/api/v1/config", body, &out)
	return out, err
}

func (c *Client) ValidateConfig(format, configuration string) (ValidateResult, error) {
	var body map[string]any
	switch format {
	case "", "json":
		var raw json.RawMessage = json.RawMessage(configuration)
		if !json.Valid(raw) {
			return ValidateResult{}, fmt.Errorf("configuration is not valid JSON")
		}
		body = map[string]any{"format": "json", "config": raw}
	case "set":
		body = map[string]any{"format": "set", "content": configuration}
	default:
		return ValidateResult{}, fmt.Errorf("unsupported format %q (want json or set)", format)
	}
	var out ValidateResult
	_, err := c.do(http.MethodPost, "/api/v1/validate", body, &out)
	return out, err
}

type ZoneResponse struct {
	Name     string `json:"name"`
	Exists   bool   `json:"exists"`
	Hash     string `json:"hash"`
	Revision int    `json:"revision"`
}

type PolicyResponse struct {
	FromZone string         `json:"from_zone"`
	ToZone   string         `json:"to_zone"`
	Name     string         `json:"name"`
	Exists   bool           `json:"exists"`
	Hash     string         `json:"hash"`
	Revision int            `json:"revision"`
	Policy   map[string]any `json:"policy,omitempty"`
}

func (c *Client) GetZone(name string) (ZoneResponse, error) {
	var out ZoneResponse
	_, err := c.do(http.MethodGet, "/api/v1/config/zones/"+urlPathEscape(name), nil, &out)
	return out, err
}

func (c *Client) PutZone(name, comment, expectedHash string) (ApplyResult, error) {
	body := map[string]any{}
	if comment != "" {
		body["comment"] = comment
	}
	if expectedHash != "" {
		body["expected_hash"] = expectedHash
	}
	var out ApplyResult
	_, err := c.do(http.MethodPut, "/api/v1/config/zones/"+urlPathEscape(name), body, &out)
	return out, err
}

func (c *Client) DeleteZone(name, comment, expectedHash string) (ApplyResult, error) {
	body := map[string]any{}
	if comment != "" {
		body["comment"] = comment
	}
	if expectedHash != "" {
		body["expected_hash"] = expectedHash
	}
	var out ApplyResult
	_, err := c.do(http.MethodDelete, "/api/v1/config/zones/"+urlPathEscape(name), body, &out)
	return out, err
}

func (c *Client) GetPolicy(from, to, name string) (PolicyResponse, error) {
	var out PolicyResponse
	path := "/api/v1/config/policies/" + urlPathEscape(from) + "/" + urlPathEscape(to) + "/" + urlPathEscape(name)
	_, err := c.do(http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) PutPolicy(from, to, name string, fields map[string]any, comment, expectedHash string) (ApplyResult, error) {
	body := map[string]any{}
	for k, v := range fields {
		body[k] = v
	}
	if comment != "" {
		body["comment"] = comment
	}
	if expectedHash != "" {
		body["expected_hash"] = expectedHash
	}
	var out ApplyResult
	path := "/api/v1/config/policies/" + urlPathEscape(from) + "/" + urlPathEscape(to) + "/" + urlPathEscape(name)
	_, err := c.do(http.MethodPut, path, body, &out)
	return out, err
}

func (c *Client) DeletePolicy(from, to, name, comment, expectedHash string) (ApplyResult, error) {
	body := map[string]any{}
	if comment != "" {
		body["comment"] = comment
	}
	if expectedHash != "" {
		body["expected_hash"] = expectedHash
	}
	var out ApplyResult
	path := "/api/v1/config/policies/" + urlPathEscape(from) + "/" + urlPathEscape(to) + "/" + urlPathEscape(name)
	_, err := c.do(http.MethodDelete, path, body, &out)
	return out, err
}

func urlPathEscape(s string) string {
	// Path segments are identifiers; escape characters that could alter routing.
	return strings.ReplaceAll(strings.ReplaceAll(s, "%", "%25"), "/", "%2F")
}
