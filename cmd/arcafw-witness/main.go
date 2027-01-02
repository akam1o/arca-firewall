package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// placeholderToken is the value shipped in witness.env.example.
const placeholderToken = "replace-with-a-shared-secret"

const (
	// A node may ask for a longer lease than --ttl, but not for more than
	// this multiple of it, so one request cannot keep the lease away from
	// the peer for long after the holder has failed.
	maxTTLFactor = 6
	// Requests beyond this are treated as malformed instead of being capped.
	maxRequestTTLSeconds = 86400
	maxRequestBody       = 4 << 10
)

type lease struct {
	mu      sync.Mutex
	holder  string
	expires time.Time
	ttl     time.Duration
}

type leaseRequest struct {
	Node string `json:"node"`
	TTL  int    `json:"ttl_seconds,omitempty"`
}

type leaseResponse struct {
	Holder      string `json:"holder"`
	ExpiresUnix int64  `json:"expires_unix_ms"`
	RemainingMS int64  `json:"remaining_ms,omitempty"`
	Error       string `json:"error,omitempty"`
}

func (l *lease) maxTTL() time.Duration {
	return maxTTLFactor * l.ttl
}

// ttlFor returns the lease duration for a requested number of seconds. The
// response carries the granted expiry, so a capped request stays consistent
// with what the node enforces.
func (l *lease) ttlFor(req int) (time.Duration, bool) {
	if req < 0 || req > maxRequestTTLSeconds {
		return 0, false
	}
	if req == 0 {
		return l.ttl, true
	}
	return min(time.Duration(req)*time.Second, l.maxTTL()), true
}

func (l *lease) acquire(node string, ttl time.Duration) (bool, leaseResponse) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.holder == "" || now.After(l.expires) || l.holder == node {
		l.holder = node
		l.expires = now.Add(ttl)
		return true, leaseResponse{Holder: l.holder, ExpiresUnix: l.expires.UnixMilli()}
	}
	return false, leaseResponse{Holder: l.holder, ExpiresUnix: l.expires.UnixMilli(), RemainingMS: time.Until(l.expires).Milliseconds(), Error: "lease held by another node"}
}

func (l *lease) renew(node string, ttl time.Duration) (bool, leaseResponse) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.holder == node && now.Before(l.expires) {
		l.expires = now.Add(ttl)
		return true, leaseResponse{Holder: l.holder, ExpiresUnix: l.expires.UnixMilli()}
	}
	if l.holder == node && !now.Before(l.expires) {
		l.holder = ""
	}
	return false, leaseResponse{Holder: l.holder, Error: "lease not held by node"}
}

func (l *lease) release(node string) leaseResponse {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holder == node {
		l.holder = ""
		l.expires = time.Time{}
	}
	return leaseResponse{Holder: l.holder}
}

func (l *lease) status() leaseResponse {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.holder != "" && now.After(l.expires) {
		l.holder = ""
	}
	resp := leaseResponse{Holder: l.holder}
	if l.holder != "" {
		resp.ExpiresUnix = l.expires.UnixMilli()
		resp.RemainingMS = time.Until(l.expires).Milliseconds()
	}
	return resp
}

type options struct {
	listen            string
	token             string
	ttl               time.Duration
	tlsCert           string
	tlsKey            string
	insecurePlaintext bool
}

// errConfig marks startup errors that a restart cannot fix.
var errConfig = errors.New("invalid configuration")

func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (o options) validate() error {
	switch strings.TrimSpace(o.token) {
	case "":
		return fmt.Errorf("%w: no token; set ARCA_WITNESS_TOKEN to the secret shared with the HA nodes", errConfig)
	case placeholderToken:
		return fmt.Errorf("%w: ARCA_WITNESS_TOKEN is still the example placeholder; generate a secret, for example with `openssl rand -hex 32`", errConfig)
	}
	if o.ttl <= 0 {
		return fmt.Errorf("%w: --ttl must be positive", errConfig)
	}
	if (o.tlsCert == "") != (o.tlsKey == "") {
		return fmt.Errorf("%w: --tls-cert and --tls-key must be set together", errConfig)
	}
	if o.tlsCert == "" && !loopbackListen(o.listen) && !o.insecurePlaintext {
		return fmt.Errorf("%w: listening on %s without TLS would expose the token; set --tls-cert and --tls-key, or pass --insecure-plaintext only on a link where every host is trusted", errConfig, o.listen)
	}
	return nil
}

// bearerOK compares digests so the comparison time does not depend on the
// position of the first differing byte or on the token length.
func bearerOK(header, token string) bool {
	const prefix = "Bearer "
	if token == "" || !strings.HasPrefix(header, prefix) {
		return false
	}
	got := sha256.Sum256([]byte(header[len(prefix):]))
	want := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func newHandler(token string, l *lease) http.Handler {
	write := func(w http.ResponseWriter, code int, resp leaseResponse) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(resp)
	}
	// post authenticates a lease call and decodes its body.
	post := func(w http.ResponseWriter, r *http.Request) (leaseRequest, bool) {
		var req leaseRequest
		if !bearerOK(r.Header.Get("Authorization"), token) {
			write(w, http.StatusUnauthorized, leaseResponse{Error: "unauthorized"})
			return req, false
		}
		if r.Method != http.MethodPost {
			write(w, http.StatusMethodNotAllowed, leaseResponse{Error: "method not allowed"})
			return req, false
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody)).Decode(&req); err != nil || req.Node == "" {
			write(w, http.StatusBadRequest, leaseResponse{Error: "invalid request"})
			return req, false
		}
		return req, true
	}
	grant := func(w http.ResponseWriter, r *http.Request, fn func(string, time.Duration) (bool, leaseResponse)) {
		req, ok := post(w, r)
		if !ok {
			return
		}
		ttl, ok := l.ttlFor(req.TTL)
		if !ok {
			write(w, http.StatusBadRequest, leaseResponse{Error: fmt.Sprintf("ttl_seconds must be between 0 and %d", maxRequestTTLSeconds)})
			return
		}
		if granted, resp := fn(req.Node, ttl); granted {
			write(w, http.StatusOK, resp)
		} else {
			write(w, http.StatusConflict, resp)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/lease/acquire", func(w http.ResponseWriter, r *http.Request) { grant(w, r, l.acquire) })
	mux.HandleFunc("/lease/renew", func(w http.ResponseWriter, r *http.Request) { grant(w, r, l.renew) })
	mux.HandleFunc("/lease/release", func(w http.ResponseWriter, r *http.Request) {
		if req, ok := post(w, r); ok {
			write(w, http.StatusOK, l.release(req.Node))
		}
	})
	mux.HandleFunc("/lease/status", func(w http.ResponseWriter, r *http.Request) {
		if !bearerOK(r.Header.Get("Authorization"), token) {
			write(w, http.StatusUnauthorized, leaseResponse{Error: "unauthorized"})
			return
		}
		write(w, http.StatusOK, l.status())
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// listen validates the options and returns a server with its bound listener.
func listen(o options, logger *log.Logger) (*http.Server, net.Listener, error) {
	if err := o.validate(); err != nil {
		return nil, nil, err
	}
	var tlsConfig *tls.Config
	if o.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(o.tlsCert, o.tlsKey)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: load TLS certificate: %v", errConfig, err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return nil, nil, err
	}
	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
		ln = tls.NewListener(ln, tlsConfig)
	} else if !loopbackListen(o.listen) {
		logger.Printf("WARNING: listening on %s WITHOUT TLS: the token and lease requests cross the network in cleartext (--insecure-plaintext)", o.listen)
	}
	srv := &http.Server{
		Handler:           newHandler(o.token, &lease{ttl: o.ttl}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          logger,
	}
	logger.Printf("listening on %s://%s (ttl %s, max %s)", scheme, ln.Addr(), o.ttl, maxTTLFactor*o.ttl)
	return srv, ln, nil
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	var o options
	flag.StringVar(&o.listen, "listen", envOr("ARCA_WITNESS_LISTEN", "127.0.0.1:9500"), "listen address")
	flag.StringVar(&o.token, "token", os.Getenv("ARCA_WITNESS_TOKEN"), "shared bearer token (required; prefer ARCA_WITNESS_TOKEN)")
	flag.DurationVar(&o.ttl, "ttl", 5*time.Second, "default lease TTL; requests are capped at six times this value")
	flag.StringVar(&o.tlsCert, "tls-cert", os.Getenv("ARCA_WITNESS_TLS_CERT"), "TLS certificate file (PEM)")
	flag.StringVar(&o.tlsKey, "tls-key", os.Getenv("ARCA_WITNESS_TLS_KEY"), "TLS private key file (PEM)")
	flag.BoolVar(&o.insecurePlaintext, "insecure-plaintext", strings.TrimSpace(os.Getenv("ARCA_WITNESS_INSECURE_PLAINTEXT")) == "1", "allow a non-loopback listener without TLS (lab use only)")
	flag.Parse()

	logger := log.New(os.Stderr, "arcafw-witness: ", log.LstdFlags)
	srv, ln, err := listen(o, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, "arcafw-witness:", err)
		if errors.Is(err, errConfig) {
			os.Exit(2)
		}
		os.Exit(1)
	}
	if err := srv.Serve(ln); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
