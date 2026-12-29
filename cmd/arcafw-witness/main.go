package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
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

func (l *lease) ttlFor(req int) time.Duration {
	if req > 0 {
		return time.Duration(req) * time.Second
	}
	return l.ttl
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

func main() {
	listen := flag.String("listen", ":9500", "listen address")
	token := flag.String("token", os.Getenv("ARCA_WITNESS_TOKEN"), "shared bearer token")
	ttl := flag.Duration("ttl", 5*time.Second, "default lease TTL")
	flag.Parse()

	l := &lease{ttl: *ttl}
	auth := func(r *http.Request) bool {
		if *token == "" {
			return true
		}
		return r.Header.Get("Authorization") == "Bearer "+*token
	}
	decode := func(r *http.Request) (leaseRequest, bool) {
		var req leaseRequest
		if r.Body == nil {
			return req, false
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Node == "" {
			return req, false
		}
		return req, true
	}
	write := func(w http.ResponseWriter, code int, resp leaseResponse) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(resp)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/lease/acquire", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !auth(r) {
			write(w, http.StatusUnauthorized, leaseResponse{Error: "unauthorized"})
			return
		}
		req, ok := decode(r)
		if !ok {
			write(w, http.StatusBadRequest, leaseResponse{Error: "invalid request"})
			return
		}
		okLease, resp := l.acquire(req.Node, l.ttlFor(req.TTL))
		if okLease {
			write(w, http.StatusOK, resp)
		} else {
			write(w, http.StatusConflict, resp)
		}
	})
	mux.HandleFunc("/lease/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !auth(r) {
			write(w, http.StatusUnauthorized, leaseResponse{Error: "unauthorized"})
			return
		}
		req, ok := decode(r)
		if !ok {
			write(w, http.StatusBadRequest, leaseResponse{Error: "invalid request"})
			return
		}
		okLease, resp := l.renew(req.Node, l.ttlFor(req.TTL))
		if okLease {
			write(w, http.StatusOK, resp)
		} else {
			write(w, http.StatusConflict, resp)
		}
	})
	mux.HandleFunc("/lease/release", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !auth(r) {
			write(w, http.StatusUnauthorized, leaseResponse{Error: "unauthorized"})
			return
		}
		req, ok := decode(r)
		if !ok {
			write(w, http.StatusBadRequest, leaseResponse{Error: "invalid request"})
			return
		}
		write(w, http.StatusOK, l.release(req.Node))
	})
	mux.HandleFunc("/lease/status", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			write(w, http.StatusUnauthorized, leaseResponse{Error: "unauthorized"})
			return
		}
		write(w, http.StatusOK, l.status())
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})

	logger := log.New(os.Stderr, "arcafw-witness: ", log.LstdFlags)
	logger.Printf("listening on %s (ttl %s)", *listen, *ttl)
	if err := http.ListenAndServe(*listen, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
