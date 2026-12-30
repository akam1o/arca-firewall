package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Request is one command sent by arcafwctl.
type Request struct {
	Line    string   `json:"line"`
	Mode    string   `json:"mode,omitempty"`
	Content string   `json:"content,omitempty"`
	Context []string `json:"context,omitempty"`
	Author  string   `json:"author,omitempty"`
}

// Response is the result of one command.
type Response struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Serve accepts requests on a Unix socket until the listener is closed.
func Serve(socketPath string, engine *Engine) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0755); err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0660); err != nil {
		ln.Close()
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConn(conn, engine)
		}
	}()
	return ln, nil
}

var cliSessionSeq atomic.Uint64

func handleConn(conn net.Conn, engine *Engine) {
	defer conn.Close()
	owner := fmt.Sprintf("cli-%d", cliSessionSeq.Add(1))
	defer func() { _ = engine.ReleaseLock(owner) }()
	dec := json.NewDecoder(conn)
	enc := json.NewEncoder(conn)
	for {
		var req Request
		if err := dec.Decode(&req); err != nil {
			return
		}
		var out string
		var err error
		author := req.Author
		if author == "" {
			author = owner
		}
		if req.Line == "restore" {
			out, err = engine.RestoreForAuthor(owner, author, req.Content)
		} else if strings.HasPrefix(strings.TrimSpace(req.Line), "load ") {
			out, err = engine.LoadForAuthor(owner, author, req.Line, req.Content)
		} else {
			out, err = engine.ExecuteForAuthorContext(owner, author, req.Line, req.Mode, req.Context)
		}
		resp := Response{OK: err == nil, Output: out}
		if err != nil {
			resp.Error = err.Error()
		}
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}
