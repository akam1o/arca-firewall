package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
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
	// ClientVersion and ClientCommit name the program that sends the request,
	// for show version.
	ClientVersion string `json:"client_version,omitempty"`
	ClientCommit  string `json:"client_commit,omitempty"`
}

// Response is the result of one command.
type Response struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Serve accepts requests on a Unix socket until the listener is closed.
func Serve(socketPath string, engine *Engine) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0750); err != nil {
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

// peerAccount returns the account name a socket peer is bound to, or "" when
// the peer may name the author itself. root and the daemon's own account act
// on behalf of the named user (arcafwctl --user); any other local account is
// always recorded and authorized under its own name. Where peer credentials
// are not available the socket file permissions are the only control.
func peerAccount(uid uint32, known bool) string {
	if !known || uid == 0 || uid == uint32(os.Geteuid()) {
		return ""
	}
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid-" + id
}

// socketAuthor resolves the author of one CLI socket request. A token author
// is rejected: token identities exist only after API token authentication.
func socketAuthor(claimed, owner, account string) (string, error) {
	author := strings.TrimSpace(claimed)
	if account != "" {
		author = account
	}
	if author == "" {
		author = owner
	}
	if strings.HasPrefix(author, tokenAuthorPrefix) {
		return "", fmt.Errorf("permission denied: user name %q is reserved for API tokens", author)
	}
	return author, nil
}

func handleConn(conn net.Conn, engine *Engine) {
	defer conn.Close()
	uid, known, err := peerUID(conn)
	if err != nil {
		engine.Logger.Printf("CLI socket: reject connection without peer credentials: %v", err)
		return
	}
	account := peerAccount(uid, known)
	owner := fmt.Sprintf("cli-%d", cliSessionSeq.Add(1))
	engine.BeginSession(owner)
	defer engine.EndSession(owner)
	dec := json.NewDecoder(conn)
	enc := json.NewEncoder(conn)
	for {
		var req Request
		if err := dec.Decode(&req); err != nil {
			return
		}
		var out string
		engine.SetClient(owner, ClientInfo{Version: req.ClientVersion, Commit: req.ClientCommit})
		author, err := socketAuthor(req.Author, owner, account)
		switch {
		case err != nil:
		case req.Line == "restore":
			out, err = engine.RestoreForAuthor(owner, author, req.Content)
		case strings.HasPrefix(strings.TrimSpace(req.Line), "load "):
			out, err = engine.LoadForAuthorContext(owner, author, req.Line, req.Content, req.Context)
		default:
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
