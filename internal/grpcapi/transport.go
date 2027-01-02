package grpcapi

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/akam1o/arca-firewall/internal/auth"
)

type externalIdentitySetter interface {
	SetExternalIdentity(author, role string, scopes []string)
}

// Authenticate verifies the authorization metadata of an RPC and returns the
// engine author of the caller. The identity always comes from a verified API
// token or external credential; a name supplied by the caller is never used.
// It fails with Unauthenticated when no authentication is configured.
func Authenticate(ctx context.Context, svc *auth.Service, engine any) (string, error) {
	if svc == nil || !svc.Configured() {
		return "", status.Error(codes.Unauthenticated, "authentication is not configured: configure system auth api-token or external authentication")
	}
	header := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("authorization"); len(vals) > 0 {
			header = strings.TrimSpace(vals[0])
		}
	}
	var id auth.Identity
	var err error
	switch {
	case strings.HasPrefix(strings.ToLower(header), "bearer "):
		id, err = svc.AuthenticateBearer(auth.BasicHeaderToken(header))
	case strings.HasPrefix(strings.ToLower(header), "basic "):
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
		if derr != nil {
			err = fmt.Errorf("invalid basic authorization")
		} else if parts := strings.SplitN(string(raw), ":", 2); len(parts) == 2 {
			id, err = svc.AuthenticateBasic(parts[0], parts[1])
		} else {
			err = fmt.Errorf("invalid basic authorization")
		}
	default:
		err = fmt.Errorf("authentication required")
	}
	if err != nil {
		return "", status.Error(codes.Unauthenticated, err.Error())
	}
	if id.User == "" {
		return "", status.Error(codes.Unauthenticated, "authentication required")
	}
	if id.Provider != "api-token" {
		if strings.HasPrefix(id.User, "token:") {
			return "", status.Error(codes.Unauthenticated, "user name is reserved for API tokens")
		}
		if e, ok := engine.(externalIdentitySetter); ok {
			e.SetExternalIdentity(id.User, id.Role, id.Scopes)
		}
	}
	return id.User, nil
}

// Listen opens the TCP listener of a gRPC management service and returns the
// matching transport credentials. Without a certificate and key the service is
// plaintext and only a loopback address is accepted.
func Listen(addr, certFile, keyFile string) (net.Listener, grpc.ServerOption, error) {
	certFile, keyFile = strings.TrimSpace(certFile), strings.TrimSpace(keyFile)
	if (certFile == "") != (keyFile == "") {
		return nil, nil, fmt.Errorf("TLS certificate and key must be configured together")
	}
	creds := insecure.NewCredentials()
	if certFile != "" {
		reloader := &certReloader{certFile: certFile, keyFile: keyFile}
		if err := reloader.load(); err != nil {
			return nil, nil, fmt.Errorf("load TLS certificate: %w", err)
		}
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: reloader.get})
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if certFile == "" {
		if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
			_ = ln.Close()
			return nil, nil, fmt.Errorf("refusing to listen on non-loopback address %s without a TLS certificate and key", addr)
		}
	}
	return ln, grpc.Creds(creds), nil
}

// certReloader serves the certificate from disk and picks up a replaced
// certificate or key on the next handshake without restarting the listener.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	stamp             string
}

func (r *certReloader) fileStamp() string {
	var b strings.Builder
	for _, path := range []string{r.certFile, r.keyFile} {
		if st, err := os.Stat(path); err == nil {
			fmt.Fprintf(&b, "%d/%d;", st.ModTime().UnixNano(), st.Size())
		}
	}
	return b.String()
}

func (r *certReloader) load() error {
	stamp := r.fileStamp()
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.cert, r.stamp = &cert, stamp
	return nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fileStamp() != r.stamp {
		// A failed reload keeps the previous certificate and is retried on
		// the next handshake.
		_ = r.load()
	}
	return r.cert, nil
}
