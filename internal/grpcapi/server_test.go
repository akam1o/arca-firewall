package grpcapi

import (
	"context"
	"errors"
	"io"
	"log"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
)

type fakeEngine struct {
	lastOwner, lastAuthor, lastLine, lastMode, lastContent string
	lastContext                                            []string
	output                                                 string
	err                                                    error
}

func (f *fakeEngine) ExecuteForAuthorContext(owner, author, line, mode string, ctx []string) (string, error) {
	f.lastOwner, f.lastAuthor, f.lastLine, f.lastMode = owner, author, line, mode
	f.lastContext = ctx
	return f.output, f.err
}
func (f *fakeEngine) LoadForAuthor(owner, author, line, content string) (string, error) {
	f.lastOwner, f.lastAuthor, f.lastLine, f.lastContent = owner, author, line, content
	return f.output, f.err
}
func (f *fakeEngine) RestoreForAuthor(owner, author, content string) (string, error) {
	f.lastOwner, f.lastAuthor, f.lastContent = owner, author, content
	return f.output, f.err
}

func TestGRPCExecute(t *testing.T) {
	eng := &fakeEngine{output: "ok-output"}
	srv := NewServer("127.0.0.1:0", eng, log.New(io.Discard, "", 0))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := structpb.NewStruct(map[string]any{
		"line":    "show system status",
		"mode":    "operational",
		"context": []any{"security", "policies"},
	})
	var resp structpb.Struct
	ctx := metadata.AppendToOutgoingContext(context.Background(), "x-arca-user", "alice")
	if err := conn.Invoke(ctx, "/arca.firewall.v1.Firewall/Execute", req, &resp); err != nil {
		t.Fatal(err)
	}
	if got := resp.Fields["output"].GetStringValue(); got != "ok-output" {
		t.Fatalf("output = %q", got)
	}
	if !resp.Fields["ok"].GetBoolValue() || resp.Fields["user"].GetStringValue() != "alice" {
		t.Fatalf("unexpected response: %v", resp.Fields)
	}
	if eng.lastAuthor != "alice" || eng.lastLine != "show system status" || strings.Join(eng.lastContext, ",") != "security,policies" {
		t.Fatalf("unexpected engine call: %+v", eng)
	}
	// Command error is returned in response fields.
	eng.err = errors.New("permission denied")
	req2, _ := structpb.NewStruct(map[string]any{"line": "set zone x", "mode": "configure", "user": "bob"})
	var resp2 structpb.Struct
	if err := conn.Invoke(ctx, "/arca.firewall.v1.Firewall/Execute", req2, &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2.Fields["ok"].GetBoolValue() || !strings.Contains(resp2.Fields["error"].GetStringValue(), "permission denied") {
		t.Fatalf("unexpected error response: %v", resp2.Fields)
	}
	if eng.lastAuthor != "bob" {
		t.Fatalf("user field not honored: %q", eng.lastAuthor)
	}
	// Load/restore routing with content.
	eng.err = nil
	eng.output = "loaded"
	req3, _ := structpb.NewStruct(map[string]any{"line": "load merge", "content": "set zone x", "user": "alice"})
	var resp3 structpb.Struct
	if err := conn.Invoke(ctx, "/arca.firewall.v1.Firewall/Execute", req3, &resp3); err != nil {
		t.Fatal(err)
	}
	if eng.lastLine != "load merge" || eng.lastContent != "set zone x" || resp3.Fields["output"].GetStringValue() != "loaded" {
		t.Fatalf("load routing failed: %+v", eng)
	}
}

func TestGRPCBearerTokenAuthAndRevocation(t *testing.T) {
	cfg := config.NewDefault()
	tok := &config.APIToken{Token: "grpc-token-secret-123", Role: "operator", Scopes: []string{"read"}}
	cfg.Auth = &config.AuthConfig{APITokens: map[string]*config.APIToken{"ci": tok}}
	svc := auth.NewService(func() config.Config { return cfg })
	eng := &fakeEngine{output: "ok"}
	srv := NewServer("127.0.0.1:0", eng, log.New(io.Discard, "", 0))
	srv.SetAuthService(svc)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := structpb.NewStruct(map[string]any{"line": "show system status", "mode": "operational"})
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer grpc-token-secret-123")
	var resp structpb.Struct
	if err := conn.Invoke(ctx, "/arca.firewall.v1.Firewall/Execute", req, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Fields["ok"].GetBoolValue() || resp.Fields["user"].GetStringValue() != "token:ci" || eng.lastAuthor != "token:ci" {
		t.Fatalf("unexpected token response/user: %v author=%q", resp.Fields, eng.lastAuthor)
	}
	tok.Revoked = true
	var resp2 structpb.Struct
	if err := conn.Invoke(ctx, "/arca.firewall.v1.Firewall/Execute", req, &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2.Fields["ok"].GetBoolValue() || !strings.Contains(resp2.Fields["error"].GetStringValue(), "revoked") {
		t.Fatalf("revoked token not rejected: %v", resp2.Fields)
	}
}
