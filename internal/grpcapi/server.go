// Package grpcapi implements the gRPC management API for arca-firewall.
package grpcapi

import (
	"context"
	"encoding/base64"
	"log"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/akam1o/arca-firewall/internal/auth"
)

// Engine is the daemon interface used by the gRPC server.
type Engine interface {
	ExecuteForAuthorContext(owner, author, line, mode string, ctx []string) (string, error)
	LoadForAuthor(owner, author, line, content string) (string, error)
	RestoreForAuthor(owner, author, content string) (string, error)
}

// Server serves gRPC management RPCs.
type Server struct {
	addr       string
	engine     Engine
	logger     *log.Logger
	grpcServer *grpc.Server
	listener   net.Listener
	authSvc    *auth.Service
}

// NewServer creates a gRPC API server.
func NewServer(addr string, engine Engine, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-grpc: ", log.LstdFlags)
	}
	return &Server{addr: addr, engine: engine, logger: logger}
}

// Start listens and serves gRPC requests.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln
	s.grpcServer = grpc.NewServer()
	s.grpcServer.RegisterService(&firewallServiceDesc, s)
	go func() {
		s.logger.Printf("gRPC API listening on %s", ln.Addr().String())
		if err := s.grpcServer.Serve(ln); err != nil && err != grpc.ErrServerStopped {
			s.logger.Printf("gRPC server error: %v", err)
		}
	}()
	return nil
}

// Addr returns the listening address after Start.
// SetAuthService enables external authentication and scoped API tokens.
func (s *Server) SetAuthService(svc *auth.Service) { s.authSvc = svc }

func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Close stops the gRPC server.
func (s *Server) Close() error {
	if s.grpcServer != nil {
		s.grpcServer.Stop()
	}
	return nil
}

type firewallService interface {
	Execute(context.Context, *structpb.Struct) (*structpb.Struct, error)
}

var firewallServiceDesc = grpc.ServiceDesc{
	ServiceName: "arca.firewall.v1.Firewall",
	HandlerType: (*firewallService)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Execute", Handler: executeHandler},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "arca_firewall.proto",
}

func executeHandler(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
	in := new(structpb.Struct)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(firewallService).Execute(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/arca.firewall.v1.Firewall/Execute"}
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return srv.(firewallService).Execute(ctx, req.(*structpb.Struct))
	}
	return interceptor(ctx, in, info, handler)
}

func stringField(req *structpb.Struct, name string) string {
	if req == nil || req.Fields == nil {
		return ""
	}
	if v, ok := req.Fields[name]; ok && v != nil {
		if s, ok := v.Kind.(*structpb.Value_StringValue); ok {
			return s.StringValue
		}
	}
	return ""
}

func contextField(req *structpb.Struct) []string {
	if req == nil || req.Fields == nil {
		return nil
	}
	v, ok := req.Fields["context"]
	if !ok || v == nil {
		return nil
	}
	list, ok := v.Kind.(*structpb.Value_ListValue)
	if !ok || list.ListValue == nil {
		return nil
	}
	var out []string
	for _, item := range list.ListValue.Values {
		if sv, ok := item.Kind.(*structpb.Value_StringValue); ok {
			out = append(out, sv.StringValue)
		}
	}
	return out
}

// Execute runs a CLI-equivalent command for the gRPC caller.
func (s *Server) Execute(ctx context.Context, req *structpb.Struct) (*structpb.Struct, error) {
	line := strings.TrimSpace(stringField(req, "line"))
	content := stringField(req, "content")
	mode := stringField(req, "mode")
	user := strings.TrimSpace(stringField(req, "user"))
	authHeader := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("authorization"); len(vals) > 0 {
			authHeader = strings.TrimSpace(vals[0])
		}
		if user == "" {
			if vals := md.Get("x-arca-user"); len(vals) > 0 {
				user = strings.TrimSpace(vals[0])
			}
		}
	}
	if s.authSvc != nil && s.authSvc.Configured() {
		var id auth.Identity
		var err error
		switch {
		case strings.HasPrefix(strings.ToLower(authHeader), "bearer "):
			id, err = s.authSvc.AuthenticateBearer(auth.BasicHeaderToken(authHeader))
		case strings.HasPrefix(strings.ToLower(authHeader), "basic "):
			raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(authHeader[6:]))
			if derr != nil {
				err = derr
			} else if parts := strings.SplitN(string(raw), ":", 2); len(parts) == 2 {
				id, err = s.authSvc.AuthenticateBasic(parts[0], parts[1])
			} else {
				err = authError("invalid basic authorization")
			}
		default:
			err = authError("authentication required")
		}
		if err != nil {
			resp := map[string]any{"ok": false, "error": err.Error(), "user": user}
			return structpb.NewStruct(resp)
		}
		if id.Provider != "api-token" {
			if e, ok := s.engine.(interface {
				SetExternalIdentity(string, string, []string)
			}); ok {
				e.SetExternalIdentity(id.User, id.Role, id.Scopes)
			}
		}
		user = id.User
	}
	if user == "" {
		user = "grpc"
	}
	owner := "grpc-" + user
	var out string
	var err error
	switch {
	case line == "restore":
		out, err = s.engine.RestoreForAuthor(owner, user, content)
	case strings.HasPrefix(line, "load "):
		out, err = s.engine.LoadForAuthor(owner, user, line, content)
	default:
		out, err = s.engine.ExecuteForAuthorContext(owner, user, line, mode, contextField(req))
	}
	resp := map[string]any{"ok": err == nil, "output": out, "user": user}
	if err != nil {
		resp["error"] = err.Error()
	}
	return structpb.NewStruct(resp)
}

type authError string

func (e authError) Error() string { return string(e) }
