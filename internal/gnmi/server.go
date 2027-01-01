// Package gnmi implements a gNMI management server for arca-firewall.
package gnmi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/yang"
)

// Engine is the daemon interface used by the gNMI server.
type Engine interface {
	GNMIConfig(author string) (config.Config, string, int, error)
	GNMIApply(author string, mutate func(*config.Config) error, comment string) (changed bool, hash string, revision int, err error)
}

// Server serves gNMI Capabilities/Get/Set/Subscribe over gRPC.
type Server struct {
	gnmi.UnimplementedGNMIServer
	addr       string
	engine     Engine
	logger     *log.Logger
	grpcServer *grpc.Server
	listener   net.Listener
	authSvc    *auth.Service
}

// NewServer creates a gNMI server.
func NewServer(addr string, engine Engine, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-gnmi: ", log.LstdFlags)
	}
	return &Server{addr: addr, engine: engine, logger: logger}
}

// SetAuthService enables external authentication and scoped API tokens.
func (s *Server) SetAuthService(svc *auth.Service) { s.authSvc = svc }

// Start listens and serves gNMI requests.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln
	s.grpcServer = grpc.NewServer()
	gnmi.RegisterGNMIServer(s.grpcServer, s)
	go func() {
		s.logger.Printf("gNMI API listening on %s", ln.Addr().String())
		if err := s.grpcServer.Serve(ln); err != nil && err != grpc.ErrServerStopped {
			s.logger.Printf("gNMI server error: %v", err)
		}
	}()
	return nil
}

// Addr returns the listening address after Start.
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Close stops the gNMI server.
func (s *Server) Close() error {
	if s.grpcServer != nil {
		s.grpcServer.Stop()
	}
	return nil
}

func (s *Server) authorize(ctx context.Context) (string, error) {
	user := ""
	authHeader := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("x-arca-user"); len(vals) > 0 {
			user = strings.TrimSpace(vals[0])
		}
		if vals := md.Get("authorization"); len(vals) > 0 {
			authHeader = strings.TrimSpace(vals[0])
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
				err = fmt.Errorf("invalid basic authorization")
			}
		default:
			err = fmt.Errorf("authentication required")
		}
		if err != nil {
			return "", status.Error(codes.Unauthenticated, err.Error())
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
		user = "gnmi"
	}
	return user, nil
}

func pathParts(p *gnmi.Path) []string {
	if p == nil {
		return nil
	}
	var out []string
	if len(p.Elem) > 0 {
		for _, e := range p.Elem {
			name := e.Name
			if len(e.Key) > 0 {
				for _, k := range []string{"name", "id"} {
					if v, ok := e.Key[k]; ok {
						name += "=" + v
						break
					}
				}
			}
			out = append(out, name)
		}
		return out
	}
	return append(out, p.Element...)
}

func splitName(part string) (string, string) {
	if i := strings.Index(part, "="); i >= 0 {
		return part[:i], part[i+1:]
	}
	return part, ""
}

func pathString(p *gnmi.Path) string {
	parts := pathParts(p)
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func typedValueBytes(v *gnmi.TypedValue) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("missing value")
	}
	switch val := v.Value.(type) {
	case *gnmi.TypedValue_JsonVal:
		return val.JsonVal, nil
	case *gnmi.TypedValue_JsonIetfVal:
		return val.JsonIetfVal, nil
	case *gnmi.TypedValue_StringVal:
		return []byte(val.StringVal), nil
	case *gnmi.TypedValue_AsciiVal:
		return []byte(val.AsciiVal), nil
	case *gnmi.TypedValue_BoolVal:
		return []byte(strconv.FormatBool(val.BoolVal)), nil
	case *gnmi.TypedValue_IntVal:
		return []byte(strconv.FormatInt(val.IntVal, 10)), nil
	case *gnmi.TypedValue_UintVal:
		return []byte(strconv.FormatUint(val.UintVal, 10)), nil
	default:
		return nil, fmt.Errorf("unsupported gNMI value type")
	}
}

func jsonValue(v any) *gnmi.TypedValue {
	b, _ := json.Marshal(v)
	return &gnmi.TypedValue{Value: &gnmiJsonIetfVal{JsonIetfVal: b}}
}

// helper type alias to keep composite literal readable
type gnmiJsonIetfVal = gnmi.TypedValue_JsonIetfVal

func (s *Server) getValue(cfg config.Config, parts []string) (any, error) {
	if len(parts) == 0 || (len(parts) == 1 && parts[0] == "config") {
		return cfg, nil
	}
	switch parts[0] {
	case "zones":
		if len(parts) == 1 {
			return cfg.Zones, nil
		}
		name := parts[1]
		if i := strings.Index(name, "="); i >= 0 {
			name = name[i+1:]
		}
		for _, z := range cfg.Zones {
			if z == name {
				return map[string]any{"name": z, "exists": true}, nil
			}
		}
		return map[string]any{"name": name, "exists": false}, nil
	case "interfaces":
		if len(parts) == 1 {
			return cfg.Interfaces, nil
		}
		name := parts[1]
		if i := strings.Index(name, "="); i >= 0 {
			name = name[i+1:]
		}
		zone, ok := cfg.Interfaces[name]
		return map[string]any{"name": name, "zone": zone, "exists": ok}, nil
	case "policies":
		if len(parts) == 1 {
			return cfg.Policies, nil
		}
		if len(parts) >= 4 {
			key := parts[1] + "/" + parts[2] + "/" + parts[3]
			for _, p := range cfg.Policies {
				if p.Key() == key {
					return map[string]any{"policy": p, "exists": true}, nil
				}
			}
			return map[string]any{"policy": nil, "exists": false}, nil
		}
		return nil, fmt.Errorf("policy path must be /policies/<from>/<to>/<name>")
	default:
		return nil, fmt.Errorf("unsupported gNMI path %s", "/"+strings.Join(parts, "/"))
	}
}

// Capabilities advertises the arca-firewall YANG model and encodings.
func (s *Server) Capabilities(ctx context.Context, req *gnmi.CapabilityRequest) (*gnmi.CapabilityResponse, error) {
	if _, err := s.authorize(ctx); err != nil {
		return nil, err
	}
	return &gnmi.CapabilityResponse{
		SupportedModels: []*gnmi.ModelData{{Name: yang.Module, Organization: "arca-firewall", Version: yang.Revision}},
		SupportedEncodings: []gnmi.Encoding{
			gnmi.Encoding_JSON, gnmi.Encoding_JSON_IETF, gnmi.Encoding_PROTO,
		},
		GNMIVersion: "0.7.0",
	}, nil
}

// Get returns configuration values for the requested paths.
func (s *Server) Get(ctx context.Context, req *gnmi.GetRequest) (*gnmi.GetResponse, error) {
	user, err := s.authorize(ctx)
	if err != nil {
		return nil, err
	}
	cfg, _, _, err := s.engine.GNMIConfig(user)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	paths := req.Path
	if len(paths) == 0 {
		paths = []*gnmi.Path{{}}
	}
	resp := &gnmi.GetResponse{}
	now := time.Now().UnixNano()
	for _, p := range paths {
		full := pathParts(req.Prefix)
		full = append(full, pathParts(p)...)
		val, err := s.getValue(cfg, full)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		prefix := req.Prefix
		if prefix == nil {
			prefix = &gnmi.Path{}
		}
		resp.Notification = append(resp.Notification, &gnmi.Notification{
			Timestamp: now, Prefix: prefix,
			Update: []*gnmi.Update{{Path: p, Val: jsonValue(val)}},
		})
	}
	return resp, nil
}

func decodePolicyValue(raw []byte) (config.Policy, error) {
	var p config.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("parse policy JSON: %w", err)
	}
	return p, nil
}

func applySetUpdate(cfg *config.Config, p *gnmi.Path, raw []byte, del bool) error {
	parts := pathParts(p)
	if len(parts) == 0 || (len(parts) == 1 && parts[0] == "config") {
		if del {
			return fmt.Errorf("cannot delete /config")
		}
		var next config.Config
		if err := json.Unmarshal(raw, &next); err != nil {
			return fmt.Errorf("parse config JSON: %w", err)
		}
		*cfg = next
		return nil
	}
	switch parts[0] {
	case "zones":
		if len(parts) != 2 {
			return fmt.Errorf("zone path must be /zones/<name>")
		}
		name := parts[1]
		if i := strings.Index(name, "="); i >= 0 {
			name = name[i+1:]
		}
		if del {
			out := cfg.Zones[:0]
			for _, z := range cfg.Zones {
				if z != name {
					out = append(out, z)
				}
			}
			cfg.Zones = out
			return nil
		}
		for _, z := range cfg.Zones {
			if z == name {
				return nil
			}
		}
		cfg.Zones = append(cfg.Zones, name)
		return nil
	case "interfaces":
		if len(parts) != 2 {
			return fmt.Errorf("interface path must be /interfaces/<name>")
		}
		name := parts[1]
		if i := strings.Index(name, "="); i >= 0 {
			name = name[i+1:]
		}
		if del {
			delete(cfg.Interfaces, name)
			return nil
		}
		var zone string
		if err := json.Unmarshal(raw, &zone); err != nil {
			var obj struct {
				Zone string `json:"zone"`
			}
			if err2 := json.Unmarshal(raw, &obj); err2 != nil {
				return fmt.Errorf("interface value must be a zone string or {zone}")
			}
			zone = obj.Zone
		}
		if cfg.Interfaces == nil {
			cfg.Interfaces = map[string]string{}
		}
		cfg.Interfaces[name] = zone
		return nil
	case "policies":
		if len(parts) != 4 {
			return fmt.Errorf("policy path must be /policies/<from>/<to>/<name>")
		}
		from, to, name := parts[1], parts[2], parts[3]
		key := from + "/" + to + "/" + name
		if del {
			out := cfg.Policies[:0]
			for _, pol := range cfg.Policies {
				if pol.Key() != key {
					out = append(out, pol)
				}
			}
			cfg.Policies = out
			return nil
		}
		pol, err := decodePolicyValue(raw)
		if err != nil {
			return err
		}
		pol.FromZone, pol.ToZone, pol.Name = from, to, name
		if pol.Action == "" {
			pol.Action = "permit"
		}
		if pol.Protocol == "" && pol.Application == "" {
			pol.Protocol = "any"
		}
		for i, existing := range cfg.Policies {
			if existing.Key() == key {
				cfg.Policies[i] = pol
				return nil
			}
		}
		cfg.Policies = append(cfg.Policies, pol)
		return nil
	default:
		return fmt.Errorf("unsupported gNMI Set path %s", pathString(p))
	}
}

// Set atomically applies delete/replace/update operations.
func (s *Server) Set(ctx context.Context, req *gnmi.SetRequest) (*gnmi.SetResponse, error) {
	user, err := s.authorize(ctx)
	if err != nil {
		return nil, err
	}
	type op struct {
		path   *gnmi.Path
		raw    []byte
		delete bool
		kind   gnmi.UpdateResult_Operation
	}
	var ops []op
	prefix := pathParts(req.Prefix)
	for _, p := range req.Delete {
		ops = append(ops, op{path: p, delete: true, kind: gnmi.UpdateResult_DELETE})
	}
	for _, u := range req.Replace {
		raw, err := typedValueBytes(u.Val)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		ops = append(ops, op{path: u.Path, raw: raw, kind: gnmi.UpdateResult_REPLACE})
	}
	for _, u := range req.Update {
		raw, err := typedValueBytes(u.Val)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		ops = append(ops, op{path: u.Path, raw: raw, kind: gnmi.UpdateResult_UPDATE})
	}
	if len(ops) == 0 {
		return &gnmi.SetResponse{Timestamp: time.Now().UnixNano()}, nil
	}
	_, _, _, err = s.engine.GNMIApply(user, func(cfg *config.Config) error {
		for _, o := range ops {
			full := &gnmi.Path{}
			full.Element = append(full.Element, prefix...)
			full.Element = append(full.Element, pathParts(o.path)...)
			if err := applySetUpdate(cfg, full, o.raw, o.delete); err != nil {
				return err
			}
		}
		return nil
	}, "gNMI set")
	if err != nil {
		if strings.Contains(err.Error(), "permission denied") {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		if strings.Contains(err.Error(), "configuration conflict") {
			return nil, status.Error(codes.Aborted, err.Error())
		}
		if strings.Contains(err.Error(), "configuration check failed") || strings.Contains(err.Error(), "parse") || strings.Contains(err.Error(), "unsupported") || strings.Contains(err.Error(), "must") {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	resp := &gnmi.SetResponse{Timestamp: time.Now().UnixNano()}
	for _, o := range ops {
		resp.Response = append(resp.Response, &gnmi.UpdateResult{Path: o.path, Op: o.kind})
	}
	return resp, nil
}

// Subscribe supports ONCE/POLL snapshots and a simple STREAM snapshot loop.
func (s *Server) Subscribe(stream gnmi.GNMI_SubscribeServer) error {
	user, err := s.authorize(stream.Context())
	if err != nil {
		return err
	}
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	sub := req.GetSubscribe()
	if sub == nil {
		return status.Error(codes.InvalidArgument, "subscribe request is required")
	}
	cfg, _, _, err := s.engine.GNMIConfig(user)
	if err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	now := time.Now().UnixNano()
	for _, subItem := range sub.Subscription {
		full := append(pathParts(sub.Prefix), pathParts(subItem.Path)...)
		val, err := s.getValue(cfg, full)
		if err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		prefix := sub.Prefix
		if prefix == nil {
			prefix = &gnmi.Path{}
		}
		if err := stream.Send(&gnmi.SubscribeResponse{Response: &gnmi.SubscribeResponse_Update{Update: &gnmi.Notification{
			Timestamp: now, Prefix: prefix,
			Update: []*gnmi.Update{{Path: subItem.Path, Val: jsonValue(val)}},
		}}}); err != nil {
			return err
		}
	}
	if err := stream.Send(&gnmi.SubscribeResponse{Response: &gnmi.SubscribeResponse_SyncResponse{SyncResponse: true}}); err != nil {
		return err
	}
	return nil
}
