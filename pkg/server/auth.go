package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// machineCacheTTL is the longest time that a replica uses a cached machine state. A deny, a revoke
// or a delete sends a notification that drops the entry on all replicas at once. If the
// notification is lost, the change takes effect on all replicas in this time.
const machineCacheTTL = 30 * time.Second

// isPublic reports whether a caller without a client certificate can use method.
func isPublic(method string) bool {
	switch method {
	case healthpb.Health_Check_FullMethodName, healthpb.Health_Watch_FullMethodName,
		// A new machine has no certificate yet. The CSR proves that it has the key.
		api.EnrollmentService_Enroll_FullMethodName, api.EnrollmentService_GetEnrollment_FullMethodName:
		return true
	default:
		return false
	}
}

// isAdmin reports whether method is in the admin API. An admin method needs a token, and a
// client certificate does not authorize it.
func isAdmin(method string) bool {
	return strings.HasPrefix(method, "/"+api.AdminService_ServiceDesc.ServiceName+"/")
}

// authenticateAdmin returns ctx with the principal of the bearer token. The admin methods check
// the role.
func (a *authenticator) authenticateAdmin(ctx context.Context) (context.Context, error) {
	if a.tokens == nil {
		return nil, status.Error(codes.Unimplemented, "the admin API is off: configure server.oidc")
	}
	raw, err := bearerToken(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	p, err := a.tokens.verify(ctx, raw)
	if errors.Is(err, errOIDCUnavailable) {
		a.logger.WarnContext(ctx, "cannot make sure that the admin token is valid", "error", err)
		return nil, status.Error(codes.Unavailable, "the OIDC provider is not available")
	}
	if err != nil {
		a.logger.WarnContext(ctx, "refused an admin token", "error", err)
		return nil, status.Error(codes.Unauthenticated, "the token is not valid")
	}
	if c, ok := ctx.Value(auditCallerKey{}).(*auditCaller); ok {
		c.actor = p.actor()
	}
	return context.WithValue(ctx, principalKey{}, p), nil
}

// machineKey is the context key for the authenticated store.Machine.
type machineKey struct{}

// machineFrom returns the authenticated machine of the call.
func machineFrom(ctx context.Context) (store.Machine, bool) {
	m, ok := ctx.Value(machineKey{}).(store.Machine)
	return m, ok
}

// authenticator finds the machine of each call from its verified client certificate. Only an
// approved machine can call a method that is not public.
type authenticator struct {
	// seen records the call of machine id from ip and returns the machine. It is store.SeenMachine
	// on the database of the server.
	seen   func(ctx context.Context, id, ip string) (store.Machine, error)
	logger *slog.Logger
	// tokens verifies the bearer tokens of the admin API. If it is nil, the admin API is off.
	tokens *tokenVerifier

	mu    sync.Mutex
	cache map[string]cachedMachine // machine ID → state
	// gen changes at each forget. A lookup that started before a forget does not fill the cache.
	gen uint64
}

type cachedMachine struct {
	machine store.Machine
	expires time.Time
}

func newAuthenticator(seen func(ctx context.Context, id, ip string) (store.Machine, error), logger *slog.Logger) *authenticator {
	return &authenticator{seen: seen, logger: logger, cache: map[string]cachedMachine{}}
}

// unary is the gRPC interceptor for unary calls.
func (a *authenticator) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	ctx, err := a.authenticate(ctx, info.FullMethod)
	if err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

// stream is the gRPC interceptor for streams.
func (a *authenticator) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx, err := a.authenticate(ss.Context(), info.FullMethod)
	if err != nil {
		return err
	}
	return handler(srv, &authenticatedStream{ServerStream: ss, ctx: ctx})
}

type authenticatedStream struct {
	grpc.ServerStream

	ctx context.Context //nolint:containedctx // The stream must return the context with the machine.
}

func (s *authenticatedStream) Context() context.Context { return s.ctx }

// authenticate returns ctx with the machine of the call. The error is a gRPC status.
func (a *authenticator) authenticate(ctx context.Context, method string) (context.Context, error) {
	if isPublic(method) {
		return ctx, nil
	}
	if isAdmin(method) {
		return a.authenticateAdmin(ctx)
	}
	id, err := peerMachineID(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	m, err := a.machine(ctx, id)
	if errors.Is(err, store.ErrMachineNotFound) {
		return nil, status.Error(codes.Unauthenticated, "the machine is not enrolled")
	}
	if err != nil {
		a.logger.ErrorContext(ctx, "cannot look up the machine", "machine_id", id, "error", err)
		return nil, status.Error(codes.Unavailable, "cannot look up the machine")
	}
	if m.State != store.MachineApproved {
		a.logger.WarnContext(ctx, "refused a call from a machine that is not approved", "machine_id", id, "state", m.State, "method", method)
		return nil, status.Error(codes.PermissionDenied, "the machine is "+string(m.State))
	}
	return context.WithValue(ctx, machineKey{}, m), nil
}

// machine returns the machine with ID id from the cache. If the cache entry is missing or
// expired, it calls seen, so the database records the time and address of the call at most once
// for each cache time. It does not cache errors.
func (a *authenticator) machine(ctx context.Context, id string) (store.Machine, error) {
	now := time.Now()
	a.mu.Lock()
	cached, ok := a.cache[id]
	gen := a.gen
	a.mu.Unlock()
	if ok && now.Before(cached.expires) {
		return cached.machine, nil
	}
	m, err := a.seen(ctx, id, peerIP(ctx))
	if err != nil {
		return store.Machine{}, err
	}
	// ponytail: the cache keeps one entry for each machine that called. Fewer than 500 machines
	// are expected. Add eviction if that changes.
	a.mu.Lock()
	if a.gen == gen {
		a.cache[id] = cachedMachine{machine: m, expires: now.Add(machineCacheTTL)}
	}
	a.mu.Unlock()
	return m, nil
}

// forget removes the cached state of the machine id, or all cached states if id is empty. The next
// call of the machine reads its state from the database.
func (a *authenticator) forget(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gen++
	if id == "" {
		clear(a.cache)
		return
	}
	delete(a.cache, id)
}

// peerIP returns the IP address of the peer of the call, or "" if it is not known. Behind a
// layer-4 load balancer, this is the address of the machine only if the load balancer keeps the
// source address.
func peerIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return ""
	}
	return host
}

// peerMachineID returns the machine ID of the verified client certificate of the call.
func peerMachineID(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", errors.New("the call has no peer")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 {
		return "", errors.New("a verified client certificate is necessary")
	}
	return identity.MachineID(tlsInfo.State.VerifiedChains[0][0].PublicKey)
}
