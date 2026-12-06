package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/evenh/intercert/pkg/identity"
	"github.com/evenh/intercert/pkg/store"
)

// machineCacheTTL is the longest time that a replica uses a cached machine state. A revoke takes
// effect on all replicas in this time.
const machineCacheTTL = 30 * time.Second

// isPublic reports whether a caller without a client certificate can use method.
func isPublic(method string) bool {
	switch method {
	case healthpb.Health_Check_FullMethodName, healthpb.Health_Watch_FullMethodName:
		return true
	default:
		return false
	}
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
	lookup func(ctx context.Context, id string) (store.Machine, error)
	logger *slog.Logger

	mu    sync.Mutex
	cache map[string]cachedMachine // machine ID → state
}

type cachedMachine struct {
	machine store.Machine
	expires time.Time
}

func newAuthenticator(
	lookup func(ctx context.Context, id string) (store.Machine, error),
	logger *slog.Logger,
) *authenticator {
	return &authenticator{lookup: lookup, logger: logger, cache: map[string]cachedMachine{}}
}

// unary is the gRPC interceptor for unary calls.
func (a *authenticator) unary(
	ctx context.Context,
	req any,
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	ctx, err := a.authenticate(ctx, info.FullMethod)
	if err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

// stream is the gRPC interceptor for streams.
func (a *authenticator) stream(
	srv any,
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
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
		a.logger.WarnContext(ctx, "refused a call from a machine that is not approved",
			"machine_id", id, "state", m.State, "method", method)
		return nil, status.Error(codes.PermissionDenied, "the machine is "+string(m.State))
	}
	a.logger.DebugContext(ctx, "client call", "machine_id", id, "hostname", m.Hostname, "method", method)
	return context.WithValue(ctx, machineKey{}, m), nil
}

// machine returns the machine with ID id from the cache, or from lookup if the cache entry is
// missing or expired. It does not cache errors.
func (a *authenticator) machine(ctx context.Context, id string) (store.Machine, error) {
	now := time.Now()
	a.mu.Lock()
	cached, ok := a.cache[id]
	a.mu.Unlock()
	if ok && now.Before(cached.expires) {
		return cached.machine, nil
	}
	m, err := a.lookup(ctx, id)
	if err != nil {
		return store.Machine{}, err
	}
	// ponytail: the cache keeps one entry for each machine that called. Fewer than 500 machines
	// are expected. Add eviction if that changes.
	a.mu.Lock()
	a.cache[id] = cachedMachine{machine: m, expires: now.Add(machineCacheTTL)}
	a.mu.Unlock()
	return m, nil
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
