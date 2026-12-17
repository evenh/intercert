package server

import (
	"context"
	"log/slog"
	"path"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// auditLog writes one audit event for each call from a machine, also for a refused call. Each
// event has log_type=audit, so a log collector (for example Alloy) can send them to a SIEM.
// The events contain no keys, CSRs or certificates.
type auditLog struct {
	logger *slog.Logger
}

func newAuditLog(logger *slog.Logger) *auditLog {
	return &auditLog{logger: logger.With("log_type", "audit")}
}

// auditCaller holds the administrator of a call. The audit interceptor runs before the
// authenticator, so the authenticator fills it in.
type auditCaller struct {
	actor string
}

// auditCallerKey is the context key for the *auditCaller of the call.
type auditCallerKey struct{}

// audited reports whether calls of method get an audit event. Health checks and pings do not
// change state and come often.
func audited(method string) bool {
	return method != api.CertificateIssuerService_Ping_FullMethodName && path.Dir(method) != "/grpc.health.v1.Health"
}

// unary is the gRPC interceptor for unary calls. It must come before the authenticator.
func (a *auditLog) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if !audited(info.FullMethod) {
		return handler(ctx, req)
	}
	caller := &auditCaller{}
	ctx = context.WithValue(ctx, auditCallerKey{}, caller)
	start := time.Now()
	res, err := handler(ctx, req)
	a.record(ctx, "call", info.FullMethod, req, res, err, time.Since(start))
	return res, err
}

// stream is the gRPC interceptor for streams. A stream gets one event when the request arrives
// and one when the stream ends.
func (a *auditLog) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if !audited(info.FullMethod) {
		return handler(srv, ss)
	}
	s := &auditedStream{ServerStream: ss, started: func(req any) {
		a.record(ss.Context(), "stream_start", info.FullMethod, req, nil, nil, 0)
	}}
	start := time.Now()
	err := handler(srv, s)
	a.record(ss.Context(), "stream_end", info.FullMethod, s.request(), nil, err, time.Since(start))
	return err
}

// record writes the audit event. The machine ID comes from the client certificate, or from the
// response of an enrollment.
func (a *auditLog) record(ctx context.Context, event, method string, req, res any, err error, duration time.Duration) {
	attrs := []any{
		logEvent, event,
		methodKey, path.Base(method),
		"ip", peerIP(ctx),
		logCode, status.Code(err).String(),
	}
	if duration > 0 {
		attrs = append(attrs, "duration", duration)
	}
	// The enrollment responses carry the machine ID and the state in an Enrollment.
	if r, ok := res.(interface{ GetEnrollment() *api.Enrollment }); ok {
		res = r.GetEnrollment()
	}
	id, _ := peerMachineID(ctx)
	if r, ok := res.(interface{ GetMachineId() string }); ok && id == "" {
		id = r.GetMachineId()
	}
	if r, ok := req.(interface{ GetMachineId() string }); ok && id == "" {
		id = r.GetMachineId()
	}
	if id != "" {
		attrs = append(attrs, "machine_id", clip(id))
	}
	if c, ok := ctx.Value(auditCallerKey{}).(*auditCaller); ok && c.actor != "" {
		attrs = append(attrs, "actor", c.actor)
	}
	if r, ok := req.(interface{ GetHostname() string }); ok {
		attrs = append(attrs, "hostname", clip(r.GetHostname()))
	}
	if r, ok := req.(interface{ GetDnsName() string }); ok {
		attrs = append(attrs, "dns_name", clip(r.GetDnsName()))
	}
	if r, ok := req.(interface{ GetDnsNames() []string }); ok {
		attrs = append(attrs, auditNames(r.GetDnsNames())...)
	}
	if r, ok := req.(*api.ReportStatusRequest); ok {
		names := make([]string, 0, len(r.GetStatuses()))
		for _, st := range r.GetStatuses() {
			names = append(names, st.GetDnsName())
		}
		attrs = append(attrs, auditNames(names)...)
	}
	if r, ok := req.(interface{ GetCheckId() string }); ok && r.GetCheckId() != "" {
		attrs = append(attrs, "check_id", clip(r.GetCheckId()))
	}
	if r, ok := res.(interface{ GetState() api.EnrollmentState }); ok {
		attrs = append(attrs, "state", r.GetState().String())
	}
	if err != nil {
		attrs = append(attrs, "error", clip(status.Convert(err).Message()))
	}
	a.logger.InfoContext(ctx, "client call", attrs...)
}

// auditedStream keeps the first request of a stream for the audit event.
type auditedStream struct {
	grpc.ServerStream

	started func(req any)
	mu      sync.Mutex
	req     any
}

func (s *auditedStream) RecvMsg(m any) error {
	err := s.ServerStream.RecvMsg(m)
	if err != nil {
		return err
	}
	s.mu.Lock()
	first := s.req == nil
	if first {
		s.req = m
	}
	s.mu.Unlock()
	if first {
		s.started(m)
	}
	return nil
}

func (s *auditedStream) request() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.req
}

// maxAuditNames is the largest number of DNS names in one audit event.
const maxAuditNames = 10

// auditNames returns the attributes for names: not more than maxAuditNames clipped names and
// the count. The caller can be anonymous, so the event must not grow with the request.
func auditNames(names []string) []any {
	logged := make([]string, 0, min(len(names), maxAuditNames))
	for _, n := range names[:min(len(names), maxAuditNames)] {
		logged = append(logged, clip(n))
	}
	return []any{"dns_names", logged, "dns_names_count", len(names)}
}

// clip returns s with not more than 253 bytes, the length of a DNS name.
func clip(s string) string {
	const maxLen = 253
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}

// The keys of the structured audit log lines.
const (
	logEvent = "event"
	logCode  = "code"
)
