package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func TestAuditLog(t *testing.T) {
	t.Parallel()
	var out syncBuffer
	a := newAuditLog(slog.New(slog.NewJSONHandler(&out, nil)))
	ctx := t.Context()

	// A refused call is in the audit log.
	refuse := func(context.Context, any) (any, error) {
		return nil, status.Error(codes.Unauthenticated, "a verified client certificate is necessary")
	}
	_, _ = a.unary(ctx, &api.IssueCertRequest{DnsName: "web.example.com"},
		&grpc.UnaryServerInfo{FullMethod: api.CertificateIssuerService_IssueCert_FullMethodName}, refuse)
	// A ping is not.
	_, _ = a.unary(ctx, &api.PingRequest{},
		&grpc.UnaryServerInfo{FullMethod: api.CertificateIssuerService_Ping_FullMethodName}, refuse)
	// A stream has an event at the start and at the end.
	stream := &recvStream{ctx: ctx, req: &api.OnCertificateRenewalRequest{DnsNames: []string{"a.example.com"}}}
	_ = a.stream(nil, stream, &grpc.StreamServerInfo{
		FullMethod: api.CertificateIssuerService_OnCertificateRenewal_FullMethodName,
	}, func(_ any, ss grpc.ServerStream) error {
		return ss.RecvMsg(&api.OnCertificateRenewalRequest{})
	})

	var events []map[string]any
	for line := range strings.Lines(out.String()) {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	want := []struct{ event, method, code string }{
		{"call", "IssueCert", "Unauthenticated"},
		{"stream_start", "OnCertificateRenewal", "OK"},
		{"stream_end", "OnCertificateRenewal", "OK"},
	}
	if len(events) != len(want) {
		t.Fatalf("audit events = %v, want %d", events, len(want))
	}
	for i, w := range want {
		if events[i]["event"] != w.event || events[i]["method"] != w.method || events[i]["code"] != w.code {
			t.Errorf("event %d = %v, want %+v", i, events[i], w)
		}
	}
	if events[0]["dns_name"] != "web.example.com" || events[0]["error"] == nil {
		t.Errorf("the refused call has no DNS name or error: %v", events[0])
	}
	if names, _ := events[2]["dns_names"].([]any); len(names) != 1 || names[0] != "a.example.com" {
		t.Errorf("the stream end has no DNS names: %v", events[2])
	}
}

// recvStream is a server stream that receives one request.
type recvStream struct {
	grpc.ServerStream

	ctx context.Context //nolint:containedctx // The stream must return its context.
	req *api.OnCertificateRenewalRequest
}

func (s *recvStream) Context() context.Context { return s.ctx }

func (s *recvStream) RecvMsg(m any) error {
	m.(*api.OnCertificateRenewalRequest).DnsNames = s.req.GetDnsNames()
	return nil
}

// TestAuditNamesClip makes sure that an audit event does not grow with the request.
func TestAuditNamesClip(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 1000)
	names := make([]string, 50)
	for i := range names {
		names[i] = long
	}
	attrs := auditNames(names)
	logged, _ := attrs[1].([]string)
	if len(logged) != maxAuditNames || attrs[3] != 50 {
		t.Fatalf("auditNames = %d names, count %v, want %d names, count 50", len(logged), attrs[3], maxAuditNames)
	}
	if got := clip(long); len(got) != 253+len("...") {
		t.Errorf("clip gives %d bytes, want %d", len(got), 253+len("..."))
	}
	if got := clip("web.example.com"); got != "web.example.com" {
		t.Errorf("clip changed a short string to %q", got)
	}
}
