package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"time"

	"google.golang.org/grpc"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
)

// shutdownTimeout is the longest time that GracefulStop can take. Renewal streams stay open
// until the client disconnects, so GracefulStop alone does not return.
const shutdownTimeout = 20 * time.Second

// Run serves the issuer API until ctx is canceled. Then it stops the server gracefully.
func Run(ctx context.Context, config *config.ServerConfig, userAgent string, logger *slog.Logger) error {
	encryptionKey, err := store.ReadEncryptionKey(config.EncryptionKeyFile)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, config.DatabaseURL)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	storage, err := store.NewCertMagicStorage(db, encryptionKey, logger.With("component", "store"))
	if err != nil {
		return err
	}

	issuerService, err := NewIssuerService(config, storage, userAgent, logger)
	if err != nil {
		return err
	}
	defer issuerService.cache.Stop()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(config.Port)))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", config.Port, err)
	}

	s := grpc.NewServer()
	api.RegisterCertificateIssuerServiceServer(s, issuerService)
	logger.InfoContext(ctx, "listening", "port", config.Port)
	return serve(ctx, s, ln, shutdownTimeout)
}

// serve runs s on ln until ctx is canceled or Serve returns an error. At shutdown, the calls
// in progress have timeout to complete. Then serve closes the remaining connections.
func serve(ctx context.Context, s *grpc.Server, ln net.Listener, timeout time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		force := time.AfterFunc(timeout, s.Stop)
		defer force.Stop()
		s.GracefulStop()
	}()

	err := s.Serve(ln)
	cancel()
	<-stopped
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
