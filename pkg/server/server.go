package server

import (
	"log/slog"
	"net"
	"os"
	"strconv"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"google.golang.org/grpc"
)

// StartServer spawns a server instance given a server config
func StartServer(config *config.ServerConfig, userAgent string, logger *slog.Logger) {
	s := grpc.NewServer()

	issuerService := NewIssuerService(config, userAgent, logger)
	defer issuerService.cache.Stop()

	api.RegisterCertificateIssuerServiceServer(s, issuerService)

	ln, err := net.Listen("tcp", "0.0.0.0:"+strconv.Itoa(config.Port))

	if err != nil {
		logger.Error("could not listen", "error", err)
		os.Exit(1)
	}

	logger.Info("listening", "port", config.Port)

	if err := s.Serve(ln); err != nil {
		logger.Error("failed to serve", "error", err)
		os.Exit(1)
	}
}
