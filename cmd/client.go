package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/client"
	"github.com/evenh/intercert/pkg/config"
)

// defaultRetryPeriod is how long the client tries again after a failed certificate request.
const defaultRetryPeriod = 14 * 24 * time.Hour

func init() {
	rootCmd.AddCommand(clientCmd)

	clientCmd.PersistentFlags().StringP("host", "H", "localhost", "Host name of the server")
	clientCmd.PersistentFlags().IntP("port", "p", defaultPort, "gRPC port of the server")
	clientCmd.PersistentFlags().
		StringP("storage", "s", inIntercertDir("client-data"), "Directory for certificates and other client data")
	clientCmd.PersistentFlags().String("enrollment-key-file", "",
		"File with the enrollment key. The client reads it only to enroll. If a policy rule allows the key, the server approves the machine at once")
	clientCmd.PersistentFlags().String("server-ca-file", "",
		"PEM file with the CA certificates for the server certificate. Without it, the client uses the system roots")
	clientCmd.PersistentFlags().String("metrics-addr", "",
		"Address of the /metrics listener, for example 127.0.0.1:6302. If empty, the listener is off")
	clientCmd.PersistentFlags().Duration("retry-period", defaultRetryPeriod,
		"How long the client tries again after a failed certificate request. Then it asks again at each reconcile (each hour by default)")
	clientCmd.Flags().Bool("service", false, "Run under the Windows service control manager. The log goes to client.log in the storage directory")

	bindFlags(clientCmd, "client")
	clientCmd.AddCommand(enrollCmd)
}

var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Start a client",
	Long:  `Start a client. The client connects to the server, gets certificates and writes them to disk.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		c, err := clientConfig()
		if err != nil {
			return err
		}
		// run reads logger when it starts, because the service changes the logger first.
		run := func(ctx context.Context) error {
			logStart(logger, "client")
			return client.Run(ctx, c, userAgent(), logger.With("component", "client"))
		}
		if service, _ := cmd.Flags().GetBool("service"); service {
			return runService(cmd.Context(), c.Storage, run)
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return run(ctx)
	},
}

var enrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Enroll the machine and stop",
	Long: `Make the machine key, enroll the machine and wait until the server approves it.
If the machine has a valid identity, the command does nothing. Thus it is safe to run on each
Ansible play.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		c, err := clientConfig()
		if err != nil {
			return err
		}
		logStart(logger, "client enroll")
		return client.Enroll(ctx, c, userAgent(), logger.With("component", "client"))
	},
}

// clientConfig returns the client configuration from the flags and the configuration file. An
// unknown field in client.certificates is an error.
func clientConfig() (*config.ClientConfig, error) {
	var certs []config.Certificate
	if err := viper.UnmarshalKey("client.certificates", &certs, func(dc *mapstructure.DecoderConfig) {
		dc.ErrorUnused = true
	}); err != nil {
		return nil, fmt.Errorf("read client.certificates: %w", err)
	}
	if file := viper.ConfigFileUsed(); file != "" {
		if err := client.CheckConfigFile(file); err != nil {
			return nil, err
		}
	}
	storage := viper.GetString("client.storage")
	if storage == "" {
		return nil, errors.New("the storage directory is empty: set --storage or client.storage")
	}
	return &config.ClientConfig{
		Certificates:      certs,
		Hostname:          viper.GetString("client.host"),
		Port:              viper.GetInt("client.port"),
		Storage:           storage,
		ServerCAFile:      viper.GetString("client.server-ca-file"),
		EnrollmentKeyFile: viper.GetString("client.enrollment-key-file"),
		MetricsAddr:       viper.GetString("client.metrics-addr"),
		RetryPeriod:       viper.GetDuration("client.retry-period"),
	}, nil
}
