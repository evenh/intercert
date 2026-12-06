package cmd

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/client"
	"github.com/evenh/intercert/pkg/config"
)

func init() {
	rootCmd.AddCommand(clientCmd)

	clientCmd.PersistentFlags().StringP("host", "H", "localhost", "Host name of the server")
	clientCmd.PersistentFlags().IntP("port", "p", defaultPort, "gRPC port of the server")
	clientCmd.PersistentFlags().
		StringP("storage", "s", DefaultIntercertDir+"/client-data", "Directory for certificates and other client data")
	clientCmd.PersistentFlags().String("enrollment-key-file", "",
		"File with the enrollment key. The client reads it only to enroll. If a policy rule allows the key, the server approves the machine at once")
	clientCmd.PersistentFlags().String("server-ca-file", "",
		"PEM file with the CA certificates for the server certificate. Without it, the client uses the system roots")
	clientCmd.PersistentFlags().StringArrayP("domains", "D", []string{}, "DNS names to get certificates for")

	// The configuration file can also set each flag, under the "client" key.
	bindPrefixedFlags(
		clientCmd,
		"client",
		"host",
		"port",
		"storage",
		"domains",
		"server-ca-file",
		"enrollment-key-file",
	)
	clientCmd.AddCommand(enrollCmd)
}

var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Start a client",
	Long:  `Start a client. The client connects to the server, gets certificates and writes them to disk.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		c := clientConfig()
		return client.Run(ctx, c, UserAgent(), logger.With("component", "client"))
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
		return client.Enroll(ctx, clientConfig(), UserAgent(), logger.With("component", "client"))
	},
}

// clientConfig returns the client configuration from the flags and the configuration file.
func clientConfig() *config.ClientConfig {
	return &config.ClientConfig{
		Hostname:          viper.GetString("client.host"),
		Port:              viper.GetInt("client.port"),
		Storage:           viper.GetString("client.storage"),
		Domains:           viper.GetStringSlice("client.domains"),
		ServerCAFile:      viper.GetString("client.server-ca-file"),
		EnrollmentKeyFile: viper.GetString("client.enrollment-key-file"),
	}
}
