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

	// Flags
	clientCmd.PersistentFlags().StringP("host", "H", "localhost", "The host (server) to connect to")
	clientCmd.PersistentFlags().IntP("port", "p", defaultPort, "The port the server will listen on")
	clientCmd.PersistentFlags().
		StringP("storage", "s", DefaultIntercertDir+"/client-data", "The place to store certificates and other data")
	clientCmd.PersistentFlags().StringArrayP("domains", "D", []string{}, "The domains to request certs for")

	// Load clientCmd.PersistentFlags() values from config
	bindPrefixedFlags(clientCmd, "client", "host", "port", "storage", "domains")
}

var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Start a client instance",
	Long:  `Start a client instance, connecting to a running server instance`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		c := config.ClientConfig{
			Hostname: viper.GetString("client.host"),
			Port:     viper.GetInt("client.port"),
			Storage:  viper.GetString("client.storage"),
			Domains:  viper.GetStringSlice("client.domains"),
		}

		return client.StartClient(ctx, &c, UserAgent(), logger.With("component", "client"))
	},
}
