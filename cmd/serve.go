package cmd

import (
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/server"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// defaultExpiryCheck is how often the server checks for certificates to renew.
const defaultExpiryCheck = 30 * time.Minute

func init() {
	rootCmd.AddCommand(serveCmd)

	flags := serveCmd.PersistentFlags()
	flags.IntP("port", "p", defaultPort, "The port the server will listen on")
	flags.Bool("agree", false,
		"Whether you accept the ACME providers Terms of Service. Must be set to true in order to start server.")
	flags.StringP("directory", "D", "https://acme-staging-v02.api.letsencrypt.org/directory", "URL to ACME directory")
	flags.StringP("dns-provider", "P", "", "The DNS provider to use - see docs for valid providers.")
	flags.StringSliceP("domains", "d", nil, "Domains to whitelist")
	flags.StringP("email", "e", "", "The email to register with the ACME provider")
	flags.StringP("storage", "s", DefaultIntercertDir+"/server-data", "The place to store certificates and other data")
	flags.DurationP("expiry", "x", defaultExpiryCheck, "How often to check for expired certificates")

	// Load serveCmd.PersistentFlags() values from config
	bindPrefixedFlags(serveCmd, "server",
		"port", "agree", "directory", "dns-provider", "domains", "storage", "email", "expiry")
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start a server instance",
	Long:  `Start the server component, doing the interaction with the ACME server and connected clients`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		c := config.ServerConfig{
			Port:          viper.GetInt("server.port"),
			Agree:         viper.GetBool("server.agree"),
			Directory:     viper.GetString("server.directory"),
			DNSProvider:   viper.GetString("server.dns-provider"),
			Domains:       viper.GetStringSlice("server.domains"),
			Email:         viper.GetString("server.email"),
			Storage:       viper.GetString("server.storage"),
			ExpiryCheckAt: viper.GetDuration("server.expiry"),
		}
		if !c.Agree {
			return errors.New("the ACME ToS must be agreed to")
		}
		return server.Run(ctx, &c, UserAgent(), logger)
	},
}
