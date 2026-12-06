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

// defaultExpiryCheck is the default interval between two checks for certificates to renew.
const defaultExpiryCheck = 30 * time.Minute

func init() {
	rootCmd.AddCommand(serveCmd)

	flags := serveCmd.PersistentFlags()
	flags.IntP("port", "p", defaultPort, "TCP port for the gRPC API")
	flags.Bool("agree", false,
		"Accept the Terms of Service of the ACME CA. The server does not start without it.")
	flags.StringP(
		"directory",
		"D",
		"https://acme-staging-v02.api.letsencrypt.org/directory",
		"URL of the ACME directory",
	)
	flags.StringP("dns-provider", "P", "", "DNS provider for DNS-01 challenges (digitalocean)")
	flags.StringSliceP("domains", "d", nil, "Domain allowlist: base domains that the server issues certificates for")
	flags.StringP("email", "e", "", "Contact email for the ACME account")
	flags.StringP(
		"storage",
		"s",
		DefaultIntercertDir+"/server-data",
		"Directory for certificates, keys and ACME account data",
	)
	flags.DurationP("expiry", "x", defaultExpiryCheck, "Interval between two checks for certificates to renew")

	// The configuration file can also set each flag, under the "server" key.
	bindPrefixedFlags(serveCmd, "server",
		"port", "agree", "directory", "dns-provider", "domains", "storage", "email", "expiry")
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start a server",
	Long:  `Start the server. The server gets certificates from the ACME CA and delivers them to clients.`,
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
			return errors.New("accept the ACME Terms of Service with --agree or server.agree")
		}
		return server.Run(ctx, &c, UserAgent(), logger)
	},
}
