package cmd

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/logging"
)

var (
	logger = newDefaultLogger(false)

	// DefaultIntercertDir is the default directory for all intercert data.
	DefaultIntercertDir = constructDir()
	// Version is the release version of this binary. The release build sets it with -ldflags.
	Version = "DEV-SNAPSHOT"
	// Commit is the git commit of this binary. The release build sets it with -ldflags.
	Commit = "N/A"
)

var rootCmd = &cobra.Command{
	SilenceErrors: true,
	SilenceUsage:  true,
	Use:           "intercert",
	Short:         "intercert - ACME certificates for machines on a private network",
	Long:          `intercert gets ACME certificates with DNS-01 validation and delivers them to machines that the CA cannot reach.`,
}

func init() {
	cobra.OnInitialize(initConfig)
	rootCmd.PersistentFlags().String("config", "",
		"Configuration file. The default is config.yaml in "+DefaultIntercertDir)
	rootCmd.PersistentFlags().Bool("debug", false, "Write debug messages to the log")
	if err := viper.BindPFlag("debug", rootCmd.PersistentFlags().Lookup("debug")); err != nil {
		PrintErrorAndExit(err)
	}
}

// initConfig reads the configuration file of --config, or config.yaml from DefaultIntercertDir.
func initConfig() {
	viper.SetConfigType("yaml")
	readEnv()
	if file, _ := rootCmd.PersistentFlags().GetString("config"); file != "" {
		viper.SetConfigFile(file)
	} else {
		viper.SetConfigName("config")
		viper.AddConfigPath(DefaultIntercertDir)
	}
	// Without a configuration file, the flags and their defaults apply.
	if err := viper.ReadInConfig(); err != nil && !errors.As(err, &viper.ConfigFileNotFoundError{}) {
		PrintErrorAndExit(fmt.Errorf("read configuration: %w", err))
	}
	if viper.GetBool("debug") {
		logger = newDefaultLogger(true)
	}
}

// readEnv lets each key come from the environment, for example INTERCERT_SERVER_DATABASE_URL
// for server.database-url.
func readEnv() {
	viper.SetEnvPrefix("intercert")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	viper.AutomaticEnv()
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		PrintErrorAndExit(err)
	}
}

func constructDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		PrintErrorAndExit(fmt.Errorf("find the home directory: %w", err))
	}
	return filepath.Join(home, ".intercert")
}

func newDefaultLogger(debug bool) *slog.Logger {
	l := logging.NewLogger(os.Stdout, debug)
	slog.SetDefault(l) // The standard log package also writes through slog.
	return l
}

// UserAgent returns the User-Agent string for ACME and gRPC requests.
func UserAgent() string {
	return fmt.Sprintf("intercert v%s (%s); %s-%s", Version, Commit, runtime.GOOS, runtime.GOARCH)
}
