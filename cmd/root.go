package cmd

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/logging"
)

var (
	logger = newDefaultLogger(false)

	// intercertDir is the default directory for all intercert data. It is empty if the process
	// has no home directory.
	intercertDir = constructDir()
	// Version is the release version of this binary. The release build sets it with -ldflags.
	Version = "DEV-SNAPSHOT"
	// Commit is the git commit of this binary. The release build sets it with -ldflags. If it
	// is empty, commit uses the revision that go build adds.
	Commit = ""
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
	configHelp := "Configuration file. The default is config.yaml in " + intercertDir
	if intercertDir == "" {
		configHelp = "Configuration file. Without a home directory, there is no default"
	}
	rootCmd.PersistentFlags().String("config", "", configHelp)
	rootCmd.PersistentFlags().Bool("debug", false, "Write debug messages to the log")
	if err := viper.BindPFlag("debug", rootCmd.PersistentFlags().Lookup("debug")); err != nil {
		printErrorAndExit(err)
	}
}

// initConfig reads the configuration file of --config, or config.yaml from intercertDir.
func initConfig() {
	viper.SetConfigType("yaml")
	readEnv()
	switch file, _ := rootCmd.PersistentFlags().GetString("config"); {
	case file != "":
		viper.SetConfigFile(file)
	case intercertDir != "":
		viper.SetConfigName("config")
		viper.AddConfigPath(intercertDir)
	default:
		return
	}
	// Without a configuration file, the flags and their defaults apply.
	if err := viper.ReadInConfig(); err != nil && !errors.As(err, &viper.ConfigFileNotFoundError{}) {
		printErrorAndExit(fmt.Errorf("read configuration: %w", err))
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
		printErrorAndExit(err)
	}
}

// constructDir returns ~/.intercert, or an empty string if the process has no home directory.
// inIntercertDir returns the path of name in intercertDir, or "" if there is no intercertDir.
// A default path must not be relative to the working directory.
func inIntercertDir(name string) string {
	if intercertDir == "" {
		return ""
	}
	return filepath.Join(intercertDir, name)
}

func constructDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".intercert")
}

func newDefaultLogger(debug bool) *slog.Logger {
	l := logging.NewLogger(os.Stdout, debug)
	slog.SetDefault(l) // The standard log package also writes through slog.
	return l
}

// commit returns the git commit of this binary: Commit from -ldflags, or the revision that go
// build adds, or "N/A".
func commit() string {
	if Commit != "" {
		return Commit
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return s.Value[:min(len(s.Value), 12)]
			}
		}
	}
	return "N/A"
}

// buildAttrs returns the log attributes of this binary: the version, the commit, the time of the
// commit, whether the tree had changes, the Go version and the platform. The time and the
// changes come from the VCS data that go build adds.
func buildAttrs() []any {
	built, modified := "", false
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.time":
				built = s.Value
			case "vcs.modified":
				modified = s.Value == "true"
			}
		}
	}
	return []any{
		"version", Version, "commit", commit(), "commit_time", built, "modified", modified,
		"go", runtime.Version(), "platform", runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// logStart logs the start of a command with the build of this binary.
func logStart(l *slog.Logger, command string) {
	l.Info("starting intercert", append([]any{"command", command}, buildAttrs()...)...)
}

// userAgent returns the User-Agent string for ACME and gRPC requests.
func userAgent() string {
	return fmt.Sprintf("intercert v%s (%s); %s-%s", Version, commit(), runtime.GOOS, runtime.GOARCH)
}
