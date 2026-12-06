package cmd

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// defaultPort is the gRPC port shared by the server and client defaults.
const defaultPort = 6300

// PrintErrorAndExit logs a fatal error and exits the process with return code 1.
func PrintErrorAndExit(err error) {
	logger.Error("command failed", "error", err)
	os.Exit(1)
}

func bindPrefixedFlag(cmd *cobra.Command, prefix string, key string) {
	err := viper.BindPFlag(prefix+"."+key, cmd.PersistentFlags().Lookup(key))

	if err != nil {
		PrintErrorAndExit(err)
	}
}

func bindPrefixedFlags(cmd *cobra.Command, prefix string, keys ...string) {
	for _, key := range keys {
		bindPrefixedFlag(cmd, prefix, key)
	}
}
