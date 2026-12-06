package cmd

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// defaultPort is the default gRPC port of the server.
const defaultPort = 6300

// PrintErrorAndExit logs err and stops the process with exit code 1.
func PrintErrorAndExit(err error) {
	logger.Error("the command stopped with an error", "error", err)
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
