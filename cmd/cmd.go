package cmd

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// defaultPort is the default gRPC port of the server.
const defaultPort = 6300

// printErrorAndExit logs err and stops the process with exit code 1.
func printErrorAndExit(err error) {
	logger.Error("the command stopped with an error", "error", err)
	os.Exit(1)
}

// bindFlags binds each persistent flag of cmd to the key prefix.name, so that the
// configuration file can also set the flag.
func bindFlags(cmd *cobra.Command, prefix string) {
	cmd.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if err := viper.BindPFlag(prefix+"."+f.Name, f); err != nil {
			printErrorAndExit(err)
		}
	})
}
