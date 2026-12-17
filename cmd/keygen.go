package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/evenh/intercert/pkg/identity"
)

func init() {
	rootCmd.AddCommand(keygenCmd)
}

var keygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "Make an enrollment key",
	Long: `Make a random enrollment key and show it with its SHA-256 hash.
Use this command for the initial policy in the server configuration. Put only the hash in
server.policy.keys. To make a key on a running server, use "intercert admin key-create".`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		key, hash := identity.NewEnrollmentKey()
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "key:    %s\nsha256: %s\n", key, hash)
		return err
	},
}
