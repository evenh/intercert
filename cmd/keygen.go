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
Give the key to the machines, for example in Ansible Vault.
Put only the hash in server.policy.keys in the server configuration.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		key, hash, err := identity.NewEnrollmentKey()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "key:    %s\nsha256: %s\n", key, hash)
		return err
	},
}
