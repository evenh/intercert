package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/server"
	"github.com/evenh/intercert/pkg/store"
)

func init() {
	serveCmd.AddCommand(rotateEncryptionKeyCmd)
}

var rotateEncryptionKeyCmd = &cobra.Command{
	Use:   "rotate-encryption-key",
	Short: "Encrypt all stored values again with the current encryption key",
	Long: `Encrypt each value in the database again with the key of --encryption-key-file.
The command decrypts each value with the current key or with the key of --previous-encryption-key-file.
If one value decrypts with neither key, the command changes nothing.
Before you run it, deploy all replicas with the new key as the current key and the old key as the previous key.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		c := config.ServerConfig{
			DatabaseURL:               viper.GetString("server.database-url"),
			EncryptionKeyFile:         viper.GetString("server.encryption-key-file"),
			PreviousEncryptionKeyFile: viper.GetString("server.previous-encryption-key-file"),
		}
		if c.DatabaseURL == "" || c.EncryptionKeyFile == "" {
			return errors.New("set --database-url and --encryption-key-file")
		}
		current, previous, err := server.ReadEncryptionKeys(&c)
		if err != nil {
			return err
		}
		db, err := store.Open(ctx, c.DatabaseURL)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		storage, err := store.NewPostgresStorage(db, current, logger, previous...)
		if err != nil {
			return err
		}
		rewritten, unchanged, err := storage.RotateEncryptionKey(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Encrypted %d values again. %d values used the current key already.\n", rewritten, unchanged)
		return err
	},
}
