package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func init() {
	settingsSetCmd.Flags().Duration("reconcile-interval", 0, "The time between two reconciles of a client, for example 30m (from 5m to 24h)")
	adminCmd.AddCommand(settingsCmd, settingsSetCmd)
}

var settingsCmd = &cobra.Command{
	Use:   "settings",
	Short: "Show the settings of the server that all machines use",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.GetSettings(ctx, &api.GetSettingsRequest{})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "reconcile interval: %s\n",
				time.Duration(res.GetSettings().GetReconcileIntervalSeconds())*time.Second)
			return err
		})
	},
}

var settingsSetCmd = &cobra.Command{
	Use:   "settings-set",
	Short: "Change the settings of the server that all machines use",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		interval, _ := cmd.Flags().GetDuration("reconcile-interval")
		if interval == 0 {
			return errors.New("--reconcile-interval is required")
		}
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			_, err := c.UpdateSettings(ctx, &api.UpdateSettingsRequest{
				Settings: &api.Settings{ReconcileIntervalSeconds: int64(interval / time.Second)},
			})
			return err
		})
	},
}
