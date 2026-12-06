package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/evenh/intercert/pkg/store"
)

func init() {
	rootCmd.AddCommand(adminCmd)
	adminCmd.PersistentFlags().String("database-url", "",
		"Postgres connection URL of the server. The default is server.database-url in the configuration file")
	adminCmd.AddCommand(machinesCmd, approveCmd, denyCmd, revokeCmd)
}

var adminCmd = &cobra.Command{
	Use:   "admin",
	Short: "Manage machines and DNS names",
	Long: `Manage machines and DNS names in the database of the server.
A change applies to all replicas in not more than 30 seconds.`,
}

var machinesCmd = &cobra.Command{
	Use:   "machines",
	Short: "Show the machines and the DNS names that wait for a decision",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withDB(cmd, func(ctx context.Context, db *sql.DB) error {
			machines, err := store.ListMachines(ctx, db)
			if err != nil {
				return err
			}
			names, err := store.ListNames(ctx, db)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0) //nolint:mnd // Column padding.
			_, _ = fmt.Fprintln(w, "MACHINE ID\tHOSTNAME\tSTATE\tLAST IP\tLAST SEEN\tENROLLMENT KEY")
			for _, m := range machines {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					m.ID, m.Hostname, m.State, m.LastIP, m.LastSeen.Format(time.RFC3339), m.EnrollmentKey)
			}
			if len(names) > 0 {
				_, _ = fmt.Fprintln(w, "\nMACHINE ID\tDNS NAME\tSTATE")
				for _, n := range names {
					_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", n.MachineID, n.DNSName, n.State)
				}
			}
			return w.Flush()
		})
	},
}

var approveCmd = &cobra.Command{
	Use:   "approve <machine ID> [DNS name ...]",
	Short: "Approve a machine and the DNS names that you give",
	Long: `Approve a machine and the DNS names that you give.
The policy decides the other names. This command only decides names for which the policy gives "manual".`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return decide(cmd, args[0], store.MachineApproved, store.NameAllowed, args[1:])
	},
}

var denyCmd = &cobra.Command{
	Use:   "deny <machine ID> [DNS name ...]",
	Short: "Deny a machine, or only the DNS names that you give",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 1 {
			return decide(cmd, args[0], "", store.NameDenied, args[1:])
		}
		return decide(cmd, args[0], store.MachineDenied, "", nil)
	},
}

var revokeCmd = &cobra.Command{
	Use:   "revoke <machine ID>",
	Short: "Revoke a machine. It cannot use the server or enroll again with the same machine key",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return decide(cmd, args[0], store.MachineRevoked, "", nil)
	},
}

// decide sets the state of the machine if machineState is not empty. Then it records
// nameState for names.
func decide(
	cmd *cobra.Command,
	machineID string,
	machineState store.MachineState,
	nameState store.NameState,
	names []string,
) error {
	return withDB(cmd, func(ctx context.Context, db *sql.DB) error {
		if machineState != "" {
			if err := store.SetMachineState(ctx, db, machineID, machineState); err != nil {
				return err
			}
		} else if _, err := store.LookupMachine(ctx, db, machineID); err != nil {
			return err
		}
		if len(names) > 0 {
			if err := store.DecideNames(ctx, db, machineID, nameState, names); err != nil {
				return err
			}
		}
		logger.InfoContext(ctx, "recorded the decision", "machine_id", machineID,
			"state", machineState, "dns_names", names, "dns_name_state", nameState)
		return nil
	})
}

// withDB opens the database of the server and calls run.
func withDB(cmd *cobra.Command, run func(context.Context, *sql.DB) error) error {
	url, err := cmd.Flags().GetString("database-url")
	if err != nil {
		return err
	}
	if url == "" {
		url = viper.GetString("server.database-url")
	}
	if url == "" {
		return errors.New("set --database-url, or server.database-url in the configuration file")
	}
	ctx := cmd.Context()
	db, err := store.Open(ctx, url)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return run(ctx, db)
}
