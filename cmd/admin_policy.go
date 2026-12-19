package cmd

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

func init() {
	keyCreateCmd.Flags().String("expires", "",
		"Date or RFC 3339 time after which the key cannot enroll a new machine, for example 2027-01-31 or "+
			"2027-01-31T15:00:00+01:00. A date is valid until the end of the day in UTC. Without it, the key does not expire")
	keyCreateCmd.Flags().Int32("max-uses", 0,
		"The largest number of machines that the key can enroll. Use 1 for a key that works one time. 0 means no limit")
	ruleAddCmd.Flags().String("action", "", "allow, manual or deny (required)")
	ruleAddCmd.Flags().StringSlice("name", nil, "Pattern on the DNS name, for example '*.db.example.com'. Repeat the flag for more patterns")
	ruleAddCmd.Flags().StringSlice("hostname", nil, "Glob on the host name of the machine, for example 'web-*'")
	ruleAddCmd.Flags().StringSlice("cidr", nil, "Address range of the source address, for example 10.20.0.0/16")
	ruleAddCmd.Flags().StringSlice("key", nil, "Name of an enrollment key")
	ruleAddCmd.Flags().String("comment", "", "A note for the other administrators")
	policyDefaultsCmd.Flags().String("with-key", "", "The action for a machine with a known enrollment key when no rule matches (required)")
	policyDefaultsCmd.Flags().String("without-key", "", "The action for a machine without a key when no rule matches (required)")
	adminCmd.AddCommand(resumeCmd, keysCmd, keyCreateCmd, keyDeleteCmd, policyCmd, ruleAddCmd, ruleDeleteCmd, ruleMoveCmd, policyDefaultsCmd)
}

var keysCmd = &cobra.Command{
	Use:   "keys",
	Short: "Show the enrollment keys",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.ListEnrollmentKeys(ctx, &api.ListEnrollmentKeysRequest{})
			if err != nil {
				return err
			}
			w := newTable(cmd.OutOrStdout())
			_, _ = fmt.Fprintln(w, "NAME\tEXPIRES\tUSES\tCREATED\tCREATED BY")
			for _, k := range res.GetKeys() {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", k.GetName(), unixOr(k.GetExpires(), "never"), keyUses(k),
					unixOr(k.GetCreated(), ""), k.GetCreatedBy())
			}
			return w.Flush()
		})
	},
}

var keyCreateCmd = &cobra.Command{
	Use:   "key-create <name>",
	Short: "Make an enrollment key",
	Long: `Make an enrollment key. The server shows the key once and keeps only its hash.
Give the key to the machines, for example in Ansible Vault. The name is 1 to 64 lowercase
letters, digits, '.', '-' or '_'.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		req := &api.CreateEnrollmentKeyRequest{Name: args[0]}
		if value, _ := cmd.Flags().GetString("expires"); value != "" {
			expires, err := parseExpiry(value)
			if err != nil {
				return fmt.Errorf("--expires must be a date like 2027-01-31 or a time like 2027-01-31T15:00:00+01:00: %w", err)
			}
			req.Expires = expires
		}
		req.MaxUses, _ = cmd.Flags().GetInt32("max-uses")
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.CreateEnrollmentKey(ctx, req)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "name: %s\nkey:  %s\nThe server does not keep the key. Copy it now.\n", res.GetKey().GetName(), res.GetSecret())
			return err
		})
	},
}

// parseExpiry returns the expiry of an enrollment key as Unix seconds. value is an RFC 3339 time,
// or a date. A date gives the end of the day in UTC.
func parseExpiry(value string) (int64, error) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.Unix(), nil
	}
	return config.ExpiryEndOfDay(value)
}

// keyUses returns the uses of k and its limit, for example "1/5", or "3/-" for no limit.
func keyUses(k *api.EnrollmentKey) string {
	limit := "-"
	if k.GetMaxUses() > 0 {
		limit = strconv.Itoa(int(k.GetMaxUses()))
	}
	return fmt.Sprintf("%d/%s", k.GetUses(), limit)
}

var keyDeleteCmd = &cobra.Command{
	Use:   "key-delete <name>",
	Short: "Delete an enrollment key",
	Long: `Delete an enrollment key. Machines that enrolled with it keep their identity.
A policy rule that uses the key stops the delete. Change the rule first.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			_, err := c.DeleteEnrollmentKey(ctx, &api.DeleteEnrollmentKeyRequest{Name: args[0]})
			return err
		})
	},
}

var policyCmd = &cobra.Command{
	Use:   "policy",
	Short: "Show the policy rules and the defaults",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.GetPolicy(ctx, &api.GetPolicyRequest{})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			w := newTable(out)
			_, _ = fmt.Fprintln(w, "ORDER\tID\tACTION\tNAMES\tHOSTNAMES\tCIDRS\tKEYS\tCOMMENT")
			for i, r := range res.GetRules() {
				_, _ = fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", i+1, r.GetId(), enumText(r.GetAction(), "POLICY_ACTION_"),
					strings.Join(r.GetNames(), ","), strings.Join(r.GetHostnames(), ","),
					strings.Join(r.GetCidrs(), ","), strings.Join(r.GetKeys(), ","), r.GetComment())
			}
			if err = w.Flush(); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "\nIf no rule matches: with a key %s, without a key %s.\n",
				enumText(res.GetDefaultWithKey(), "POLICY_ACTION_"), enumText(res.GetDefaultWithoutKey(), "POLICY_ACTION_"))
			return err
		})
	},
}

var ruleAddCmd = &cobra.Command{
	Use:   "rule-add",
	Short: "Add a policy rule at the end of the rules",
	Long: `Add a policy rule at the end of the rules. The first rule that matches decides.
Each match flag is optional. A rule matches if each flag that you give matches, and a flag matches
if one of its values matches. Without a match flag, the rule matches everything.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		f := cmd.Flags()
		action, _ := f.GetString("action")
		a, err := parseAPIAction(action)
		if err != nil {
			return err
		}
		rule := &api.PolicyRule{Action: a}
		rule.Names, _ = f.GetStringSlice("name")
		rule.Hostnames, _ = f.GetStringSlice("hostname")
		rule.Cidrs, _ = f.GetStringSlice("cidr")
		rule.Keys, _ = f.GetStringSlice("key")
		rule.Comment, _ = f.GetString("comment")
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, createErr := c.CreatePolicyRule(ctx, &api.CreatePolicyRuleRequest{Rule: rule})
			if createErr != nil {
				return createErr
			}
			_, createErr = fmt.Fprintf(cmd.OutOrStdout(), "Added rule %d at the end.\n", res.GetRule().GetId())
			return createErr
		})
	},
}

var ruleDeleteCmd = &cobra.Command{
	Use:   "rule-delete <rule ID>",
	Short: "Delete a policy rule",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return fmt.Errorf("%q is not a rule ID", args[0])
		}
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			_, delErr := c.DeletePolicyRule(ctx, &api.DeletePolicyRuleRequest{Id: id})
			return delErr
		})
	},
}

var ruleMoveCmd = &cobra.Command{
	Use:   "rule-move <rule ID> <up|down>",
	Short: "Move a policy rule one place earlier (up) or later (down)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil {
			return fmt.Errorf("%q is not a rule ID", args[0])
		}
		if args[1] != "up" && args[1] != "down" {
			return fmt.Errorf("the direction must be up or down, not %q", args[1])
		}
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			_, moveErr := c.MovePolicyRule(ctx, &api.MovePolicyRuleRequest{Id: id, Up: args[1] == "up"})
			return moveErr
		})
	},
}

var policyDefaultsCmd = &cobra.Command{
	Use:   "policy-defaults",
	Short: "Set the actions for the machines that no rule matches",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		withKey, _ := cmd.Flags().GetString("with-key")
		withoutKey, _ := cmd.Flags().GetString("without-key")
		req := &api.SetPolicyDefaultsRequest{}
		var err error
		if req.DefaultWithKey, err = parseAPIAction(withKey); err != nil {
			return fmt.Errorf("--with-key: %w", err)
		}
		if req.DefaultWithoutKey, err = parseAPIAction(withoutKey); err != nil {
			return fmt.Errorf("--without-key: %w", err)
		}
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			_, setErr := c.SetPolicyDefaults(ctx, req)
			return setErr
		})
	},
}

func newTable(out io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
}

// unixOr returns the time of the Unix seconds t as a date and time, or def if t is 0.
func unixOr(t int64, def string) string {
	if t == 0 {
		return def
	}
	return time.Unix(t, 0).Format(time.RFC3339)
}

// enumText returns the name of the enum value v in lowercase, without the prefix.
func enumText(v fmt.Stringer, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(v.String(), prefix))
}

// parseAPIAction returns the API value of the action s.
func parseAPIAction(s string) (api.PolicyAction, error) {
	a, err := config.ParseAction(s)
	if err != nil {
		return api.PolicyAction_POLICY_ACTION_UNSPECIFIED, err
	}
	return api.PolicyAction(api.PolicyAction_value["POLICY_ACTION_"+strings.ToUpper(string(a))]), nil
}

var resumeCmd = &cobra.Command{
	Use:   "resume <DNS name>",
	Short: "Order a certificate for a DNS name that waits after failed orders",
	Long: `Remove the wait of a DNS name. A failed ACME order makes the server wait before it orders
again. The wait grows with each failure. Use this command when the cause of the failures is gone.
The next request or renewal orders the certificate at once. Each failed order uses a rate limit
of the CA.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			_, err := c.ClearAcmePause(ctx, &api.ClearAcmePauseRequest{DnsName: args[0]})
			return err
		})
	},
}
