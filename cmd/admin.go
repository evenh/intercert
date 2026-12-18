package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/identity"
)

const (
	// adminTimeout is the deadline of the login and of each admin call.
	adminTimeout = 5 * time.Minute
	// renewCallTimeout is the deadline of a forced renewal. The server waits up to 10 minutes for
	// the DNS-01 challenge, so the CLI must wait longer.
	renewCallTimeout = 11 * time.Minute
)

func init() {
	rootCmd.AddCommand(adminCmd)
	flags := adminCmd.PersistentFlags()
	flags.String("server", "", "Address of the gRPC port of the server, for example intercert.example.com:6300")
	flags.String("server-ca-file", "", "PEM file with the CA certificates for the server certificate. Without it, the CLI uses the system roots")
	flags.String("issuer", "", "URL of the OIDC issuer")
	flags.String("client-id", "", "OIDC client ID of the CLI")
	flags.StringSlice("scopes", []string{oidc.ScopeOpenID, "profile", oidc.ScopeOfflineAccess},
		"OAuth scopes. For Entra ID, add the scope of the API, for example api://<client ID>/admin")
	bindPrefixedFlags(adminCmd, "admin", "server", "server-ca-file", "issuer", "client-id", "scopes")
	checkCmd.Flags().String("machine", "", "ID of the machine that checks the address in its configuration. Without it, the server checks")
	certificatesCmd.Flags().Bool("superseded", false, "Also show the certificates that a newer certificate replaced")
	adminCmd.AddCommand(machinesCmd, approveCmd, denyCmd, revokeCmd, deleteCmd, reconcileCmd, certificatesCmd, whoamiCmd, auditCmd, checkCmd, renewCmd)
}

var adminCmd = &cobra.Command{
	Use:   "admin",
	Short: "Manage machines and DNS names through the admin API",
	Long: `Manage machines and DNS names through the admin API of the server.
The first command opens a device login of the OIDC provider. The CLI keeps the token in
` + DefaultIntercertDir + `/admin-token.json. To log out, remove the file.
A change applies to all replicas in not more than 30 seconds.`,
}

var machinesCmd = &cobra.Command{
	Use:   "machines",
	Short: "Show the machines and their DNS names",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.ListMachines(ctx, &api.ListMachinesRequest{})
			if err != nil {
				return err
			}
			return printMachines(cmd.OutOrStdout(), res.GetMachines())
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
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.ApproveMachine(ctx, &api.ApproveMachineRequest{MachineId: args[0]})
			m := res.GetMachine()
			if err == nil && len(args) > 1 {
				var names *api.DecideNamesResponse
				names, err = c.DecideNames(ctx, &api.DecideNamesRequest{
					MachineId: args[0], State: api.NameState_NAME_STATE_ALLOWED, DnsNames: args[1:],
				})
				m = names.GetMachine()
			}
			if err != nil {
				return err
			}
			return printMachines(cmd.OutOrStdout(), []*api.Machine{m})
		})
	},
}

var denyCmd = &cobra.Command{
	Use:   "deny <machine ID> [DNS name ...]",
	Short: "Deny a machine, or only the DNS names that you give",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			var m *api.Machine
			var err error
			if len(args) > 1 {
				var res *api.DecideNamesResponse
				res, err = c.DecideNames(ctx, &api.DecideNamesRequest{
					MachineId: args[0], State: api.NameState_NAME_STATE_DENIED, DnsNames: args[1:],
				})
				m = res.GetMachine()
			} else {
				var res *api.DenyMachineResponse
				res, err = c.DenyMachine(ctx, &api.DenyMachineRequest{MachineId: args[0]})
				m = res.GetMachine()
			}
			if err != nil {
				return err
			}
			return printMachines(cmd.OutOrStdout(), []*api.Machine{m})
		})
	},
}

var revokeCmd = &cobra.Command{
	Use:   "revoke <machine ID>",
	Short: "Revoke a machine. It cannot use the server or enroll again with the same machine key",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.RevokeMachine(ctx, &api.RevokeMachineRequest{MachineId: args[0]})
			if err != nil {
				return err
			}
			return printMachines(cmd.OutOrStdout(), []*api.Machine{res.GetMachine()})
		})
	},
}

var deleteCmd = &cobra.Command{
	Use:   "delete <machine ID>",
	Short: "Delete a machine. It loses access at once. A revoked machine can then enroll again",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			if _, err := c.DeleteMachine(ctx, &api.DeleteMachineRequest{MachineId: args[0]}); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", args[0])
			return err
		})
	},
}

var reconcileCmd = &cobra.Command{
	Use:   "reconcile <machine ID>",
	Short: "Make a machine ask for all of its certificates again now. No new ACME order starts",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			if _, err := c.ReconcileMachine(ctx, &api.ReconcileMachineRequest{MachineId: args[0]}); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "told %s to reconcile\n", args[0])
			return err
		})
	},
}

var certificatesCmd = &cobra.Command{
	Use:   "certificates",
	Short: "Show the certificates and the machines that have them",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		superseded, _ := cmd.Flags().GetBool("superseded")
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.ListCertificates(ctx, &api.ListCertificatesRequest{IncludeSuperseded: superseded})
			if err != nil {
				return err
			}
			return printCertificates(cmd.OutOrStdout(), res.GetCertificates())
		})
	},
}

func printCertificates(out io.Writer, entries []*api.CertificateEntry) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0) //nolint:mnd // Column padding.
	_, _ = fmt.Fprintln(w, "DNS NAME\tSERIAL\tVALID UNTIL\tSTATUS\tMACHINES")
	for _, e := range entries {
		serial, until := "-", "-"
		if cert := e.GetCertificate(); cert != nil {
			serial, until = cert.GetSerial(), time.Unix(cert.GetNotAfter(), 0).Format(time.RFC3339)
		}
		state := "current"
		switch {
		case e.GetSuperseded():
			state = "superseded"
		case e.GetOrder() != nil:
			state = "ordering since " + time.Unix(e.GetOrder().GetStarted(), 0).Format(time.RFC3339)
		case e.GetPause() != nil:
			state = "waits until " + time.Unix(e.GetPause().GetUntil(), 0).Format(time.RFC3339)
		case e.GetCertificate() == nil:
			state = "no certificate"
		}
		if f := e.GetLastFailure(); f != nil {
			state += ", last order failed: " + f.GetError()
		}
		var holders []string
		for _, h := range e.GetHolders() {
			holders = append(holders, h.GetHostname()+"="+strings.ToLower(strings.TrimPrefix(h.GetState().String(), "HOLDER_STATE_")))
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.GetDnsName(), serial, until, state, strings.Join(holders, " "))
	}
	return w.Flush()
}

var whoamiCmd = &cobra.Command{
	Use:   "whoami",
	Short: "Show the user and the role that the server sees",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.WhoAmI(ctx, &api.WhoAmIRequest{})
			if err != nil {
				return err
			}
			role := res.GetRole()
			if role == "" {
				role = "none"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s (%s), role: %s\n", res.GetName(), res.GetSubject(), role)
			return err
		})
	},
}

var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Show the newest actions of administrators",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.ListAudit(ctx, &api.ListAuditRequest{})
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0) //nolint:mnd // Column padding.
			_, _ = fmt.Fprintln(w, "TIME\tACTOR\tACTION\tMACHINE ID\tDNS NAMES\tDETAIL")
			for _, e := range res.GetEntries() {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", time.Unix(e.GetTime(), 0).Format(time.RFC3339),
					e.GetActor(), e.GetAction(), e.GetMachineId(), strings.Join(e.GetDnsNames(), " "), e.GetDetail())
			}
			return w.Flush()
		})
	},
}

var renewCmd = &cobra.Command{
	Use:   "renew <DNS name>",
	Short: "Renew a certificate now",
	Long: `Renew the certificate of a DNS name now, also if it is not near its expiry.
The name must have a certificate in the storage of the server. The machines get the new
certificate through their renewal streams. The ACME CA counts each renewal against its rate
limits, so a name can have one forced renewal each hour. The command needs the admin role.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return withAdminTimeout(cmd, renewCallTimeout, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.RenewCertificate(ctx, &api.RenewCertificateRequest{DnsName: args[0]})
			if err != nil {
				return err
			}
			cert := res.GetCertificate()
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Renewed %s. Serial %s, valid until %s.\n",
				args[0], cert.GetSerial(), time.Unix(cert.GetNotAfter(), 0).Format(time.RFC3339))
			return err
		})
	},
}

var checkCmd = &cobra.Command{
	Use:   "check <host name> [port]",
	Short: "Make sure that a host shows the certificate that intercert has now",
	Long: `Make sure that a host shows the certificate that intercert has now.
The server connects to the host with TLS. The default port is 443.
With --machine, the machine connects to the check address in its configuration instead.
Use it if the server cannot reach the host. The machine must be connected.
If the host shows another certificate, or if the check cannot connect, the command fails.`,
	Args: cobra.RangeArgs(1, 2), //nolint:mnd // A host name and an optional port.
	RunE: func(cmd *cobra.Command, args []string) error {
		machine, _ := cmd.Flags().GetString("machine")
		req := &api.CheckCertificateRequest{DnsName: args[0], MachineId: machine}
		if len(args) == 2 { //nolint:mnd // The port is the second argument.
			port, err := strconv.ParseUint(args[1], 10, 16)
			if err != nil {
				return fmt.Errorf("%q is not a valid port", args[1])
			}
			req.Port = uint32(port)
		}
		return withAdmin(cmd, func(ctx context.Context, c api.AdminServiceClient) error {
			res, err := c.CheckCertificate(ctx, req)
			if err != nil {
				return err
			}
			return printCheck(cmd.OutOrStdout(), res)
		})
	},
}

// printCheck writes the result of a check. It returns an error if the host does not show the
// certificate of intercert.
func printCheck(out io.Writer, res *api.CheckCertificateResponse) error {
	e, p := res.GetExpected(), res.GetPresented()
	unix := func(t int64) string {
		if t == 0 {
			return ""
		}
		return time.Unix(t, 0).UTC().Format(time.RFC3339)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0) //nolint:mnd // Column padding.
	_, _ = fmt.Fprintf(w, "ADDRESS\t%s\n\tINTERCERT\tHOST\n", res.GetAddress())
	_, _ = fmt.Fprintf(w, "SERIAL\t%s\t%s\n", e.GetSerial(), p.GetSerial())
	_, _ = fmt.Fprintf(w, "SHA-256\t%s\t%s\n", e.GetSha256(), p.GetSha256())
	_, _ = fmt.Fprintf(w, "NOT AFTER\t%s\t%s\n", unix(e.GetNotAfter()), unix(p.GetNotAfter()))
	_, _ = fmt.Fprintf(w, "DNS NAMES\t%s\t%s\n", strings.Join(e.GetDnsNames(), " "), strings.Join(p.GetDnsNames(), " "))
	if err := w.Flush(); err != nil {
		return err
	}
	switch {
	case res.GetError() != "":
		return fmt.Errorf("the check did not get a certificate: %s", res.GetError())
	case !res.GetMatch():
		return errors.New("the host shows another certificate")
	}
	_, err := fmt.Fprintln(out, "The host shows the certificate that intercert has now.")
	return err
}

func printMachines(out io.Writer, machines []*api.Machine) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0) //nolint:mnd // Column padding.
	_, _ = fmt.Fprintln(w, "MACHINE ID\tHOSTNAME\tSTATE\tONLINE\tLAST IP\tLAST SEEN\tENROLLMENT KEY\tDNS NAMES")
	for _, m := range machines {
		seen := ""
		if m.GetLastSeen() != 0 {
			seen = time.Unix(m.GetLastSeen(), 0).Format(time.RFC3339)
		}
		var names []string
		for _, n := range m.GetNames() {
			state := strings.ToLower(strings.TrimPrefix(n.GetState().String(), "NAME_STATE_"))
			names = append(names, n.GetDnsName()+"="+state)
		}
		state := strings.ToLower(strings.TrimPrefix(m.GetState().String(), "ENROLLMENT_STATE_"))
		if state == "approved" {
			state = "ready" // An approved machine works.
		}
		online := "offline"
		if m.GetOnline() {
			online = "online"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.GetId(), m.GetHostname(),
			state, online, m.GetLastIp(), seen, m.GetEnrollmentKey(), strings.Join(names, " "))
	}
	return w.Flush()
}

// withAdmin gets a token, connects to the server and calls run with the token in the metadata.
func withAdmin(cmd *cobra.Command, run func(context.Context, api.AdminServiceClient) error) error {
	return withAdminTimeout(cmd, adminTimeout, run)
}

// withAdminTimeout does the same as withAdmin with a deadline for the call. The login has its own
// deadline of adminTimeout, so that a slow login does not shorten the call.
func withAdminTimeout(cmd *cobra.Command, timeout time.Duration, run func(context.Context, api.AdminServiceClient) error) error {
	addr := viper.GetString("admin.server")
	if addr == "" {
		return errors.New("set --server, or admin.server in the configuration file")
	}
	loginCtx, cancelLogin := context.WithTimeout(cmd.Context(), adminTimeout)
	defer cancelLogin()
	token, err := adminToken(loginCtx, oidcLogin{
		issuer:   viper.GetString("admin.issuer"),
		clientID: viper.GetString("admin.client-id"),
		scopes:   viper.GetStringSlice("admin.scopes"),
		cache:    filepath.Join(DefaultIntercertDir, "admin-token.json"),
		prompt:   cmd.ErrOrStderr(),
	})
	if err != nil {
		return err
	}
	tlsConfig := identity.TLSConfig()
	if file := viper.GetString("admin.server-ca-file"); file != "" {
		if tlsConfig.RootCAs, err = identity.LoadRoots(file); err != nil {
			return err
		}
	}
	// The passthrough scheme makes the dialer of Go try IPv6 and IPv4 at the same time.
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)), grpc.WithUserAgent(UserAgent()+";"))
	if err != nil {
		return fmt.Errorf("configure the connection to %s: %w", addr, err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	return run(ctx, api.NewAdminServiceClient(conn))
}

// oidcLogin is the configuration of the device login of the CLI.
type oidcLogin struct {
	issuer   string
	clientID string
	scopes   []string
	cache    string    // The file with the cached token.
	prompt   io.Writer // Gets the URL and the code of the device login.
}

// key identifies the login. A cached token is for one issuer, one client ID and one list of
// scopes. After a change of one of them, the token is not valid for the new login.
func (l oidcLogin) key() string {
	return l.issuer + "|" + l.clientID + "|" + strings.Join(l.scopes, " ")
}

// adminToken returns an access token. It uses the cached token if it is valid, or refreshes it.
// If neither works, it does a device login (RFC 8628) and caches the new token.
func adminToken(ctx context.Context, l oidcLogin) (string, error) {
	cached, _ := readToken(l.cache, l.key())
	if cached.Valid() {
		return cached.AccessToken, nil
	}
	if l.issuer == "" || l.clientID == "" {
		return "", errors.New("set --issuer and --client-id, or admin.issuer and admin.client-id")
	}
	provider, err := oidc.NewProvider(ctx, l.issuer)
	if err != nil {
		return "", fmt.Errorf("get the OIDC discovery document: %w", err)
	}
	var discovery struct {
		DeviceAuthURL string `json:"device_authorization_endpoint"`
	}
	if err = provider.Claims(&discovery); err != nil {
		return "", fmt.Errorf("read the OIDC discovery document: %w", err)
	}
	endpoint := provider.Endpoint()
	endpoint.DeviceAuthURL = discovery.DeviceAuthURL
	c := &oauth2.Config{ClientID: l.clientID, Endpoint: endpoint, Scopes: l.scopes}

	var token *oauth2.Token
	if cached != nil && cached.RefreshToken != "" {
		token, err = c.TokenSource(ctx, cached).Token()
	}
	if token == nil || err != nil {
		if token, err = deviceLogin(ctx, c, l.prompt); err != nil {
			return "", err
		}
	}
	if err = writeToken(l.cache, l.key(), token); err != nil {
		return "", err
	}
	return token.AccessToken, nil
}

func deviceLogin(ctx context.Context, c *oauth2.Config, prompt io.Writer) (*oauth2.Token, error) {
	if c.Endpoint.DeviceAuthURL == "" {
		return nil, errors.New("the OIDC provider has no device authorization endpoint")
	}
	device, err := c.DeviceAuth(ctx)
	if err != nil {
		return nil, fmt.Errorf("start the device login: %w", err)
	}
	_, _ = fmt.Fprintf(prompt, "To log in, open %s and type the code %s\n", device.VerificationURI, device.UserCode)
	token, err := c.DeviceAccessToken(ctx, device)
	if err != nil {
		return nil, fmt.Errorf("complete the device login: %w", err)
	}
	return token, nil
}

// cachedToken is the content of the token cache.
type cachedToken struct {
	oauth2.Token

	Login string `json:"login"` // The key of the login that got the token.
}

// readToken returns the cached token. If the cache is for another login, it returns no token.
func readToken(path, login string) (*oauth2.Token, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c cachedToken
	if err = json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if c.Login != login {
		return nil, errors.New("the token is for another login")
	}
	return &c.Token, nil
}

// writeToken writes t for the login to path with mode 0600, through a temporary file.
func writeToken(path, login string, t *oauth2.Token) error {
	data, err := json.Marshal(cachedToken{Token: *t, Login: login})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".admin-token-*")
	if err != nil {
		return fmt.Errorf("cache the token: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return fmt.Errorf("cache the token: %w", err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("cache the token: %w", err)
	}
	return nil
}
