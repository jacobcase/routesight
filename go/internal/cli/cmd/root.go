// Package cmd implements the full Cobra CLI command tree for routesight
// (docs/design.md §CLI design). Direct os.Stdout/os.Stderr usage is forbidden;
// all output routes through internal/cli/output.
package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/spf13/cobra"
)

const maxCLIConfigBytes = 16 * 1024 * 1024

func signalExitErr(sig os.Signal) error {
	switch sig {
	case syscall.SIGINT:
		return exitcode.Wrap(exitcode.SigInt, "SIGINT", nil)
	case syscall.SIGTERM:
		return exitcode.Wrap(exitcode.SigTerm, "SIGTERM", nil)
	default:
		return nil
	}
}

// RootOptions holds global CLI flags shared by subcommands.
type RootOptions struct {
	Dial  client.DialOptions
	JSON  bool
	Quiet bool
}

// NewRootCmd constructs the complete routesight Cobra command tree writing all
// output to out.
func NewRootCmd(out *output.Streams) *cobra.Command {
	opts := &RootOptions{}

	root := &cobra.Command{
		Use:           "routesight",
		Short:         "RouteSight fleet-wide active network measurement platform",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(_ *cobra.Command, _ []string) {
			out.JSON = opts.JSON
			out.Quiet = opts.Quiet
			opts.Dial.HelperOutput = out.Err
		},
	}

	pf := root.PersistentFlags()
	pf.StringVar(&opts.Dial.ConfigPath, "cli-config", "", "Path to CLI config YAML")
	pf.StringVar(&opts.Dial.ProfileName, "profile", "", "CLI profile name")
	pf.StringVar(&opts.Dial.Endpoint, "endpoint", "", "Control plane gRPC endpoint (host:port or unix:///path)")
	pf.StringVar(&opts.Dial.HostAdminSocket, "host-admin-socket", "", "Control plane HostAdmin Unix socket path")
	pf.StringVar(&opts.Dial.AgentSocket, "agent-socket", "", "Agent AgentAdmin Unix socket path")
	pf.StringVar(&opts.Dial.CertPath, "cert", "", "Client TLS certificate path")
	pf.StringVar(&opts.Dial.KeyPath, "key", "", "Client TLS private key path")
	pf.StringVar(&opts.Dial.TrustBundlePath, "trust-bundle", "", "CA trust bundle PEM path")
	pf.StringVar(&opts.Dial.ServerName, "server-name", "", "Expected TLS server name")
	pf.BoolVar(&opts.JSON, "json", false, "Emit machine-readable JSON output")
	pf.BoolVarP(&opts.Quiet, "quiet", "q", false, "Suppress informational stderr banners")

	root.Version = fmt.Sprintf("%s (%s, %s)", cp.VersionString, cp.GitCommit, runtime.Version())
	root.SetOut(out.Out)
	root.SetErr(out.Err)

	root.AddCommand(
		newVersionCmd(out),
		newLoginCmd(opts, out),
		newServeCmd(out),
		newAgentCmd(opts, out),
		newValidateCmd(out),
		newDiffCmd(opts, out),
		newApplyCmd(opts, out),
		newInventoryCmd(opts, out),
		newEgressCmd(opts, out),
		newTriggerCmd(out),
		newProbeCmd(opts, out),
		newInspectCmd(opts, out),
		newPSKCmd(opts, out),
		newCPCmd(opts, out),
	)
	return root
}

// readInputBytes reads a file or stdin (when path == "-") bounded to maxBytes.
func readInputBytes(out *output.Streams, path string, maxBytes int64) ([]byte, error) {
	if path == "-" {
		if out.In == nil {
			return nil, errors.New("stdin is not available")
		}
		data, err := io.ReadAll(io.LimitReader(out.In, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("stdin input exceeds %d byte limit", maxBytes)
		}
		return data, nil
	}
	raw, _, err := platform.ReadRegularFileLimited(path, maxBytes, false)
	return raw, err
}

// requireConfirm enforces interactive confirmation unless yes is true.
func requireConfirm(out *output.Streams, yes bool, prompt, expected string) error {
	if yes {
		return nil
	}
	if !out.Confirm(prompt, expected) {
		return exitcode.Wrap(exitcode.PreconditionFailed, "CONFIRM_REQUIRED",
			errors.New("operation aborted (pass --yes to skip interactive confirmation)"))
	}
	return nil
}

func newVersionCmd(out *output.Streams) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print binary version and schema info",
		RunE: func(_ *cobra.Command, _ []string) error {
			info := map[string]any{
				"version":            cp.VersionString,
				"git_commit":         cp.GitCommit,
				"go_version":         runtime.Version(),
				"api_schema_version": cp.APISchemaVersion,
				"max_feature_level":  cp.MaxFeatureLevel,
			}
			if out.JSON {
				return out.WriteJSON(info)
			}
			out.Printf("routesight %s (commit=%s go=%s schema=v%d feature_level=%d)\n",
				cp.VersionString, cp.GitCommit, runtime.Version(), cp.APISchemaVersion, cp.MaxFeatureLevel)
			return nil
		},
	}
}

func newLoginCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Refresh short-lived client mTLS certificate via profile cert_command",
		RunE: func(c *cobra.Command, _ []string) error {
			meta, err := client.ResolveProfileMeta(opts.Dial)
			if err != nil {
				return err
			}
			if meta.Profile.CertPath == "" || meta.Profile.KeyPath == "" {
				res, err := client.RunCertCommand(c.Context(), meta.Profile)
				if err != nil {
					return err
				}
				if out.JSON {
					return out.WriteJSON(res)
				}
				out.Printf("authenticated via cert_command: cert=%s key=%s\n", res.CertPath, res.KeyPath)
				return nil
			}
			st, err := client.EnsureClientCert(c.Context(), meta, out.Err, force)
			if err != nil {
				return exitcode.Wrap(exitcode.AuthFailed, "CERT_LOGIN_FAILED", err)
			}
			if st.Leaf == nil {
				return exitcode.Wrap(exitcode.AuthFailed, "NO_CLIENT_CERT",
					fmt.Errorf("no valid client certificate loaded for profile %q", meta.ProfileName))
			}
			sans := auth.ExtractCertSANs(st.Leaf)
			info := map[string]any{
				"profile":    meta.ProfileName,
				"refreshed":  st.Refreshed,
				"cert_path":  meta.Profile.CertPath,
				"not_before": st.Leaf.NotBefore.UTC().Format(time.RFC3339),
				"not_after":  st.Leaf.NotAfter.UTC().Format(time.RFC3339),
				"sans":       sans,
			}
			if out.JSON {
				return out.WriteJSON(info)
			}
			action := "valid"
			if st.Refreshed {
				action = "refreshed"
			}
			out.Printf("profile=%s status=%s expires=%s sans=%v\n",
				meta.ProfileName, action, st.Leaf.NotAfter.UTC().Format(time.RFC3339), sans)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "Invoke cert_command even if the current certificate is still valid")
	return cmd
}
