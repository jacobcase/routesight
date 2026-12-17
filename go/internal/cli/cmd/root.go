// Package cmd implements the full Cobra CLI command tree for routesight
// (docs/design.md §CLI design). Direct os.Stdout/os.Stderr usage is forbidden;
// all output routes through internal/cli/output.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/expr-lang/expr"
	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/auth"
	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/icmperr"
	"github.com/jacobcase/routesight/go/internal/listeners"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/triggers"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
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
	Dial client.DialOptions
	JSON bool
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
		newProbeCmd(out),
		newInspectCmd(opts, out),
		newPSKCmd(opts, out),
		newCPCmd(opts, out),
	)
	return root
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
				return exitcode.Wrap(exitcode.AuthFailed, "PROFILE_RESOLVE", err)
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

func newServeCmd(out *output.Streams) *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the RouteSight Control Plane daemon",
		RunE: func(_ *cobra.Command, _ []string) error {
			if cfgPath == "" {
				return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("--config is required"))
			}
			raw, _, err := platform.ReadRegularFileLimited(cfgPath, 2*1024*1024, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "CONFIG_READ", err)
			}
			cfg, err := config.ParseCPConfig(raw)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "INVALID_CONFIG", err)
			}
			logger := slog.New(slog.NewJSONHandler(out.Err, nil))
			srv, err := cp.New(cp.Options{Config: cfg, Logger: logger})
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "CP_INIT", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			defer signal.Stop(sigCh)
			if err := srv.Start(ctx); err != nil {
				return exitcode.Wrap(exitcode.Internal, "CP_START", err)
			}
			sig := <-sigCh
			cancel()
			_ = srv.Stop()
			return signalExitErr(sig)
		},
	}
	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "Path to CPConfig YAML")
	return cmd
}

func newAgentCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run the RouteSight Agent daemon or inspect local agent state",
		RunE: func(_ *cobra.Command, _ []string) error {
			if cfgPath == "" {
				return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("--config is required"))
			}
			raw, _, err := platform.ReadRegularFileLimited(cfgPath, 2*1024*1024, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "CONFIG_READ", err)
			}
			cfg, err := config.ParseAgentConfig(raw)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "INVALID_CONFIG", err)
			}
			logger := slog.New(slog.NewJSONHandler(out.Err, nil))
			rt, err := agent.New(agent.Options{Config: cfg, Logger: logger})
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "AGENT_INIT", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			defer signal.Stop(sigCh)
			if err := rt.Start(ctx); err != nil {
				return exitcode.Wrap(exitcode.Internal, "AGENT_START", err)
			}
			sig := <-sigCh
			cancel()
			_ = rt.Stop()
			return signalExitErr(sig)
		},
	}
	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "Path to AgentConfig YAML")

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Query local AgentAdmin socket for agent runtime status",
		RunE: func(_ *cobra.Command, _ []string) error {
			c, done, err := client.NewAgentAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := c.GetStatus(ctx, &v1.AgentAdminGetStatusRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Table([]string{"FIELD", "VALUE"}, [][]string{
				{"agent_id", resp.GetAgentId()},
				{"sender_agent_id", strconv.FormatUint(uint64(resp.GetSenderAgentId()), 10)},
				{"key_epoch", strconv.FormatUint(uint64(resp.GetKeyEpoch()), 10)},
				{"bundle_version", resp.GetBundleVersionToken()},
				{"config_gen", strconv.FormatUint(resp.GetConfigGeneration(), 10)},
				{"psk_gen", strconv.FormatUint(resp.GetPskGeneration(), 10)},
				{"active_probes", strconv.FormatUint(uint64(resp.GetActiveProbes()), 10)},
				{"active_listeners", strconv.FormatUint(uint64(resp.GetActiveListeners()), 10)},
				{"cp_connected", strconv.FormatBool(resp.GetCpConnected())},
				{"using_cached_bundle", strconv.FormatBool(resp.GetUsingCachedBundle())},
				{"last_cp_error", resp.GetLastCpError()},
				{"total_probes_sent", strconv.FormatUint(resp.GetTotalProbesSent(), 10)},
				{"total_triggers_fired", strconv.FormatUint(resp.GetTotalTriggersFired(), 10)},
			})
			return nil
		},
	}

	var initStateDir string
	initCmd := &cobra.Command{
		Use:   "init-state-dir",
		Short: "Initialize agent state directory and sender.state with mode 0700/0600",
		RunE: func(_ *cobra.Command, _ []string) error {
			if initStateDir == "" {
				_, initStateDir, _ = platform.DefaultDirs(platform.RoleAgent)
			}
			if err := os.MkdirAll(initStateDir, 0o700); err != nil {
				return exitcode.Wrap(exitcode.CapExceeded, "MKDIR", err)
			}
			if _, _, err := probes.LoadOrInitSenderState(initStateDir); err != nil {
				return exitcode.Wrap(exitcode.CapExceeded, "SENDER_STATE", err)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{"state_dir": initStateDir, "initialized": true})
			}
			out.Printf("initialized agent state dir: %s\n", initStateDir)
			return nil
		},
	}
	initCmd.Flags().StringVar(&initStateDir, "state-dir", "", "Agent state directory")

	inspectCmd := &cobra.Command{Use: "inspect", Short: "Inspect local agent cached bundle or event log"}
	var bundlePath string
	inspectBundle := &cobra.Command{
		Use:   "bundle",
		Short: "Decode local last_reconciled.bundle (keys redacted)",
		RunE: func(_ *cobra.Command, _ []string) error {
			if bundlePath == "" {
				_, sd, _ := platform.DefaultDirs(platform.RoleAgent)
				bundlePath = filepath.Join(sd, "last_reconciled.bundle")
			}
			raw, _, err := platform.ReadRegularFileLimited(bundlePath, 32*1024*1024, true)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "BUNDLE_READ", err)
			}
			var b v1.AgentBundle
			if err := proto.Unmarshal(raw, &b); err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "BUNDLE_DECODE", err)
			}
			for _, k := range b.Keys {
				k.PairKey = nil
				k.ReplyPairKey = nil
			}
			return out.WriteJSON(&b)
		},
	}
	inspectBundle.Flags().StringVar(&bundlePath, "path", "", "Path to last_reconciled.bundle")

	var eventsPath string
	inspectEvents := &cobra.Command{
		Use:   "events",
		Short: "Print recent lines from local agent event JSONL log",
		RunE: func(_ *cobra.Command, _ []string) error {
			if eventsPath == "" {
				_, sd, _ := platform.DefaultDirs(platform.RoleAgent)
				eventsPath = filepath.Join(sd, "events.jsonl")
			}
			raw, _, err := platform.ReadRegularFileLimited(eventsPath, 64*1024*1024, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "EVENTS_READ", err)
			}
			out.WriteRaw(raw)
			return nil
		},
	}
	inspectEvents.Flags().StringVar(&eventsPath, "path", "", "Path to events.jsonl")
	inspectCmd.AddCommand(inspectBundle, inspectEvents)

	cmd.AddCommand(statusCmd, initCmd, inspectCmd)
	return cmd
}

func newValidateCmd(out *output.Streams) *cobra.Command {
	var meshFile, invFile string
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate MeshConfig (and optional Inventory) locally without contacting CP",
		RunE: func(_ *cobra.Command, _ []string) error {
			if meshFile == "" {
				return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("-f/--file is required"))
			}
			mBytes, _, err := platform.ReadRegularFileLimited(meshFile, maxCLIConfigBytes, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_MESH", err)
			}
			mesh, err := config.ParseMeshConfig(mBytes)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "INVALID_CONFIG", err)
			}
			var inv *config.Inventory
			if invFile != "" {
				iBytes, _, err := platform.ReadRegularFileLimited(invFile, maxCLIConfigBytes, false)
				if err != nil {
					return exitcode.Wrap(exitcode.PreconditionFailed, "READ_INVENTORY", err)
				}
				inv, err = config.ParseInventory(iBytes)
				if err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_INVENTORY", err)
				}
			}
			vm, err := config.ValidateMesh(mesh, inv)
			if err != nil {
				var capErr *config.CapacityError
				if errors.As(err, &capErr) {
					return exitcode.Wrap(exitcode.CapExceeded, "CAPACITY_EXCEEDED", err)
				}
				return exitcode.Wrap(exitcode.ValidationErr, "VALIDATION_FAILED", err)
			}
			totalInst := 0
			for _, p := range vm.AgentPlans {
				totalInst += len(p.Instances)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{
					"valid":           true,
					"agents":          len(vm.AgentPlans),
					"total_instances": totalInst,
					"probes":          len(mesh.Probes),
					"listeners":       len(mesh.Listeners),
					"triggers":        len(mesh.Triggers),
				})
			}
			out.Printf("valid: agents=%d instances=%d probes=%d listeners=%d triggers=%d\n",
				len(vm.AgentPlans), totalInst, len(mesh.Probes), len(mesh.Listeners), len(mesh.Triggers))
			return nil
		},
	}
	cmd.Flags().StringVarP(&meshFile, "file", "f", "", "MeshConfig YAML file")
	cmd.Flags().StringVar(&invFile, "inventory", "", "Optional Inventory YAML file")
	return cmd
}

func newDiffCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var file string
	var detailedExit bool
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Diff proposed MeshConfig YAML against live Control Plane state",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, _, err := platform.ReadRegularFileLimited(file, maxCLIConfigBytes, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			c, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := c.DiffMeshConfig(ctx, &v1.DiffMeshConfigRequest{YamlBytes: raw})
			if err != nil {
				return err
			}
			if out.JSON {
				_ = out.WriteJSON(resp)
			} else if resp.GetHasChanges() {
				out.WriteRaw([]byte(resp.GetUnifiedDiff()))
			} else {
				out.Println("no changes")
			}
			if detailedExit && resp.GetHasChanges() {
				return exitcode.Wrap(exitcode.DiffFound, "DIFF_FOUND", nil)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "MeshConfig YAML file")
	cmd.Flags().BoolVar(&detailedExit, "detailed-exitcode", false, "Exit 3 when changes are detected")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newApplyCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var file string
	var expectedGen uint64
	var hasExpected bool
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply MeshConfig YAML to the Control Plane",
		RunE: func(c *cobra.Command, _ []string) error {
			raw, _, err := platform.ReadRegularFileLimited(file, maxCLIConfigBytes, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			hasExpected = c.Flags().Changed("expected-generation")
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.ApplyMeshConfigRequest{YamlBytes: raw, DryRun: dryRun}
			if hasExpected {
				req.ExpectedGeneration = &expectedGen
			}
			resp, err := cl.ApplyMeshConfig(ctx, req)
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("applied mesh generation=%d changed=%v affected_agents=%d mutation_seq=%d\n",
				resp.GetReceipt().GetGeneration(), resp.GetChanged(), resp.GetAffectedAgents(), resp.GetReceipt().GetMutationSeq())
			return nil
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "MeshConfig YAML file")
	cmd.Flags().Uint64Var(&expectedGen, "expected-generation", 0, "Optimistic concurrency check")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate without committing")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newInventoryCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	invCmd := &cobra.Command{Use: "inventory", Short: "Manage fleet agent Inventory"}

	var applyFile, applySource string
	var applyExpectedGen uint64
	var dryRun bool
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply Inventory YAML to the Control Plane (optionally scoped to a named --source)",
		RunE: func(c *cobra.Command, _ []string) error {
			raw, _, err := platform.ReadRegularFileLimited(applyFile, maxCLIConfigBytes, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.ApplyInventoryRequest{Source: applySource, YamlBytes: raw, DryRun: dryRun}
			if c.Flags().Changed("expected-generation") {
				req.ExpectedGeneration = &applyExpectedGen
			}
			resp, err := cl.ApplyInventory(ctx, req)
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("applied inventory generation=%d changed=%v agents=%d mutation_seq=%d\n",
				resp.GetReceipt().GetGeneration(), resp.GetChanged(), resp.GetAgentCount(), resp.GetReceipt().GetMutationSeq())
			for _, w := range resp.GetWarnings() {
				out.Errf("warning: %s\n", w)
			}
			return nil
		},
	}
	applyCmd.Flags().StringVarP(&applyFile, "file", "f", "", "Inventory YAML file")
	applyCmd.Flags().StringVar(&applySource, "source", "", "Named inventory source (defaults to \"default\")")
	applyCmd.Flags().Uint64Var(&applyExpectedGen, "expected-generation", 0, "Optimistic concurrency check")
	applyCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate without committing")
	_ = applyCmd.MarkFlagRequired("file")

	var diffFile, diffSource string
	var invDetailedExit bool
	diffCmd := &cobra.Command{
		Use:   "diff",
		Short: "Diff Inventory YAML against live Control Plane state",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, _, err := platform.ReadRegularFileLimited(diffFile, maxCLIConfigBytes, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.DiffInventory(ctx, &v1.DiffInventoryRequest{Source: diffSource, YamlBytes: raw})
			if err != nil {
				return err
			}
			if out.JSON {
				_ = out.WriteJSON(resp)
			} else if resp.GetHasChanges() {
				out.WriteRaw([]byte(resp.GetUnifiedDiff()))
			} else {
				out.Println("no changes")
			}
			if invDetailedExit && resp.GetHasChanges() {
				return exitcode.Wrap(exitcode.DiffFound, "DIFF_FOUND", nil)
			}
			return nil
		},
	}
	diffCmd.Flags().StringVarP(&diffFile, "file", "f", "", "Inventory YAML file")
	diffCmd.Flags().StringVar(&diffSource, "source", "", "Named inventory source")
	diffCmd.Flags().BoolVar(&invDetailedExit, "detailed-exitcode", false, "Exit 3 when changes are detected")
	_ = diffCmd.MarkFlagRequired("file")

	var delSource string
	delCmd := &cobra.Command{
		Use:   "delete <agent_id>",
		Short: "Remove an agent from Inventory",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.DeleteInventoryAgent(ctx, &v1.DeleteInventoryAgentRequest{Source: delSource, AgentId: args[0]})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("deleted agent %s (generation=%d)\n", args[0], resp.GetReceipt().GetGeneration())
			for _, w := range resp.GetWarnings() {
				out.Errf("warning: %s\n", w)
			}
			return nil
		},
	}
	delCmd.Flags().StringVar(&delSource, "source", "", "Named inventory source")

	delSrcCmd := &cobra.Command{
		Use:   "delete-source <source>",
		Short: "Delete an entire named inventory source",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.DeleteInventorySource(ctx, &v1.DeleteInventorySourceRequest{Source: args[0]})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("deleted inventory source %s (deleted=%v generation=%d)\n", args[0], resp.GetDeleted(), resp.GetReceipt().GetGeneration())
			return nil
		},
	}

	invCmd.AddCommand(applyCmd, diffCmd, delCmd, delSrcCmd)
	return invCmd
}

func newEgressCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	egCmd := &cobra.Command{Use: "egress", Short: "Inspect and explain egress policy decisions"}
	var meshFile string
	explainCmd := &cobra.Command{
		Use:   "explain <ip>",
		Short: "Explain how the 4-layer egress policy evaluates an IP address",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if meshFile != "" {
				raw, _, err := platform.ReadRegularFileLimited(meshFile, maxCLIConfigBytes, false)
				if err != nil {
					return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
				}
				mesh, err := config.ParseMeshConfig(raw)
				if err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_CONFIG", err)
				}
				ev, err := config.NewEgressEvaluator(mesh.EgressPolicy, mesh.AddressSets)
				if err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_EGRESS", err)
				}
				ip, err := config.ParseStrictIP(args[0])
				var dec config.EgressDecision
				if err != nil {
					dec = config.EgressDecision{Allowed: false, Layer: 0, Rule: "invalid_or_zoned", Reason: err.Error()}
				} else {
					dec = ev.Explain(ip)
				}
				if out.JSON {
					return out.WriteJSON(dec)
				}
				out.Printf("address=%s allowed=%v layer=%d rule=%s prefix=%s reason=%s\n",
					args[0], dec.Allowed, dec.Layer, dec.Rule, dec.MatchedPrefix, dec.Reason)
				return nil
			}
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ExplainEgress(ctx, &v1.ExplainEgressRequest{Address: args[0]})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp.GetDecision())
			}
			d := resp.GetDecision()
			out.Printf("address=%s allowed=%v layer=%d rule=%s prefix=%s reason=%s\n",
				args[0], d.GetAllowed(), d.GetLayer(), d.GetRule(), d.GetMatchedPrefix(), d.GetReason())
			return nil
		},
	}
	explainCmd.Flags().StringVarP(&meshFile, "file", "f", "", "Evaluate locally against MeshConfig YAML")
	egCmd.AddCommand(explainCmd)
	return egCmd
}

func newTriggerCmd(out *output.Streams) *cobra.Command {
	trCmd := &cobra.Command{Use: "trigger", Short: "Validate and dry-run cross-probe trigger expressions"}
	var exprStr string
	var maxWin time.Duration
	var samplesJSON string
	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Compile and evaluate a trigger condition expression against synthetic outcomes",
		RunE: func(_ *cobra.Command, _ []string) error {
			ct, err := config.CompileTriggerExpr(exprStr, maxWin)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "INVALID_TRIGGER_EXPR", err)
			}
			ring := triggers.NewRingBuffer(256)
			now := time.Now()
			if samplesJSON != "" {
				var items []struct {
					Success bool    `json:"success"`
					RTTMs   float64 `json:"rtt_ms"`
					AgeSec  float64 `json:"age_sec"`
				}
				if err := json.Unmarshal([]byte(samplesJSON), &items); err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_SAMPLES", err)
				}
				for _, it := range items {
					ring.Record(probes.Outcome{
						Success: it.Success,
						RTT:     time.Duration(it.RTTMs * float64(time.Millisecond)),
					}, now.Add(-time.Duration(it.AgeSec*float64(time.Second))))
				}
			}
			res, err := expr.Run(ct.Program, ring.Env(now))
			if err != nil {
				return exitcode.Wrap(exitcode.Internal, "EVAL_ERROR", err)
			}
			matched, _ := res.(bool)
			if out.JSON {
				return out.WriteJSON(map[string]any{"valid": true, "matched": matched, "max_window": ct.MaxWindow.String()})
			}
			out.Printf("valid=true matched=%v max_window=%s\n", matched, ct.MaxWindow)
			return nil
		},
	}
	testCmd.Flags().StringVar(&exprStr, "expr", "", "Trigger condition expression")
	testCmd.Flags().DurationVar(&maxWin, "max-window", 5*time.Minute, "Maximum allowed lookback window")
	testCmd.Flags().StringVar(&samplesJSON, "samples", "", "Optional JSON array of synthetic outcomes")
	_ = testCmd.MarkFlagRequired("expr")
	trCmd.AddCommand(testCmd)
	return trCmd
}

func newProbeCmd(out *output.Streams) *cobra.Command {
	var port uint16
	var count int
	var timeout time.Duration
	var appPing bool
	var useTLS bool
	var maxHops uint32

	pCmd := &cobra.Command{
		Use:   "probe <icmp|udp|tcp|path|pmtud> <target>",
		Short: "Run a one-shot ad-hoc probe directly from the CLI",
		Args:  cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			var pType v1.ProbeType
			switch args[0] {
			case "icmp", "icmp_echo":
				pType = v1.ProbeType_PROBE_TYPE_ICMP
			case "udp", "udp-twoway", "udp_twoway":
				pType = v1.ProbeType_PROBE_TYPE_UDP_TWOWAY
			case "tcp":
				pType = v1.ProbeType_PROBE_TYPE_TCP
			case "path":
				pType = v1.ProbeType_PROBE_TYPE_PATH
			case "pmtud":
				pType = v1.ProbeType_PROBE_TYPE_PMTUD
			default:
				return exitcode.Wrap(exitcode.Usage, "USAGE", fmt.Errorf("unknown probe type %q", args[0]))
			}
			dst, err := config.ParseStrictIP(args[1])
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "INVALID_TARGET", err)
			}
			targetPort := port
			if pType == v1.ProbeType_PROBE_TYPE_PATH && !c.Flags().Changed("port") {
				targetPort = 33434
			}
			tmpDir, err := os.MkdirTemp("", "rs-probe-*")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(tmpDir) }()
			ss, _, err := probes.LoadOrInitSenderState(tmpDir)
			if err != nil {
				return err
			}
			runCtx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var demux *icmperr.Demuxer
			if pType == v1.ProbeType_PROBE_TYPE_PATH || pType == v1.ProbeType_PROBE_TYPE_PMTUD {
				demux = icmperr.NewDemuxer(nil, nil, icmperr.DefaultQueueDepth)
				stopReaders := demux.StartReaders(runCtx)
				defer stopReaders()
			}
			spec := &v1.ProbeSpec{
				TestSetName:   "adhoc",
				ProbeName:     args[0],
				TargetName:    args[1],
				TargetAddress: args[1],
				TargetPort:    uint32(targetPort),
				Type:          pType,
				TimeoutMs:     uint64(timeout.Milliseconds()),
				Auth:          v1.AuthMode_AUTH_MODE_NONE,
				AppPing:       &appPing,
				Tls:           &useTLS,
				MaxHops:       &maxHops,
			}
			var results []probes.Outcome
			for i := 0; i < count; i++ {
				res := probes.RunOnce(runCtx, probes.RunEnv{
					SelfAgentID: 0, // unauthenticated ad-hoc probe never masquerades as registered agent_id=1
					SenderState: ss,
					Demuxer:     demux,
				}, spec, dst, nil)
				results = append(results, res)
			}
			if out.JSON {
				return out.WriteJSON(results)
			}
			for i, r := range results {
				out.Printf("seq=%d dst=%s success=%v rtt=%s err=%s\n", i+1, r.DstAddr, r.Success, r.RTT, r.ErrorReason)
			}
			return nil
		},
	}
	pCmd.Flags().Uint16Var(&port, "port", 9400, "Target port for udp/tcp/path (path defaults to 33434)")
	pCmd.Flags().IntVar(&count, "count", 1, "Number of probe iterations")
	pCmd.Flags().DurationVar(&timeout, "timeout", 2*time.Second, "Per-probe timeout")
	pCmd.Flags().BoolVar(&appPing, "app-ping", false, "Enable Probe 3 TCP app-ping framing")
	pCmd.Flags().BoolVar(&useTLS, "tls", false, "Enable TLS 1.3 handshake on TCP probe")
	pCmd.Flags().Uint32Var(&maxHops, "max-hops", 30, "Max hops for path probe")

	var bindAddr string
	var listenPort uint16
	var aclList string
	var noACL bool
	var duration time.Duration
	listenCmd := &cobra.Command{
		Use:   "listen <udp|tcp>",
		Short: "Run a foreground unauthenticated reflector listener for ad-hoc testing",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if aclList != "" && noACL {
				return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("--acl and --no-acl are mutually exclusive"))
			}
			isLoopback := bindAddr == "127.0.0.1" || bindAddr == "::1"
			if aclList == "" && !noACL {
				if isLoopback {
					aclList = "@loopback"
				} else {
					return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("non-loopback ad-hoc listener requires explicit --acl <cidr,...> or --no-acl"))
				}
			}
			if noACL {
				out.Errf("warning: running unauthenticated ad-hoc listener on %s:%d with --no-acl\n", bindAddr, listenPort)
			}
			if duration <= 0 {
				duration = time.Hour
			}
			spec := &v1.ListenerSpec{
				Name:     "adhoc",
				Protocol: args[0],
				Bind:     bindAddr,
				Port:     uint32(listenPort),
				Auth:     v1.AuthMode_AUTH_MODE_NONE,
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			defer signal.Stop(sigCh)
			switch args[0] {
			case "udp":
				l, err := listeners.StartUDPListener(ctx, spec, 0, nil, nil)
				if err != nil {
					return err
				}
				if !out.JSON {
					out.Printf("listening udp on %s (auth=none acl=%s duration=%s)\n", l.Addr(), aclList, duration)
				}
				var gotSig os.Signal
				select {
				case gotSig = <-sigCh:
					cancel()
				case <-ctx.Done():
				}
				_ = l.Close()
				if out.JSON {
					_ = out.WriteJSON(map[string]any{
						"protocol": "udp", "addr": l.Addr().String(),
						"packets_received":  l.Stats.PacketsReceived.Load(),
						"packets_reflected": l.Stats.PacketsReflected.Load(),
					})
				}
				return signalExitErr(gotSig)
			case "tcp":
				l, err := listeners.StartTCPListener(ctx, spec, 0, nil, nil)
				if err != nil {
					return err
				}
				if !out.JSON {
					out.Printf("listening tcp on %s (auth=none acl=%s duration=%s)\n", l.Addr(), aclList, duration)
				}
				var gotSig os.Signal
				select {
				case gotSig = <-sigCh:
					cancel()
				case <-ctx.Done():
				}
				_ = l.Close()
				if out.JSON {
					_ = out.WriteJSON(map[string]any{
						"protocol": "tcp", "addr": l.Addr().String(),
						"packets_received":  l.Stats.PacketsReceived.Load(),
						"packets_reflected": l.Stats.PacketsReflected.Load(),
					})
				}
				return signalExitErr(gotSig)
			default:
				return exitcode.Wrap(exitcode.Usage, "USAGE", fmt.Errorf("protocol must be udp or tcp"))
			}
		},
	}
	listenCmd.Flags().StringVar(&bindAddr, "bind", "127.0.0.1", "Bind IP address")
	listenCmd.Flags().Uint16Var(&listenPort, "port", 9400, "Bind port")
	listenCmd.Flags().StringVar(&aclList, "acl", "", "Allowed source CIDRs or sets (default @loopback on loopback bind)")
	listenCmd.Flags().BoolVar(&noACL, "no-acl", false, "Explicitly permit any source IP on an unauthenticated listener")
	listenCmd.Flags().DurationVar(&duration, "duration", time.Hour, "Maximum listener lifetime")
	pCmd.AddCommand(listenCmd)
	return pCmd
}

func newInspectCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	ins := &cobra.Command{Use: "inspect", Short: "Inspect live Control Plane state"}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Inspect CP node status and generations",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.GetStatus(ctx, &v1.GetStatusRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			var reasonsStr string
			if len(resp.GetSafeModeReasons()) > 0 {
				keys := make([]string, 0, len(resp.GetSafeModeReasons()))
				for k := range resp.GetSafeModeReasons() {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				parts := make([]string, 0, len(keys))
				for _, k := range keys {
					parts = append(parts, fmt.Sprintf("%s=%s", k, resp.GetSafeModeReasons()[k]))
				}
				reasonsStr = strings.Join(parts, "; ")
			}
			out.Table([]string{"FIELD", "VALUE"}, [][]string{
				{"node_id", resp.GetNodeId()},
				{"raft_state", resp.GetRaftState()},
				{"leader_id", resp.GetLeaderId()},
				{"serving", strconv.FormatBool(resp.GetServing())},
				{"safe_mode", strconv.FormatBool(resp.GetSafeMode())},
				{"safe_mode_reasons", reasonsStr},
				{"mesh_gen", strconv.FormatUint(resp.GetMeshGeneration(), 10)},
				{"inventory_gen", strconv.FormatUint(resp.GetInventoryGeneration(), 10)},
				{"psk_gen", strconv.FormatUint(resp.GetPskGeneration(), 10)},
				{"host_policy_serial", strconv.FormatUint(resp.GetHostPolicySerial(), 10)},
				{"registered_agents", strconv.FormatUint(uint64(resp.GetRegisteredAgents()), 10)},
			})
			return nil
		},
	}

	agentsCmd := &cobra.Command{
		Use:   "agents",
		Short: "List registered agents and bundle status",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ListAgents(ctx, &v1.ListAgentsRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			rows := make([][]string, 0, len(resp.GetAgents()))
			for _, a := range resp.GetAgents() {
				rows = append(rows, []string{
					a.GetAgentId(),
					strconv.FormatUint(uint64(a.GetSenderAgentId()), 10),
					strconv.FormatUint(uint64(a.GetKeyEpoch()), 10),
					strconv.FormatUint(uint64(a.GetProbeCount()), 10),
					strconv.FormatUint(uint64(a.GetListenerCount()), 10),
					a.GetLastSeenVersionToken(),
				})
			}
			out.Table([]string{"AGENT", "NUM_ID", "EPOCH", "PROBES", "LISTENERS", "LAST_SEEN_TOKEN"}, rows)
			return nil
		},
	}

	bundleCmd := &cobra.Command{
		Use:   "bundle <agent_id>",
		Short: "Inspect rendered AgentBundle (pair keys redacted)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.GetAgentBundle(ctx, &v1.GetAgentBundleRequest{AgentId: args[0], RedactKeys: true})
			if err != nil {
				return err
			}
			return out.WriteJSON(resp.GetBundle())
		},
	}

	meshCmd := &cobra.Command{
		Use:   "mesh",
		Short: "Print active MeshConfig YAML from Control Plane",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.WriteRaw(resp.GetYamlBytes())
			return nil
		},
	}

	var invSource string
	invCmd := &cobra.Command{
		Use:   "inventory",
		Short: "Print active Inventory YAML from Control Plane",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.GetInventory(ctx, &v1.GetInventoryRequest{Source: invSource})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.WriteRaw(resp.GetYamlBytes())
			return nil
		},
	}
	invCmd.Flags().StringVar(&invSource, "source", "", "Optional named inventory source")

	invSourcesCmd := &cobra.Command{
		Use:   "inventory-sources",
		Short: "List named inventory sources and their agent counts",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ListInventorySources(ctx, &v1.ListInventorySourcesRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			rows := make([][]string, 0, len(resp.GetSources()))
			for _, s := range resp.GetSources() {
				rows = append(rows, []string{s.GetName(), strconv.FormatUint(uint64(s.GetAgentCount()), 10)})
			}
			out.Table([]string{"SOURCE", "AGENTS"}, rows)
			return nil
		},
	}

	listenersCmd := &cobra.Command{
		Use:   "listeners",
		Short: "Inspect active listener catalog from MeshConfig",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			mResp, err := cl.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
			if err != nil {
				return err
			}
			if len(mResp.GetYamlBytes()) == 0 {
				if out.JSON {
					return out.WriteJSON(map[string]any{})
				}
				out.Table([]string{"LISTENER", "PROTO", "BIND", "PORT", "AUTH"}, nil)
				return nil
			}
			mesh, err := config.ParseMeshConfig(mResp.GetYamlBytes())
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(mesh.Listeners)
			}
			rows := make([][]string, 0, len(mesh.Listeners))
			for name, l := range mesh.Listeners {
				rows = append(rows, []string{name, l.Protocol, l.Bind, strconv.Itoa(int(l.Port)), string(l.Auth)})
			}
			out.Table([]string{"LISTENER", "PROTO", "BIND", "PORT", "AUTH"}, rows)
			return nil
		},
	}

	triggersCmd := &cobra.Command{
		Use:   "triggers",
		Short: "Inspect configured cross-probe trigger graph",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			mResp, err := cl.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
			if err != nil {
				return err
			}
			if len(mResp.GetYamlBytes()) == 0 {
				if out.JSON {
					return out.WriteJSON(map[string]any{})
				}
				out.Table([]string{"TRIGGER", "SOURCE", "TARGET", "COOLDOWN", "CONDITION"}, nil)
				return nil
			}
			mesh, err := config.ParseMeshConfig(mResp.GetYamlBytes())
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(mesh.Triggers)
			}
			rows := make([][]string, 0, len(mesh.Triggers))
			for name, tr := range mesh.Triggers {
				rows = append(rows, []string{name, tr.SourceProbe, tr.TargetProbe, tr.Cooldown.String(), tr.Condition})
			}
			out.Table([]string{"TRIGGER", "SOURCE", "TARGET", "COOLDOWN", "CONDITION"}, rows)
			return nil
		},
	}

	topologyCmd := &cobra.Command{
		Use:   "topology",
		Short: "Inspect resolved per-agent probe fan-out topology",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			mResp, err := cl.GetMeshConfig(ctx, &v1.GetMeshConfigRequest{})
			if err != nil {
				return err
			}
			iResp, err := cl.GetInventory(ctx, &v1.GetInventoryRequest{})
			if err != nil {
				return err
			}
			if len(mResp.GetYamlBytes()) == 0 {
				if out.JSON {
					return out.WriteJSON(map[string]any{"agents": 0, "dangling_references": []string{}, "plans": map[string]any{}})
				}
				out.Table([]string{"AGENT", "INSTANCES", "LISTENERS", "EST_PPS"}, nil)
				return nil
			}
			mesh, err := config.ParseMeshConfig(mResp.GetYamlBytes())
			if err != nil {
				return err
			}
			var inv *config.Inventory
			if len(iResp.GetYamlBytes()) > 0 {
				inv, err = config.ParseInventory(iResp.GetYamlBytes())
				if err != nil {
					return err
				}
			}
			vm, err := config.ValidateMeshWithOptions(mesh, inv, true)
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{
					"agents":              len(vm.AgentPlans),
					"dangling_references": vm.DanglingReferences,
					"plans":               vm.AgentPlans,
				})
			}
			rows := make([][]string, 0, len(vm.AgentPlans))
			for aid, p := range vm.AgentPlans {
				rows = append(rows, []string{aid, strconv.Itoa(len(p.Instances)), strconv.Itoa(len(p.Listeners)), fmt.Sprintf("%.1f", p.EstPPS)})
			}
			out.Table([]string{"AGENT", "INSTANCES", "LISTENERS", "EST_PPS"}, rows)
			return nil
		},
	}

	ins.AddCommand(statusCmd, agentsCmd, bundleCmd, meshCmd, invCmd, invSourcesCmd, listenersCmd, triggersCmd, topologyCmd)
	return ins
}

func newPSKCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	pskCmd := &cobra.Command{Use: "psk", Short: "Manage probe wire-HMAC PSK generations"}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active PSK generations and fingerprints",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewPSKClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ListPSKs(ctx, &v1.ListPSKsRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			rows := make([][]string, 0, len(resp.GetKeys()))
			for _, k := range resp.GetKeys() {
				rows = append(rows, []string{
					strconv.FormatUint(uint64(k.GetKeyId()), 10),
					k.GetState(),
					k.GetFingerprint(),
					strconv.FormatUint(k.GetCreatedGeneration(), 10),
				})
			}
			out.Table([]string{"KEY_ID", "STATE", "FINGERPRINT", "CREATED_GEN"}, rows)
			return nil
		},
	}

	var rotReason string
	rotCmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate primary PSK (2-generation overlap)",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewPSKClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.RotatePSK(ctx, &v1.RotatePSKRequest{Reason: rotReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("rotated PSK: new primary key_id=%d fingerprint=%s generation=%d\n",
				resp.GetNewPrimary().GetKeyId(), resp.GetNewPrimary().GetFingerprint(), resp.GetReceipt().GetGeneration())
			return nil
		},
	}
	rotCmd.Flags().StringVar(&rotReason, "reason", "operator rotation", "Audit reason")

	var revReason string
	revCmd := &cobra.Command{
		Use:   "emergency-revoke <key_id>",
		Short: "Immediately revoke a compromised PSK and mint replacement primary",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			kid, err := strconv.ParseUint(args[0], 10, 32)
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "USAGE", err)
			}
			cl, done, err := client.NewPSKClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.EmergencyRevokePSK(ctx, &v1.EmergencyRevokePSKRequest{KeyId: uint32(kid), Reason: revReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("revoked key_id=%d; replacement primary key_id=%d fingerprint=%s\n",
				kid, resp.GetReplacementPrimary().GetKeyId(), resp.GetReplacementPrimary().GetFingerprint())
			return nil
		},
	}
	revCmd.Flags().StringVar(&revReason, "reason", "emergency compromise", "Audit reason")

	pskCmd.AddCommand(listCmd, rotCmd, revCmd)
	return pskCmd
}

func newCPCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	cpCmd := &cobra.Command{Use: "cp", Short: "Control plane host administration, cluster, store, audit, and master-key commands"}

	// cp host get|apply
	hostCmd := &cobra.Command{Use: "host", Short: "Manage host-local HostPolicy"}
	hostGet := &cobra.Command{
		Use:   "get",
		Short: "Fetch active host-policy.yaml from local HostAdmin",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.GetHostPolicy(ctx, &v1.GetHostPolicyRequest{})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.WriteRaw(resp.GetYamlBytes())
			return nil
		},
	}
	var hpFile string
	var hpDryRun bool
	hostApply := &cobra.Command{
		Use:   "apply",
		Short: "Apply host-policy.yaml via HostAdmin",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, _, err := platform.ReadRegularFileLimited(hpFile, 2*1024*1024, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ApplyHostPolicy(ctx, &v1.ApplyHostPolicyRequest{YamlBytes: raw, DryRun: hpDryRun})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("applied host_policy serial=%d sha256=%s changed=%v\n", resp.GetSerial(), resp.GetSha256(), resp.GetChanged())
			return nil
		},
	}
	hostApply.Flags().StringVarP(&hpFile, "file", "f", "", "HostPolicy YAML file")
	hostApply.Flags().BoolVar(&hpDryRun, "dry-run", false, "Validate without writing")
	_ = hostApply.MarkFlagRequired("file")
	hostCmd.AddCommand(hostGet, hostApply)

	// cp revoke
	var certRevReason string
	revokeCmd := &cobra.Command{
		Use:   "revoke <cert-serial-hex>",
		Short: "Immediately revoke a client certificate serial on this CP host",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.RevokeCert(ctx, &v1.RevokeCertRequest{CertSerialHex: args[0], Reason: certRevReason})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("revoked cert serial %s\n", resp.GetCertSerialHex())
			return nil
		},
	}
	revokeCmd.Flags().StringVar(&certRevReason, "reason", "operator revoke", "Revocation reason")

	// cp hwm-reset & recovery-complete
	var hwmConfirm bool
	var hwmReason string
	hwmCmd := &cobra.Command{
		Use:   "hwm-reset",
		Short: "Reset host-local anti-rollback HWM after verified disaster recovery",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ResetHWM(ctx, &v1.ResetHWMRequest{Confirm: hwmConfirm, Reason: hwmReason})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("hwm reset to generation=%d\n", resp.GetResetToGeneration())
			return nil
		},
	}
	hwmCmd.Flags().BoolVar(&hwmConfirm, "confirm", false, "Confirm HWM reset")
	hwmCmd.Flags().StringVar(&hwmReason, "reason", "disaster recovery", "Audit reason")

	var recReason string
	recCompleteCmd := &cobra.Command{
		Use:   "recovery-complete",
		Short: "Clear recovery_pending safe mode after verifying cluster state",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.CompleteRecovery(ctx, &v1.CompleteRecoveryRequest{Reason: recReason})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("recovery complete: safe_mode_cleared=%v\n", resp.GetSafeModeCleared())
			return nil
		},
	}
	recCompleteCmd.Flags().StringVar(&recReason, "reason", "verified state", "Audit reason")

	// cp cluster ...
	clCmd := &cobra.Command{Use: "cluster", Short: "Manage embedded Raft cluster membership and snapshots"}
	clCmd.AddCommand(
		&cobra.Command{
			Use:   "bootstrap",
			Short: "Bootstrap a fresh single-node Raft cluster",
			RunE: func(_ *cobra.Command, _ []string) error {
				cl, done, err := client.NewHostAdminClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				defer cancel()
				resp, err := cl.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{})
				if err != nil {
					return err
				}
				if out.JSON {
					return out.WriteJSON(resp)
				}
				out.Printf("bootstrapped node=%s cluster_epoch=%s\n", resp.GetNodeId(), resp.GetClusterEpoch())
				return nil
			},
		},
		func() *cobra.Command {
			var wantReady, wantLeader bool
			sc := &cobra.Command{
				Use:   "status",
				Short: "Show Raft cluster membership and replication status",
				RunE: func(_ *cobra.Command, _ []string) error {
					cl, done, err := client.NewHostAdminClient(opts.Dial)
					if err != nil {
						return err
					}
					defer done()
					ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
					defer cancel()
					resp, err := cl.GetClusterStatus(ctx, &v1.GetClusterStatusRequest{})
					if err != nil {
						return err
					}
					if out.JSON {
						_ = out.WriteJSON(resp)
					} else {
						rows := make([][]string, 0, len(resp.GetMembers()))
						for _, m := range resp.GetMembers() {
							rows = append(rows, []string{m.GetNodeId(), m.GetAddress(), m.GetSuffrage(), strconv.FormatBool(m.GetIsLeader())})
						}
						out.Printf("node=%s state=%s term=%d epoch=%s applied=%d feature_level=%d\n",
							resp.GetNodeId(), resp.GetRaftState(), resp.GetTerm(), resp.GetClusterEpoch(), resp.GetAppliedIndex(), resp.GetFeatureLevel())
						out.Table([]string{"NODE_ID", "ADDRESS", "SUFFRAGE", "LEADER"}, rows)
					}
					if wantLeader && resp.GetRaftState() != "Leader" {
						return exitcode.Wrap(exitcode.Unavailable, "NOT_LEADER", fmt.Errorf("node %s is %s (leader=%s)", resp.GetNodeId(), resp.GetRaftState(), resp.GetLeaderId()))
					}
					if wantReady && resp.GetLeaderId() == "" {
						return exitcode.Wrap(exitcode.Unavailable, "NO_LEADER", errors.New("cluster has no elected leader"))
					}
					return nil
				},
			}
			sc.Flags().BoolVar(&wantReady, "ready", false, "Exit 0 only if cluster has an elected leader (else 69)")
			sc.Flags().BoolVar(&wantLeader, "leader", false, "Exit 0 only if this node is the Raft leader (else 69)")
			return sc
		}(),
		&cobra.Command{
			Use:   "join <node_id> <cluster_address>",
			Short: "Join a voting peer to the Raft cluster",
			Args:  cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				cl, done, err := client.NewHostAdminClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				defer cancel()
				resp, err := cl.JoinVoter(ctx, &v1.JoinVoterRequest{NodeId: args[0], Address: args[1]})
				if err != nil {
					return exitcode.FromMutationError(err)
				}
				if out.JSON {
					return out.WriteJSON(resp)
				}
				out.Printf("joined voter %s at %s\n", args[0], args[1])
				return nil
			},
		},
		&cobra.Command{
			Use:   "remove <node_id>",
			Short: "Remove a peer from the Raft cluster",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				cl, done, err := client.NewHostAdminClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				defer cancel()
				resp, err := cl.RemoveServer(ctx, &v1.RemoveServerRequest{NodeId: args[0]})
				if err != nil {
					return exitcode.FromMutationError(err)
				}
				if out.JSON {
					return out.WriteJSON(resp)
				}
				out.Printf("removed server %s\n", args[0])
				return nil
			},
		},
		&cobra.Command{
			Use:   "transfer-leadership [target_node_id]",
			Short: "Transfer Raft leadership to another voter",
			Args:  cobra.MaximumNArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				var target string
				if len(args) == 1 {
					target = args[0]
				}
				cl, done, err := client.NewHostAdminClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				defer cancel()
				resp, err := cl.TransferLeadership(ctx, &v1.TransferLeadershipRequest{TargetNodeId: target})
				if err != nil {
					return exitcode.FromMutationError(err)
				}
				if out.JSON {
					return out.WriteJSON(resp)
				}
				out.Printf("leadership transferred (new_leader=%s)\n", resp.GetNewLeaderId())
				return nil
			},
		},
		&cobra.Command{
			Use:   "upgrade-feature-level <level>",
			Short: "Upgrade cluster Raft feature level monotonically",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				lvl, err := strconv.ParseUint(args[0], 10, 32)
				if err != nil {
					return exitcode.Wrap(exitcode.Usage, "USAGE", err)
				}
				cl, done, err := client.NewHostAdminClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				defer cancel()
				resp, err := cl.UpgradeFeatureLevel(ctx, &v1.UpgradeFeatureLevelRequest{TargetFeatureLevel: uint32(lvl)})
				if err != nil {
					return exitcode.FromMutationError(err)
				}
				if out.JSON {
					return out.WriteJSON(resp)
				}
				out.Printf("feature_level=%d\n", resp.GetFeatureLevel())
				return nil
			},
		},
		&cobra.Command{
			Use:   "snapshot",
			Short: "Trigger an immediate Raft snapshot",
			RunE: func(_ *cobra.Command, _ []string) error {
				cl, done, err := client.NewHostAdminClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				defer cancel()
				resp, err := cl.TakeSnapshot(ctx, &v1.TakeSnapshotRequest{})
				if err != nil {
					return exitcode.FromMutationError(err)
				}
				if out.JSON {
					return out.WriteJSON(resp)
				}
				out.Printf("snapshot taken at index=%d\n", resp.GetSnapshotIndex())
				return nil
			},
		},
		func() *cobra.Command {
			var confirm bool
			var reason string
			rc := &cobra.Command{
				Use:   "recover",
				Short: "Enter safe-mode single-node cluster recovery",
				RunE: func(_ *cobra.Command, _ []string) error {
					cl, done, err := client.NewHostAdminClient(opts.Dial)
					if err != nil {
						return err
					}
					defer done()
					ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
					defer cancel()
					resp, err := cl.RecoverCluster(ctx, &v1.RecoverClusterRequest{Confirm: confirm, Reason: reason})
					if err != nil {
						return exitcode.FromMutationError(err)
					}
					if out.JSON {
						return out.WriteJSON(resp)
					}
					out.Printf("cluster entered recovery safe mode (epoch=%s)\n", resp.GetClusterEpoch())
					return nil
				},
			}
			rc.Flags().BoolVar(&confirm, "confirm", false, "Confirm cluster recovery")
			rc.Flags().StringVar(&reason, "reason", "quorum loss recovery", "Audit reason")
			return rc
		}(),
	)

	// cp store move-aside|restore
	storeCmd := &cobra.Command{Use: "store", Short: "Offline CP state.db / raft.db recovery helpers"}
	var storeStateDir string
	moveAsideCmd := &cobra.Command{
		Use:   "move-aside",
		Short: "Move existing state.db and raft.db aside to timestamped backups",
		RunE: func(_ *cobra.Command, _ []string) error {
			if storeStateDir == "" {
				_, storeStateDir, _ = platform.DefaultDirs(platform.RoleCP)
			}
			moved, err := store.MoveAside(storeStateDir)
			if err != nil {
				return exitcode.Wrap(exitcode.Internal, "MOVE_ASIDE", err)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{"moved": moved})
			}
			for _, m := range moved {
				out.Printf("moved: %s\n", m)
			}
			return nil
		},
	}
	moveAsideCmd.Flags().StringVar(&storeStateDir, "state-dir", "", "CP state directory")

	var restoreStateDir string
	restoreCmd := &cobra.Command{
		Use:   "restore <backup_path>",
		Short: "Restore state.db from a snapshot or backup file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if restoreStateDir == "" {
				_, restoreStateDir, _ = platform.DefaultDirs(platform.RoleCP)
			}
			if err := store.RestoreFile(args[0], restoreStateDir); err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "RESTORE", err)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{"state_dir": restoreStateDir, "restored": true})
			}
			out.Printf("restored state.db into %s\n", restoreStateDir)
			return nil
		},
	}
	restoreCmd.Flags().StringVar(&restoreStateDir, "state-dir", "", "CP state directory")
	storeCmd.AddCommand(moveAsideCmd, restoreCmd)

	// cp audit inspect|archive
	audCmd := &cobra.Command{Use: "audit", Short: "Inspect or archive CP audit logs"}
	var sinceSeq uint64
	var limit uint32
	audInspect := &cobra.Command{
		Use:   "inspect",
		Short: "Query CP audit log via HostAdmin",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.InspectAudit(ctx, &v1.InspectAuditRequest{SinceSeq: sinceSeq, Limit: limit})
			if err != nil {
				return err
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			rows := make([][]string, 0, len(resp.GetRecords()))
			for _, r := range resp.GetRecords() {
				rows = append(rows, []string{
					strconv.FormatUint(r.GetSeq(), 10),
					r.GetTime(),
					r.GetRpc(),
					r.GetPrincipal(),
					r.GetOutcome(),
				})
			}
			out.Table([]string{"SEQ", "TIME", "RPC", "PRINCIPAL", "OUTCOME"}, rows)
			return nil
		},
	}
	audInspect.Flags().Uint64Var(&sinceSeq, "since-seq", 0, "Return records with seq > since-seq")
	audInspect.Flags().Uint32Var(&limit, "limit", 100, "Max records")

	var audSrcDir string
	audArchive := &cobra.Command{
		Use:   "archive <dest_dir>",
		Short: "Copy local CP audit logs and audit.history to dest_dir with mode 0600",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if audSrcDir == "" {
				_, sd, _ := platform.DefaultDirs(platform.RoleCP)
				audSrcDir = filepath.Join(sd, "audit")
			}
			n, err := audit.Archive(audSrcDir, args[0])
			if err != nil {
				return exitcode.Wrap(exitcode.Internal, "ARCHIVE", err)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{"dest_dir": args[0], "files_copied": n})
			}
			out.Printf("archived %d audit file(s) to %s\n", n, args[0])
			return nil
		},
	}
	audArchive.Flags().StringVar(&audSrcDir, "audit-dir", "", "Source CP audit directory")
	audCmd.AddCommand(audInspect, audArchive)

	// cp master-key generate
	mkCmd := &cobra.Command{Use: "master-key", Short: "Manage CP master key"}
	var mkOwner string
	mkGen := &cobra.Command{
		Use:   "generate <path>",
		Short: "Generate a fresh 32-byte raw master key with O_EXCL mode 0600",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			uid, gid := -1, -1
			if mkOwner != "" {
				uName, gName, hasGrp := strings.Cut(mkOwner, ":")
				u, err := user.Lookup(uName)
				if err != nil {
					return exitcode.Wrap(exitcode.Usage, "INVALID_OWNER", fmt.Errorf("lookup user %q: %w", uName, err))
				}
				uid, _ = strconv.Atoi(u.Uid)
				gid, _ = strconv.Atoi(u.Gid)
				if hasGrp && gName != "" {
					g, err := user.LookupGroup(gName)
					if err != nil {
						return exitcode.Wrap(exitcode.Usage, "INVALID_OWNER", fmt.Errorf("lookup group %q: %w", gName, err))
					}
					gid, _ = strconv.Atoi(g.Gid)
				}
			}
			if err := crypto.GenerateMasterKey(args[0], uid, gid); err != nil {
				if errors.Is(err, os.ErrExist) {
					return exitcode.Wrap(exitcode.PreconditionFailed, "MASTER_KEY_EXISTS", err)
				}
				return exitcode.Wrap(exitcode.Internal, "MASTER_KEY_GEN", err)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{"path": args[0], "generated": true})
			}
			out.Printf("generated 32-byte master key at %s (mode 0600)\n", args[0])
			return nil
		},
	}
	mkGen.Flags().StringVar(&mkOwner, "owner", "", "Optional user[:group] owner for the generated master key (root only)")
	mkCmd.AddCommand(mkGen)

	cpCmd.AddCommand(hostCmd, revokeCmd, hwmCmd, recCompleteCmd, clCmd, storeCmd, audCmd, mkCmd)
	return cpCmd
}

// Keep unused netip import check happy if needed.
var _ = netip.Addr{}
