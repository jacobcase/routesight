package cmd

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/jacobcase/routesight/go/internal/agent"
	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp"
	"github.com/jacobcase/routesight/go/internal/platform"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
)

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
			if cfg.ConfigDir == "" {
				cfg.ConfigDir = filepath.Dir(cfgPath)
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
				return exitcode.Wrap(exitcode.Internal, "MKDIR", err)
			}
			if _, _, err := probes.LoadOrInitSenderState(initStateDir); err != nil {
				return exitcode.Wrap(exitcode.Internal, "SENDER_STATE", err)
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
		Short: "Print recent lines from local agent event JSONL log (sanitized)",
		RunE: func(_ *cobra.Command, _ []string) error {
			if eventsPath == "" {
				_, sd, _ := platform.DefaultDirs(platform.RoleAgent)
				eventsPath = filepath.Join(sd, "events.jsonl")
			}
			raw, _, err := platform.ReadRegularFileLimited(eventsPath, 64*1024*1024, false)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "EVENTS_READ", err)
			}
			out.WriteSanitizedLines(raw)
			return nil
		},
	}
	inspectEvents.Flags().StringVar(&eventsPath, "path", "", "Path to events.jsonl")
	inspectCmd.AddCommand(inspectBundle, inspectEvents)

	cmd.AddCommand(statusCmd, initCmd, inspectCmd)
	return cmd
}
