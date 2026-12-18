package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jacobcase/routesight/go/internal/audit"
	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/cp/cluster"
	"github.com/jacobcase/routesight/go/internal/cp/store"
	"github.com/jacobcase/routesight/go/internal/crypto"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func newCPCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	cpCmd := &cobra.Command{Use: "cp", Short: "Control plane host administration, cluster, store, audit, and master-key commands"}

	// cp host get|diff|apply|export|render
	hostCmd := &cobra.Command{Use: "host", Short: "Manage replicated HostPolicy"}

	// Dial ControlPlane for read-only GetHostPolicy/DiffHostPolicy (falling back to HostAdmin local socket if endpoint unset).
	dialHostPolicyRead := func() (v1.ControlPlaneClient, func(), error) {
		if opts.Dial.Endpoint != "" || opts.Dial.ProfileName != "" || opts.Dial.ConfigPath != "" || os.Getenv("ROUTESIGHT_CP") != "" {
			return client.NewControlPlaneClient(opts.Dial)
		}
		conn, err := client.DialHostAdmin(opts.Dial)
		if err != nil {
			return nil, nil, err
		}
		return v1.NewControlPlaneClient(conn), func() { _ = conn.Close() }, nil
	}

	hostGet := &cobra.Command{
		Use:   "get",
		Short: "Fetch active host-policy.yaml from the Control Plane",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := dialHostPolicyRead()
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

	var diffHPFile string
	var diffHPUnrevoke []string
	var diffHPDetailed bool
	hostDiff := &cobra.Command{
		Use:   "diff",
		Short: "Diff proposed host-policy.yaml against live Control Plane state",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, diffHPFile, 2*1024*1024)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			cl, done, err := dialHostPolicyRead()
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.DiffHostPolicy(ctx, &v1.DiffHostPolicyRequest{YamlBytes: raw, Unrevoke: diffHPUnrevoke})
			if err != nil {
				return err
			}
			if out.JSON {
				_ = out.WriteJSON(resp)
			} else if resp.GetHasChanges() {
				out.WriteRaw([]byte(resp.GetUnifiedDiff()))
				out.Errf("serial_status=%s stored_serial=%d\n", resp.GetSerialStatus(), resp.GetStoredSerial())
			} else {
				out.Println("no changes")
			}
			if diffHPDetailed {
				if resp.GetSerialStatus() == "stale" || resp.GetSerialStatus() == "conflict" {
					return exitcode.Wrap(exitcode.SerialNotRaised, "SERIAL_NOT_RAISED", nil)
				}
				if resp.GetHasChanges() {
					return exitcode.Wrap(exitcode.DiffFound, "DIFF_FOUND", nil)
				}
			}
			return nil
		},
	}
	hostDiff.Flags().StringVarP(&diffHPFile, "file", "f", "", "HostPolicy YAML file (or - for stdin)")
	hostDiff.Flags().StringSliceVar(&diffHPUnrevoke, "unrevoke", nil, "Deny-list entries explicitly acknowledged for removal")
	hostDiff.Flags().BoolVar(&diffHPDetailed, "detailed-exitcode", false, "Exit 3 on changes, 4 if serial not raised")
	_ = hostDiff.MarkFlagRequired("file")

	var hpFile, hpReason string
	var hpUnrevoke []string
	var hpExpectedGen uint64
	var hpDryRun bool
	hostApply := &cobra.Command{
		Use:   "apply",
		Short: "Apply host-policy.yaml via HostAdmin",
		RunE: func(c *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, hpFile, 2*1024*1024)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			out.Bannerf("applying host policy from %s...\n", hpFile)
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.ApplyHostPolicyRequest{
				YamlBytes: raw,
				DryRun:    hpDryRun,
				Reason:    hpReason,
				Unrevoke:  hpUnrevoke,
			}
			if c.Flags().Changed("expected-generation") {
				req.ExpectedGeneration = &hpExpectedGen
			}
			resp, err := cl.ApplyHostPolicy(ctx, req)
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("applied host_policy serial=%d generation=%d sha256=%s changed=%v audit_pending=%v\n",
				resp.GetSerial(), resp.GetGeneration(), resp.GetSha256(), resp.GetChanged(), resp.GetReceipt().GetAuditPending())
			return nil
		},
	}
	hostApply.Flags().StringVarP(&hpFile, "file", "f", "", "HostPolicy YAML file (or - for stdin)")
	hostApply.Flags().BoolVar(&hpDryRun, "dry-run", false, "Validate without committing")
	hostApply.Flags().StringVar(&hpReason, "reason", "", "Audit reason")
	hostApply.Flags().StringSliceVar(&hpUnrevoke, "unrevoke", nil, "Deny-list entries explicitly acknowledged for removal")
	hostApply.Flags().Uint64Var(&hpExpectedGen, "expected-generation", 0, "Optimistic concurrency check")
	_ = hostApply.MarkFlagRequired("file")

	var exportOut string
	hostExport := &cobra.Command{
		Use:   "export",
		Short: "Export active HostPolicy YAML (optionally writing to a 0600 file)",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := dialHostPolicyRead()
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
			if exportOut != "" {
				if err := platform.WriteFileAtomic(exportOut, resp.GetYamlBytes(), 0o600); err != nil {
					return exitcode.Wrap(exitcode.Internal, "WRITE_EXPORT", err)
				}
				if out.JSON {
					return out.WriteJSON(map[string]any{"path": exportOut, "serial": resp.GetSerial(), "sha256": resp.GetSha256()})
				}
				out.Printf("exported host policy (serial=%d) to %s\n", resp.GetSerial(), exportOut)
				return nil
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.WriteRaw(resp.GetYamlBytes())
			return nil
		},
	}
	hostExport.Flags().StringVarP(&exportOut, "out", "o", "", "Output file path (default stdout)")

	var renderFile string
	hostRender := &cobra.Command{
		Use:   "render",
		Short: "Parse, validate, and render a canonical normalized HostPolicy YAML locally",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, renderFile, 2*1024*1024)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			hp, err := config.ParseHostPolicy(raw)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "INVALID_HOST_POLICY", err)
			}
			if err := config.ValidateHostPolicy(hp); err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "INVALID_HOST_POLICY", err)
			}
			if out.JSON {
				return out.WriteJSON(hp)
			}
			norm, err := yaml.Marshal(hp)
			if err != nil {
				return exitcode.Wrap(exitcode.Internal, "MARSHAL", err)
			}
			out.WriteRaw(norm)
			return nil
		},
	}
	hostRender.Flags().StringVarP(&renderFile, "file", "f", "", "HostPolicy YAML file (or - for stdin)")
	_ = hostRender.MarkFlagRequired("file")

	hostCmd.AddCommand(hostGet, hostDiff, hostApply, hostExport, hostRender)

	// cp revoke
	var certRevReason string
	revokeCmd := &cobra.Command{
		Use:   "revoke <sha256:hex|spki-sha256:hex|agent:name|cert-serial-hex>",
		Short: "Immediately revoke a certificate, SPKI, root CA, or quarantine an agent across the cluster",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.RevokeCertRequest{Reason: certRevReason}
			if strings.Contains(args[0], ":") {
				req.Entry = args[0]
			} else {
				req.CertSerialHex = args[0]
			}
			resp, err := cl.RevokeCert(ctx, req)
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("revoked %s (audit_pending=%v)\n", args[0], resp.GetReceipt().GetAuditPending())
			return nil
		},
	}
	revokeCmd.Flags().StringVar(&certRevReason, "reason", "operator revoke", "Revocation reason")

	// cp hwm-reset & recovery-complete
	var hwmConfirm, hwmYes bool
	var hwmReason string
	hwmCmd := &cobra.Command{
		Use:   "hwm-reset",
		Short: "Reset host-local anti-rollback HWM after verified disaster recovery",
		RunE: func(_ *cobra.Command, _ []string) error {
			confirmed := hwmConfirm || hwmYes
			if !confirmed {
				if err := requireConfirm(out, false, "Reset anti-rollback HWM? Type \"reset-hwm\" to confirm: ", "reset-hwm"); err != nil {
					return err
				}
				confirmed = true
			}
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.ResetHWM(ctx, &v1.ResetHWMRequest{Confirm: confirmed, Reason: hwmReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("hwm reset to generation=%d (recovery_hold=%v)\n", resp.GetResetToGeneration(), resp.GetHeld())
			return nil
		},
	}
	hwmCmd.Flags().BoolVar(&hwmConfirm, "confirm", false, "Confirm HWM reset")
	hwmCmd.Flags().BoolVar(&hwmYes, "yes", false, "Confirm HWM reset (alias for --confirm)")
	hwmCmd.Flags().StringVar(&hwmReason, "reason", "disaster recovery", "Audit reason")

	var recReason string
	recCompleteCmd := &cobra.Command{
		Use:   "recovery-complete",
		Short: "Clear recovery_hold safe mode after verifying cluster state",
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
				return exitcode.FromMutationError(err)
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

	var bootReason string
	bootCmd := &cobra.Command{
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
			resp, err := cl.BootstrapCluster(ctx, &v1.BootstrapClusterRequest{Reason: bootReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("bootstrapped node=%s cluster_epoch=%s\n", resp.GetNodeId(), resp.GetClusterEpoch())
			return nil
		},
	}
	bootCmd.Flags().StringVar(&bootReason, "reason", "initial bootstrap", "Audit reason")

	var wantReady, wantLeader bool
	clusterStatusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show Raft cluster membership, readiness, and replication status",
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
					rows = append(rows, []string{m.GetNodeId(), m.GetAddress(), m.GetSuffrage(), strconv.FormatBool(m.GetIsLeader()), m.GetIdentity()})
				}
				out.Printf("node=%s state=%s term=%d epoch=%s applied=%d serving=%v safe_mode=%v audit_blocked=%v\n",
					resp.GetNodeId(), resp.GetRaftState(), resp.GetTerm(), resp.GetClusterEpoch(),
					resp.GetAppliedIndex(), resp.GetServing(), resp.GetSafeMode(), resp.GetAuditMutationsBlocked())
				out.Table([]string{"NODE_ID", "ADDRESS", "SUFFRAGE", "LEADER", "IDENTITY"}, rows)
			}
			if wantLeader && resp.GetRaftState() != "Leader" {
				return exitcode.Wrap(exitcode.Unavailable, "NOT_LEADER", fmt.Errorf("node %s is %s (leader=%s)", resp.GetNodeId(), resp.GetRaftState(), resp.GetLeaderId()))
			}
			if wantReady {
				if err := CheckClusterReady(resp); err != nil {
					return err
				}
			}
			return nil
		},
	}
	clusterStatusCmd.Flags().BoolVar(&wantReady, "ready", false, "Exit 0 only if cluster has leader, serving, no safe mode, audit unblocked, cert valid (else 69)")
	clusterStatusCmd.Flags().BoolVar(&wantLeader, "leader", false, "Exit 0 only if this node is the Raft leader (else 69)")

	var joinIdentity, joinReason string
	joinCmd := &cobra.Command{
		Use:   "join <node_id> [cluster_address]",
		Short: "Register a pending join identity and/or join a voting peer to the Raft cluster",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, args []string) error {
			var addr string
			if len(args) == 2 {
				addr = args[1]
			}
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.JoinVoter(ctx, &v1.JoinVoterRequest{NodeId: args[0], Address: addr, Identity: joinIdentity, Reason: joinReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("joined voter %s (addr=%s identity=%s)\n", args[0], addr, joinIdentity)
			return nil
		},
	}
	joinCmd.Flags().StringVar(&joinIdentity, "identity", "", "Cluster mTLS SAN identity for the joining peer")
	joinCmd.Flags().StringVar(&joinReason, "reason", "cluster join", "Audit reason")

	var rmReason string
	var rmYes bool
	removeCmd := &cobra.Command{
		Use:   "remove <node_id>",
		Short: "Remove a peer from the Raft cluster",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := requireConfirm(out, rmYes, fmt.Sprintf("Remove cluster member %q? Type %q to confirm: ", args[0], args[0]), args[0]); err != nil {
				return err
			}
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.RemoveServer(ctx, &v1.RemoveServerRequest{NodeId: args[0], Reason: rmReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("removed server %s\n", args[0])
			return nil
		},
	}
	removeCmd.Flags().StringVar(&rmReason, "reason", "cluster remove", "Audit reason")
	removeCmd.Flags().BoolVar(&rmYes, "yes", false, "Skip interactive confirmation prompt")

	var xferReason string
	xferCmd := &cobra.Command{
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
			resp, err := cl.TransferLeadership(ctx, &v1.TransferLeadershipRequest{TargetNodeId: target, Reason: xferReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("leadership transferred (new_leader=%s)\n", resp.GetNewLeaderId())
			return nil
		},
	}
	xferCmd.Flags().StringVar(&xferReason, "reason", "operator transfer", "Audit reason")

	var upgReason string
	upgCmd := &cobra.Command{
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
			resp, err := cl.UpgradeFeatureLevel(ctx, &v1.UpgradeFeatureLevelRequest{TargetFeatureLevel: uint32(lvl), Reason: upgReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("feature_level=%d\n", resp.GetFeatureLevel())
			return nil
		},
	}
	upgCmd.Flags().StringVar(&upgReason, "reason", "feature upgrade", "Audit reason")

	var snapOut, snapReason string
	snapCmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Trigger an immediate Raft snapshot and optionally save the state archive",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewHostAdminClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.TakeSnapshot(ctx, &v1.TakeSnapshotRequest{Reason: snapReason})
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if snapOut != "" && len(resp.GetArchiveBytes()) > 0 {
				if err := platform.WriteFileAtomic(snapOut, resp.GetArchiveBytes(), 0o600); err != nil {
					return exitcode.Wrap(exitcode.Internal, "SNAPSHOT_WRITE", err)
				}
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{
					"snapshot_index": resp.GetSnapshotIndex(),
					"archive_path":   snapOut,
					"archive_bytes":  len(resp.GetArchiveBytes()),
				})
			}
			out.Printf("snapshot taken at index=%d (archive_bytes=%d)\n", resp.GetSnapshotIndex(), len(resp.GetArchiveBytes()))
			return nil
		},
	}
	snapCmd.Flags().StringVarP(&snapOut, "out", "o", "", "Optional path to write state snapshot archive (mode 0600)")
	snapCmd.Flags().StringVar(&snapReason, "reason", "operator snapshot", "Audit reason")

	// Offline-only cp cluster recover (Decision 7 — never a live RPC!).
	var recStateDir, recNodeID, recAddr, recClusterReason string
	var recVoters []string
	var recConfirm, recYes bool
	recoverCmd := &cobra.Command{
		Use:   "recover",
		Short: "Offline quorum-loss disaster recovery (daemon MUST be stopped)",
		RunE: func(_ *cobra.Command, _ []string) error {
			if recNodeID == "" {
				return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("--node-id is required for offline cluster recovery"))
			}
			if recStateDir == "" {
				_, recStateDir, _ = platform.DefaultDirs(platform.RoleCP)
			}
			if !recConfirm && !recYes {
				if err := requireConfirm(out, false,
					fmt.Sprintf("Offline cluster recovery rewrites Raft membership in %s to voters %v. Type %q to confirm: ", recStateDir, recVoters, recNodeID),
					recNodeID); err != nil {
					return err
				}
			}
			if recAddr == "" {
				recAddr = recNodeID
			}
			if err := cluster.RecoverClusterOffline(
				recStateDir,
				recNodeID,
				recAddr,
				recVoters,
				uint32(os.Getuid()),
				recClusterReason,
			); err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "RECOVER_FAILED", err)
			}
			if out.JSON {
				return out.WriteJSON(map[string]any{
					"state_dir": recStateDir,
					"node_id":   recNodeID,
					"recovered": true,
				})
			}
			out.Printf("offline cluster recovery written to %s (node=%s); start daemon and verify state before cp recovery-complete\n", recStateDir, recNodeID)
			return nil
		},
	}
	recoverCmd.Flags().StringVar(&recStateDir, "state-dir", "", "CP state directory (daemon must be stopped)")
	recoverCmd.Flags().StringVar(&recNodeID, "node-id", "", "Local CP node_id to establish as voter")
	recoverCmd.Flags().StringVar(&recAddr, "cluster-address", "", "Raft advertise address for this node")
	recoverCmd.Flags().StringSliceVar(&recVoters, "voters", nil, "Surviving voter node_ids (defaults to --node-id alone)")
	recoverCmd.Flags().BoolVar(&recConfirm, "confirm", false, "Confirm offline cluster recovery")
	recoverCmd.Flags().BoolVar(&recYes, "yes", false, "Confirm offline cluster recovery (alias for --confirm)")
	recoverCmd.Flags().StringVar(&recClusterReason, "reason", "quorum loss recovery", "Audit reason")

	clCmd.AddCommand(bootCmd, clusterStatusCmd, joinCmd, removeCmd, xferCmd, upgCmd, snapCmd, recoverCmd)

	// cp store move-aside|restore
	storeCmd := &cobra.Command{Use: "store", Short: "Offline CP state.db / raft.db recovery helpers"}
	var storeStateDir string
	moveAsideCmd := &cobra.Command{
		Use:   "move-aside",
		Short: "Move existing state.db, raft.db, and snapshots aside to .aside backups",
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
	var restoreYes bool
	restoreCmd := &cobra.Command{
		Use:   "restore <backup_path>",
		Short: "Restore state.db from a snapshot or backup file (removes stale raft.db & snapshots)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if restoreStateDir == "" {
				_, restoreStateDir, _ = platform.DefaultDirs(platform.RoleCP)
			}
			if err := requireConfirm(out, restoreYes,
				fmt.Sprintf("Restore %s into %s (replaces state.db and clears raft.db)? [y/N]: ", args[0], restoreStateDir), "y"); err != nil {
				return err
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
	restoreCmd.Flags().BoolVar(&restoreYes, "yes", false, "Skip interactive confirmation prompt")
	storeCmd.AddCommand(moveAsideCmd, restoreCmd)

	// cp audit inspect|archive
	audCmd := &cobra.Command{Use: "audit", Short: "Inspect, verify, or archive CP audit logs"}
	var sinceSeq uint64
	var limit uint32
	var verifySeq bool
	var inspectAudDir string
	audInspect := &cobra.Command{
		Use:   "inspect",
		Short: "Query CP audit log via HostAdmin (or verify local sequence continuity with --verify-seq)",
		RunE: func(_ *cobra.Command, _ []string) error {
			if verifySeq {
				dir := inspectAudDir
				if dir == "" {
					_, sd, _ := platform.DefaultDirs(platform.RoleCP)
					dir = filepath.Join(sd, "audit")
				}
				checked, gaps, err := audit.VerifySeqGaps(dir)
				if err != nil {
					return exitcode.Wrap(exitcode.Internal, "VERIFY_SEQ", err)
				}
				if out.JSON {
					_ = out.WriteJSON(map[string]any{"audit_dir": dir, "checked": checked, "gaps": gaps, "ok": len(gaps) == 0})
				} else if len(gaps) == 0 {
					out.Printf("audit sequence verified cleanly in %s (%d records checked, 0 gaps)\n", dir, checked)
				} else {
					for _, g := range gaps {
						out.Errf("gap: %s\n", g)
					}
				}
				if len(gaps) > 0 {
					return exitcode.Wrap(exitcode.PreconditionFailed, "AUDIT_SEQ_GAP",
						fmt.Errorf("detected %d audit sequence gap(s)", len(gaps)))
				}
				return nil
			}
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
	audInspect.Flags().BoolVar(&verifySeq, "verify-seq", false, "Verify local audit.jsonl + rotated backups have no sequence gaps")
	audInspect.Flags().StringVar(&inspectAudDir, "audit-dir", "", "Local CP audit directory (used with --verify-seq)")

	var audSrcDir string
	var audUpdateCursor bool
	audArchive := &cobra.Command{
		Use:   "archive <dest_dir>",
		Short: "Copy local CP audit logs and audit.history to dest_dir with mode 0600",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if audSrcDir == "" {
				_, sd, _ := platform.DefaultDirs(platform.RoleCP)
				audSrcDir = filepath.Join(sd, "audit")
			}
			n, err := audit.ArchiveWithOptions(audSrcDir, args[0], audUpdateCursor)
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
	audArchive.Flags().BoolVar(&audUpdateCursor, "update-cursor", false, "Advance forwarder cursor in place so archived rotated files can be pruned")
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

// CheckClusterReady enforces the `cp cluster status --ready` predicate
// (docs/security-spec.md §Startup and runtime invariants; docs/checks.md §Cluster lifecycle):
// exits 69 (Unavailable/NOT_READY) on safe mode, blocked audit mutations, expired
// server cert, no elected leader, a non-serving leader, a non-voter, a follower
// whose last leader contact is > 5s (or never contacted), or a lagging follower.
func CheckClusterReady(resp *v1.GetClusterStatusResponse) error {
	if resp == nil {
		return exitcode.Wrap(exitcode.Unavailable, "NOT_READY", errors.New("empty cluster status response"))
	}
	if resp.GetLeaderId() == "" || resp.GetSafeMode() || resp.GetAuditMutationsBlocked() || resp.GetServerCertExpired() {
		return exitcode.Wrap(exitcode.Unavailable, "NOT_READY",
			fmt.Errorf("node %s not ready (state=%s leader=%q serving=%v safe_mode=%v audit_blocked=%v cert_expired=%v)",
				resp.GetNodeId(), resp.GetRaftState(), resp.GetLeaderId(), resp.GetServing(), resp.GetSafeMode(),
				resp.GetAuditMutationsBlocked(), resp.GetServerCertExpired()))
	}
	if resp.GetRaftState() == "Leader" {
		if !resp.GetServing() {
			return exitcode.Wrap(exitcode.Unavailable, "NOT_READY",
				fmt.Errorf("leader %s is not serving", resp.GetNodeId()))
		}
		return nil
	}
	if resp.GetRaftState() != "Follower" {
		return exitcode.Wrap(exitcode.Unavailable, "NOT_READY",
			fmt.Errorf("node %s not ready (state=%s)", resp.GetNodeId(), resp.GetRaftState()))
	}
	isVoter := false
	for _, m := range resp.GetMembers() {
		if m.GetNodeId() == resp.GetNodeId() && m.GetSuffrage() == "voter" {
			isVoter = true
			break
		}
	}
	if !isVoter {
		return exitcode.Wrap(exitcode.Unavailable, "NOT_READY",
			fmt.Errorf("node %s is not a voting cluster member", resp.GetNodeId()))
	}
	if resp.GetLeaderLastContactMs() < 0 || resp.GetLeaderLastContactMs() > 5000 {
		return exitcode.Wrap(exitcode.Unavailable, "NOT_READY",
			fmt.Errorf("follower %s stale leader contact (%dms)", resp.GetNodeId(), resp.GetLeaderLastContactMs()))
	}
	if resp.GetLastIndex() > 0 && resp.GetAppliedIndex() < resp.GetLastIndex() {
		return exitcode.Wrap(exitcode.Unavailable, "NOT_READY",
			fmt.Errorf("follower %s lagging (applied=%d last=%d)", resp.GetNodeId(), resp.GetAppliedIndex(), resp.GetLastIndex()))
	}
	return nil
}
