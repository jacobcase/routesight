package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/platform"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/tlsutil"
	"github.com/spf13/cobra"
)

// loadTLSCABundles reads CLI-side ca_bundle_path files declared in mesh.TLSOptions
// so the CP receives inline PEM bundles without ever reading operator files on the CP host.
func loadTLSCABundles(meshBytes []byte) (map[string][]byte, error) {
	mesh, err := config.ParseMeshConfig(meshBytes)
	if err != nil {
		return nil, nil // let server-side validation produce canonical error
	}
	var out map[string][]byte
	for name, opt := range mesh.TLSOptions {
		if opt.CABundlePath == "" {
			continue
		}
		pemBytes, _, err := platform.ReadRegularFileLimited(opt.CABundlePath, 2*1024*1024, false)
		if err != nil {
			return nil, fmt.Errorf("tls_options.%s ca_bundle_path %s: %w", name, opt.CABundlePath, err)
		}
		if _, err := tlsutil.ParseStrictCertBundlePEM(pemBytes); err != nil {
			return nil, fmt.Errorf("tls_options.%s ca_bundle_path %s: %w", name, opt.CABundlePath, err)
		}
		if out == nil {
			out = make(map[string][]byte)
		}
		out[name] = pemBytes
	}
	return out, nil
}

func newValidateCmd(out *output.Streams) *cobra.Command {
	var meshFile, invFile, hpFile string
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate MeshConfig (and optional Inventory/HostPolicy) locally without contacting CP",
		RunE: func(_ *cobra.Command, _ []string) error {
			if meshFile == "" {
				return exitcode.Wrap(exitcode.Usage, "USAGE", errors.New("-f/--file is required"))
			}
			mBytes, err := readInputBytes(out, meshFile, maxCLIConfigBytes)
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
			var hp *config.HostPolicy
			if hpFile != "" {
				hBytes, _, err := platform.ReadRegularFileLimited(hpFile, 2*1024*1024, false)
				if err != nil {
					return exitcode.Wrap(exitcode.PreconditionFailed, "READ_HOST_POLICY", err)
				}
				hp, err = config.ParseHostPolicy(hBytes)
				if err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_HOST_POLICY", err)
				}
			}
			vm, err := config.ValidateMeshWithHostPolicy(mesh, inv, hp, false)
			if err != nil {
				var capErr *config.CapacityError
				if errors.As(err, &capErr) {
					return exitcode.Wrap(exitcode.CapExceeded, "CAPACITY_EXCEEDED", err)
				}
				var preErr *config.PreconditionError
				if errors.As(err, &preErr) {
					return exitcode.Wrap(exitcode.PreconditionFailed, "PRECONDITION_FAILED", err)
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
	cmd.Flags().StringVarP(&meshFile, "file", "f", "", "MeshConfig YAML file (or - for stdin)")
	cmd.Flags().StringVar(&invFile, "inventory", "", "Optional Inventory YAML file")
	cmd.Flags().StringVar(&hpFile, "host-policy", "", "Optional HostPolicy YAML file")
	return cmd
}

func newDiffCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var file, removePSK string
	var detailedExit bool
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Diff proposed MeshConfig YAML against live Control Plane state",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, file, maxCLIConfigBytes)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			caBundles, err := loadTLSCABundles(raw)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "TLS_CA_BUNDLE", err)
			}
			c, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := c.DiffMeshConfig(ctx, &v1.DiffMeshConfigRequest{
				YamlBytes:    raw,
				RemovePsk:    removePSK,
				TlsCaBundles: caBundles,
			})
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
	cmd.Flags().StringVarP(&file, "file", "f", "", "MeshConfig YAML file (or - for stdin)")
	cmd.Flags().StringVar(&removePSK, "remove-psk", "", "Acknowledge removal of a named PSK")
	cmd.Flags().BoolVar(&detailedExit, "detailed-exitcode", false, "Exit 3 when changes are detected")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newApplyCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var file, reason, removePSK string
	var expectedGen uint64
	var dryRun, yes bool
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply MeshConfig YAML to the Control Plane",
		RunE: func(c *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, file, maxCLIConfigBytes)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			if removePSK != "" && !dryRun {
				if err := requireConfirm(out, yes,
					fmt.Sprintf("Removing PSK %q is destructive. Type %q to confirm: ", removePSK, removePSK),
					removePSK); err != nil {
					return err
				}
			}
			caBundles, err := loadTLSCABundles(raw)
			if err != nil {
				return exitcode.Wrap(exitcode.ValidationErr, "TLS_CA_BUNDLE", err)
			}
			out.Bannerf("applying mesh config from %s...\n", file)
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.ApplyMeshConfigRequest{
				YamlBytes:    raw,
				DryRun:       dryRun,
				Reason:       reason,
				RemovePsk:    removePSK,
				TlsCaBundles: caBundles,
			}
			if c.Flags().Changed("expected-generation") {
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
			for _, w := range resp.GetWarnings() {
				out.Errf("warning: %s\n", w)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "MeshConfig YAML file (or - for stdin)")
	cmd.Flags().Uint64Var(&expectedGen, "expected-generation", 0, "Optimistic concurrency check")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate without committing")
	cmd.Flags().StringVar(&reason, "reason", "", "Audit reason")
	cmd.Flags().StringVar(&removePSK, "remove-psk", "", "Explicitly confirm removal of a named PSK")
	cmd.Flags().BoolVar(&yes, "yes", false, "Skip interactive confirmation prompts")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newInventoryCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	invCmd := &cobra.Command{Use: "inventory", Short: "Manage fleet agent Inventory"}

	var applyFile, applySource, applyReason string
	var applyExpectedGen uint64
	var dryRun bool
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply Inventory YAML to the Control Plane (optionally scoped to a named --source)",
		RunE: func(c *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, applyFile, maxCLIConfigBytes)
			if err != nil {
				return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
			}
			out.Bannerf("applying inventory from %s...\n", applyFile)
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.ApplyInventoryRequest{Source: applySource, YamlBytes: raw, DryRun: dryRun, Reason: applyReason}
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
	applyCmd.Flags().StringVarP(&applyFile, "file", "f", "", "Inventory YAML file (or - for stdin)")
	applyCmd.Flags().StringVar(&applySource, "source", "", "Named inventory source (defaults to \"default\")")
	applyCmd.Flags().Uint64Var(&applyExpectedGen, "expected-generation", 0, "Optimistic concurrency check")
	applyCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate without committing")
	applyCmd.Flags().StringVar(&applyReason, "reason", "", "Audit reason")
	_ = applyCmd.MarkFlagRequired("file")

	var diffFile, diffSource string
	var invDetailedExit bool
	diffCmd := &cobra.Command{
		Use:   "diff",
		Short: "Diff Inventory YAML against live Control Plane state",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := readInputBytes(out, diffFile, maxCLIConfigBytes)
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
	diffCmd.Flags().StringVarP(&diffFile, "file", "f", "", "Inventory YAML file (or - for stdin)")
	diffCmd.Flags().StringVar(&diffSource, "source", "", "Named inventory source")
	diffCmd.Flags().BoolVar(&invDetailedExit, "detailed-exitcode", false, "Exit 3 when changes are detected")
	_ = diffCmd.MarkFlagRequired("file")

	var delSource, delReason string
	var delYes bool
	delCmd := &cobra.Command{
		Use:   "delete <agent_id>",
		Short: "Remove an agent from Inventory",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := requireConfirm(out, delYes, fmt.Sprintf("Delete agent %q from inventory? [y/N]: ", args[0]), "y"); err != nil {
				return err
			}
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.DeleteInventoryAgent(ctx, &v1.DeleteInventoryAgentRequest{Source: delSource, AgentId: args[0], Reason: delReason})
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
	delCmd.Flags().StringVar(&delReason, "reason", "", "Audit reason")
	delCmd.Flags().BoolVar(&delYes, "yes", false, "Skip interactive confirmation prompt")

	var delSrcReason string
	var delSrcYes bool
	delSrcCmd := &cobra.Command{
		Use:   "delete-source <source>",
		Short: "Delete an entire named inventory source",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := requireConfirm(out, delSrcYes, fmt.Sprintf("Delete inventory source %q? Type %q to confirm: ", args[0], args[0]), args[0]); err != nil {
				return err
			}
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.DeleteInventorySource(ctx, &v1.DeleteInventorySourceRequest{Source: args[0], Reason: delSrcReason})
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
	delSrcCmd.Flags().StringVar(&delSrcReason, "reason", "", "Audit reason")
	delSrcCmd.Flags().BoolVar(&delSrcYes, "yes", false, "Skip interactive confirmation prompt")

	invCmd.AddCommand(applyCmd, diffCmd, delCmd, delSrcCmd)
	return invCmd
}
