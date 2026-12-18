package cmd

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/spf13/cobra"
)

func newPSKCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	pskCmd := &cobra.Command{Use: "psk", Short: "Manage probe wire-HMAC PSK generations"}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active PSK generations, validity windows, and fingerprints",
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
					k.GetPskName(),
					strconv.FormatUint(uint64(k.GetKeyId()), 10),
					k.GetState(),
					k.GetFingerprint(),
					k.GetValidFrom(),
					k.GetExpiresAt(),
				})
			}
			out.Table([]string{"PSK_NAME", "KEY_ID", "STATE", "FINGERPRINT", "VALID_FROM", "EXPIRES_AT"}, rows)
			return nil
		},
	}

	var rotName, rotReason, rotIdem string
	var rotExpectedGen uint64
	var rotEmergency, rotYes bool
	rotCmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate primary PSK (time-windowed overlap or --emergency immediate cutover)",
		RunE: func(c *cobra.Command, _ []string) error {
			if rotName == "" {
				rotName = "default"
			}
			if rotEmergency {
				if err := requireConfirm(out, rotYes,
					fmt.Sprintf("Emergency rotation of PSK %q immediately revokes prior generations. Type %q to confirm: ", rotName, rotName),
					rotName); err != nil {
					return err
				}
			} else {
				if err := requireConfirm(out, rotYes,
					fmt.Sprintf("Rotate PSK %q? Type %q to confirm: ", rotName, rotName),
					rotName); err != nil {
					return err
				}
			}
			out.Bannerf("rotating PSK %s (emergency=%v)...\n", rotName, rotEmergency)
			cl, done, err := client.NewPSKClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			req := &v1.RotatePSKRequest{
				PskName:          rotName,
				Reason:           rotReason,
				Emergency:        rotEmergency,
				IdempotencyToken: rotIdem,
			}
			if c.Flags().Changed("expected-generation") {
				req.ExpectedGeneration = &rotExpectedGen
			}
			resp, err := cl.RotatePSK(ctx, req)
			if err != nil {
				return exitcode.FromMutationError(err)
			}
			if out.JSON {
				return out.WriteJSON(resp)
			}
			out.Printf("rotated PSK %s: new primary key_id=%d fingerprint=%s generation=%d\n",
				rotName, resp.GetNewPrimary().GetKeyId(), resp.GetNewPrimary().GetFingerprint(), resp.GetReceipt().GetGeneration())
			return nil
		},
	}
	rotCmd.Flags().StringVar(&rotName, "name", "default", "Named PSK to rotate")
	rotCmd.Flags().StringVar(&rotReason, "reason", "operator rotation", "Audit reason")
	rotCmd.Flags().BoolVar(&rotEmergency, "emergency", false, "Immediate revocation of prior generations (no overlap)")
	rotCmd.Flags().StringVar(&rotIdem, "idempotency-token", "", "Optional idempotency token for safe retry")
	rotCmd.Flags().Uint64Var(&rotExpectedGen, "expected-generation", 0, "Optimistic concurrency check")
	rotCmd.Flags().BoolVar(&rotYes, "yes", false, "Skip interactive confirmation prompt")

	var revName, revReason, revIdem string
	var revYes bool
	revCmd := &cobra.Command{
		Use:   "emergency-revoke <key_id>",
		Short: "Immediately revoke a compromised PSK and mint replacement primary",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			kid, err := strconv.ParseUint(args[0], 10, 32)
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "USAGE", err)
			}
			if err := requireConfirm(out, revYes,
				fmt.Sprintf("Immediately revoke PSK key_id %d? Type %q to confirm: ", kid, args[0]),
				args[0]); err != nil {
				return err
			}
			cl, done, err := client.NewPSKClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.EmergencyRevokePSK(ctx, &v1.EmergencyRevokePSKRequest{
				KeyId:            uint32(kid),
				PskName:          revName,
				Reason:           revReason,
				IdempotencyToken: revIdem,
			})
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
	revCmd.Flags().StringVar(&revName, "name", "default", "Named PSK")
	revCmd.Flags().StringVar(&revReason, "reason", "emergency compromise", "Audit reason")
	revCmd.Flags().StringVar(&revIdem, "idempotency-token", "", "Optional idempotency token")
	revCmd.Flags().BoolVar(&revYes, "yes", false, "Skip interactive confirmation prompt")

	pskCmd.AddCommand(listCmd, rotCmd, revCmd)
	return pskCmd
}
