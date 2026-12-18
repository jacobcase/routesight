package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/expr-lang/expr"
	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/jacobcase/routesight/go/internal/triggers"
	"github.com/spf13/cobra"
)

func newEgressCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	egCmd := &cobra.Command{Use: "egress", Short: "Inspect and explain egress policy decisions"}
	var meshFile, hpFile, probeName string
	explainCmd := &cobra.Command{
		Use:   "explain <ip>",
		Short: "Explain how the 4-layer egress policy evaluates an IP address",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if meshFile != "" {
				raw, err := readInputBytes(out, meshFile, maxCLIConfigBytes)
				if err != nil {
					return exitcode.Wrap(exitcode.PreconditionFailed, "READ_FILE", err)
				}
				mesh, err := config.ParseMeshConfig(raw)
				if err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_CONFIG", err)
				}
				var bounds config.EgressBounds
				if hpFile != "" {
					hpRaw, err := readInputBytes(out, hpFile, 2*1024*1024)
					if err != nil {
						return exitcode.Wrap(exitcode.PreconditionFailed, "READ_HOST_POLICY", err)
					}
					hp, err := config.ParseHostPolicy(hpRaw)
					if err != nil {
						return exitcode.Wrap(exitcode.ValidationErr, "INVALID_HOST_POLICY", err)
					}
					bounds = config.EgressBounds{Relaxable: hp.EgressRelaxable, Ceiling: hp.EgressCeiling}
				}
				ev, err := config.NewEgressEvaluatorWithBounds(mesh.EgressPolicy, bounds, mesh.AddressSets)
				if err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_EGRESS", err)
				}
				var allowEgress []string
				if probeName != "" {
					if pd, ok := mesh.Probes[probeName]; ok {
						allowEgress = pd.AllowEgress
					}
				}
				ip, err := config.ParseStrictIP(args[0])
				var dec config.EgressDecision
				if err != nil {
					dec = config.EgressDecision{Allowed: false, Layer: 0, Rule: "invalid_or_zoned", Reason: err.Error()}
				} else {
					dec = ev.ExplainForProbe(ip, allowEgress)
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
			resp, err := cl.ExplainEgress(ctx, &v1.ExplainEgressRequest{Address: args[0], ProbeName: probeName})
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
	explainCmd.Flags().StringVar(&hpFile, "host-policy", "", "Optional HostPolicy YAML for local Layer-0 bounds")
	explainCmd.Flags().StringVar(&probeName, "probe", "", "Optional probe name to include probe.allow_egress")
	egCmd.AddCommand(explainCmd)
	return egCmd
}

func newTriggerCmd(out *output.Streams) *cobra.Command {
	trCmd := &cobra.Command{Use: "trigger", Short: "Validate and dry-run cross-probe trigger expressions"}
	var exprStr, probeType string
	var maxWin time.Duration
	var samplesJSON string
	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Compile and evaluate a trigger condition expression against synthetic outcomes",
		RunE: func(_ *cobra.Command, _ []string) error {
			var ct *config.CompiledTrigger
			var err error
			if probeType != "" {
				ct, err = config.CompileTriggerExprForProbe(exprStr, config.ProbeType(probeType), maxWin)
			} else {
				ct, err = config.CompileTriggerExpr(exprStr, maxWin)
			}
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
	testCmd.Flags().StringVar(&probeType, "probe-type", "", "Optional probe type for typed scalar checking (icmp, udp_twoway, tcp, path, pmtud)")
	testCmd.Flags().DurationVar(&maxWin, "max-window", 5*time.Minute, "Maximum allowed lookback window")
	testCmd.Flags().StringVar(&samplesJSON, "samples", "", "Optional JSON array of synthetic outcomes")
	_ = testCmd.MarkFlagRequired("expr")
	trCmd.AddCommand(testCmd)
	return trCmd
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

	var addrSetAgent string
	addressSetsCmd := &cobra.Command{
		Use:   "address-sets",
		Short: "Inspect resolved per-agent agent_allowlist address sets",
		RunE: func(_ *cobra.Command, _ []string) error {
			cl, done, err := client.NewControlPlaneClient(opts.Dial)
			if err != nil {
				return err
			}
			defer done()
			ctx, cancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
			defer cancel()
			resp, err := cl.InspectAddressSets(ctx, &v1.InspectAddressSetsRequest{AgentFilter: addrSetAgent})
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
					strings.Join(a.GetConfiguredEntries(), ","),
					strings.Join(a.GetResolvedIps(), ","),
					strings.Join(a.GetUnresolvedEntries(), ","),
				})
			}
			out.Table([]string{"AGENT", "CONFIGURED", "RESOLVED", "UNRESOLVED"}, rows)
			return nil
		},
	}
	addressSetsCmd.Flags().StringVar(&addrSetAgent, "agent", "", "Filter to a single agent ID")

	ins.AddCommand(statusCmd, agentsCmd, bundleCmd, meshCmd, invCmd, invSourcesCmd, listenersCmd, triggersCmd, topologyCmd, addressSetsCmd)
	return ins
}
