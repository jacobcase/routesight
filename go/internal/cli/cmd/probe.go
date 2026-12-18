package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jacobcase/routesight/go/internal/cli/client"
	"github.com/jacobcase/routesight/go/internal/cli/exitcode"
	"github.com/jacobcase/routesight/go/internal/cli/output"
	"github.com/jacobcase/routesight/go/internal/config"
	"github.com/jacobcase/routesight/go/internal/icmperr"
	"github.com/jacobcase/routesight/go/internal/listeners"
	"github.com/jacobcase/routesight/go/internal/probes"
	v1 "github.com/jacobcase/routesight/go/internal/proto/v1"
	"github.com/spf13/cobra"
)

func newProbeCmd(opts *RootOptions, out *output.Streams) *cobra.Command {
	var port uint16
	var count int
	var timeout time.Duration
	var appPing bool
	var useTLS bool
	var tlsOption string
	var agentTarget string
	var reason string
	var maxHops uint32

	pCmd := &cobra.Command{
		Use:   "probe <icmp|udp|tcp|path|pmtud> <target|agent:name>",
		Short: "Run a one-shot ad-hoc probe (standalone or CP-attached via agent:<name> / --tls-option)",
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

			rawTarget := args[1]
			if strings.HasPrefix(rawTarget, "agent:") {
				agentTarget = strings.TrimPrefix(rawTarget, "agent:")
			}

			// Standalone `probe --tls` without CP-backed `--tls-option` is rejected per spec
			// (no silent system root CA fallback for probe TLS).
			if useTLS && tlsOption == "" && agentTarget == "" {
				return exitcode.Wrap(exitcode.Usage, "TLS_OPTION_REQUIRED",
					errors.New("standalone `routesight probe --tls` is not supported; attach to CP with --tls-option <name>"))
			}

			targetAddr := rawTarget
			targetPort := port
			if pType == v1.ProbeType_PROBE_TYPE_PATH && !c.Flags().Changed("port") {
				targetPort = 33434
			}
			var tlsCAPEM []byte
			var tlsServerName string

			// CP-attached ad-hoc probe flow via ControlPlane.RegisterAdhocProbe (Decision 12).
			if agentTarget != "" || tlsOption != "" {
				cl, done, err := client.NewControlPlaneClient(opts.Dial)
				if err != nil {
					return err
				}
				defer done()
				rctx, rcancel := context.WithTimeout(context.Background(), client.DefaultRPCTimeout)
				req := &v1.RegisterAdhocProbeRequest{
					ProbeType:   args[0],
					TargetAgent: agentTarget,
					TlsOption:   tlsOption,
					Reason:      reason,
				}
				if agentTarget == "" {
					req.TargetHost = rawTarget
				}
				if c.Flags().Changed("port") {
					req.TargetPort = uint32(port)
				}
				resp, err := cl.RegisterAdhocProbe(rctx, req)
				rcancel()
				if err != nil {
					return err
				}
				if resp.GetListenerAuth() == v1.AuthMode_AUTH_MODE_HMAC {
					return exitcode.Wrap(exitcode.PreconditionFailed, "HMAC_ADHOC_FORBIDDEN",
						errors.New("ad-hoc CLI probes cannot target auth: hmac listeners"))
				}
				targetAddr = resp.GetResolvedAddress()
				if resp.GetResolvedPort() > 0 && !c.Flags().Changed("port") {
					targetPort = uint16(resp.GetResolvedPort())
				}
				tlsCAPEM = resp.GetTlsCaPem()
				tlsServerName = resp.GetTlsServerName()
				if tlsOption != "" {
					useTLS = true
				}
			}

			dst, err := config.ParseStrictIP(targetAddr)
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "INVALID_TARGET", err)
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
				TargetName:    rawTarget,
				TargetAddress: targetAddr,
				TargetPort:    uint32(targetPort),
				Type:          pType,
				TimeoutMs:     uint64(timeout.Milliseconds()),
				Auth:          v1.AuthMode_AUTH_MODE_NONE,
				AppPing:       &appPing,
				Tls:           &useTLS,
				TlsOption:     tlsOption,
				TlsCaPem:      tlsCAPEM,
				TlsServerName: tlsServerName,
				MaxHops:       &maxHops,
			}
			var results []probes.Outcome
			for i := 0; i < count; i++ {
				res := probes.RunOnce(runCtx, probes.RunEnv{
					SelfAgentID: 0,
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
	pCmd.Flags().BoolVar(&useTLS, "tls", false, "Enable TLS 1.3 handshake on TCP probe (requires --tls-option)")
	pCmd.Flags().StringVar(&tlsOption, "tls-option", "", "Named TLS option from CP MeshConfig")
	pCmd.Flags().StringVar(&agentTarget, "agent", "", "Target registered agent name via CP")
	pCmd.Flags().StringVar(&reason, "reason", "adhoc probe", "Audit reason for CP-attached ad-hoc probe")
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

			// Wire --acl entries directly onto ListenerSpec.AclSourceCidrs so ACL is enforced!
			var aclCIDRs []string
			if !noACL && aclList != "" {
				for _, item := range strings.Split(aclList, ",") {
					if trimmed := strings.TrimSpace(item); trimmed != "" {
						aclCIDRs = append(aclCIDRs, trimmed)
					}
				}
				if _, err := config.CompileACLSet(aclCIDRs, nil); err != nil {
					return exitcode.Wrap(exitcode.ValidationErr, "INVALID_ACL", err)
				}
			}

			spec := &v1.ListenerSpec{
				Name:           "adhoc",
				Protocol:       args[0],
				Bind:           bindAddr,
				Port:           uint32(listenPort),
				Auth:           v1.AuthMode_AUTH_MODE_NONE,
				AclSourceCidrs: aclCIDRs,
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
