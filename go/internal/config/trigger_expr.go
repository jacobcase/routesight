package config

import (
	"fmt"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/vm"
)

const (
	MaxTriggerExprBytes = 512
	MaxTriggerExprDepth = 16
)

// TriggerEnv defines the closed compile-time environment exposed to trigger
// condition expressions (docs/design.md §Cross-probe trigger mechanism,
// docs/security-spec.md §Trigger evaluation bounds).
type TriggerEnv struct {
	// Common scalars
	Probe         string  `expr:"probe"`
	Dst           string  `expr:"dst"`
	Family        string  `expr:"family"`
	InstanceAgeS  float64 `expr:"instance_age_s"`
	WindowSamples int     `expr:"window_samples"`

	// Probe 1 (icmp_echo) + shared scalars
	Lost              bool    `expr:"lost"`
	RTTMs             float64 `expr:"rtt_ms"`
	ConsecutiveLosses int     `expr:"consecutive_losses"`
	HopLimitChanged   bool    `expr:"hop_limit_changed"`
	DSCPMismatch      bool    `expr:"dscp_mismatch"`
	ICMPError         string  `expr:"icmp_error"`

	// Probe 2 (udp_twoway) scalars
	OWDUpstreamMs        float64 `expr:"owd_upstream_ms"`
	OWDDownstreamMs      float64 `expr:"owd_downstream_ms"`
	QueueingUpstreamMs   float64 `expr:"queueing_upstream_ms"`
	QueueingDownstreamMs float64 `expr:"queueing_downstream_ms"`
	IPDVUpstreamMs       float64 `expr:"ipdv_upstream_ms"`
	IPDVDownstreamMs     float64 `expr:"ipdv_downstream_ms"`
	Reordered            bool    `expr:"reordered"`
	OWDRebased           bool    `expr:"owd_rebased"`
	BurstDeliveryRatio   float64 `expr:"burst_delivery_ratio"`
	BurstCompletionMs    float64 `expr:"burst_completion_ms"`
	BurstMaxIntraDelayMs float64 `expr:"burst_max_intra_delay_ms"`

	// Probe 3 (tcp) scalars
	ConnectFailed              bool    `expr:"connect_failed"`
	ConnectFailureReason       string  `expr:"connect_failure_reason"`
	ConnectMs                  float64 `expr:"connect_ms"`
	TLSHandshakeMs             float64 `expr:"tls_handshake_ms"`
	RetransmitsDelta           int     `expr:"retransmits_delta"`
	ClosedReason               string  `expr:"closed_reason"`
	ConsecutiveConnectFailures int     `expr:"consecutive_connect_failures"`

	// Probe 6 (path) scalars
	Reached              bool `expr:"reached"`
	PathChanged          bool `expr:"path_changed"`
	Hops                 int  `expr:"hops"`
	ConsecutiveUnreached int  `expr:"consecutive_unreached"`

	// Probe 7 (pmtud) scalars
	PathMTU     int  `expr:"path_mtu"`
	PrevPathMTU int  `expr:"prev_path_mtu"`
	NextHopMTU  int  `expr:"next_hop_mtu"`
	MTUChanged  bool `expr:"mtu_changed"`
	HadPTB      bool `expr:"had_ptb"`
	HadTimeout  bool `expr:"had_timeout"`

	// Bounded Go host window functions
	Count         func(window string) int                                      `expr:"count"`
	LossRatio     func(window string) float64                                  `expr:"loss_ratio"`
	LossCount     func(window string) int                                      `expr:"loss_count"`
	Mean          func(field, window string) float64                           `expr:"mean"`
	Min           func(field, window string) float64                           `expr:"min"`
	Max           func(field, window string) float64                           `expr:"max"`
	Quantile      func(field string, q float64, window string) float64         `expr:"quantile"`
	RateExceeding func(field string, threshold float64, window string) float64 `expr:"rate_exceeding"`
	CountTrue     func(boolField, window string) int                           `expr:"count_true"`
}

var allowedWindowFuncs = map[string]int{
	"count":          1,
	"loss_ratio":     1,
	"loss_count":     1,
	"mean":           2,
	"min":            2,
	"max":            2,
	"quantile":       3,
	"rate_exceeding": 3,
	"count_true":     2,
}

var commonScalars = map[string]bool{
	"probe":          true,
	"dst":            true,
	"family":         true,
	"instance_age_s": true,
	"window_samples": true,
}

var probeAllowedScalars = map[ProbeType]map[string]bool{
	ProbeICMP: {
		"lost": true, "rtt_ms": true, "consecutive_losses": true,
		"hop_limit_changed": true, "dscp_mismatch": true, "icmp_error": true,
	},
	ProbeUDPTwoWay: {
		"lost": true, "rtt_ms": true, "consecutive_losses": true,
		"hop_limit_changed": true, "dscp_mismatch": true, "icmp_error": true,
		"owd_upstream_ms": true, "owd_downstream_ms": true,
		"queueing_upstream_ms": true, "queueing_downstream_ms": true,
		"ipdv_upstream_ms": true, "ipdv_downstream_ms": true,
		"reordered": true, "owd_rebased": true,
		"burst_delivery_ratio": true, "burst_completion_ms": true, "burst_max_intra_delay_ms": true,
	},
	ProbeTCP: {
		"connect_failed": true, "connect_failure_reason": true,
		"connect_ms": true, "tls_handshake_ms": true,
		"retransmits_delta": true, "closed_reason": true,
		"consecutive_connect_failures": true,
		"lost":                         true, "rtt_ms": true, "consecutive_losses": true, "dscp_mismatch": true,
	},
	ProbePath: {
		"reached": true, "path_changed": true, "hops": true, "consecutive_unreached": true,
	},
	ProbePMTUD: {
		"path_mtu": true, "prev_path_mtu": true, "next_hop_mtu": true,
		"mtu_changed": true, "had_ptb": true, "had_timeout": true,
	},
}

var probeNumericFields = map[ProbeType]map[string]bool{
	ProbeICMP: {
		"rtt_ms": true,
	},
	ProbeUDPTwoWay: {
		"rtt_ms": true, "owd_upstream_ms": true, "owd_downstream_ms": true,
		"queueing_upstream_ms": true, "queueing_downstream_ms": true,
		"ipdv_upstream_ms": true, "ipdv_downstream_ms": true,
		"burst_delivery_ratio": true, "burst_completion_ms": true, "burst_max_intra_delay_ms": true,
	},
	ProbeTCP: {
		"connect_ms": true, "tls_handshake_ms": true, "retransmits_delta": true, "rtt_ms": true,
	},
	ProbePath: {
		"hops": true,
	},
	ProbePMTUD: {
		"path_mtu": true, "next_hop_mtu": true,
	},
}

var probeBoolFields = map[ProbeType]map[string]bool{
	ProbeICMP: {
		"lost": true, "hop_limit_changed": true, "dscp_mismatch": true,
	},
	ProbeUDPTwoWay: {
		"lost": true, "hop_limit_changed": true, "dscp_mismatch": true,
		"reordered": true, "owd_rebased": true,
	},
	ProbeTCP: {
		"connect_failed": true, "lost": true, "dscp_mismatch": true,
	},
	ProbePath: {
		"reached": true, "path_changed": true,
	},
	ProbePMTUD: {
		"mtu_changed": true, "had_ptb": true, "had_timeout": true,
	},
}

var allowedBinaryOps = map[string]bool{
	"&&": true, "||": true, "and": true, "or": true,
	"==": true, "!=": true, "<": true, "<=": true, ">": true, ">=": true,
	"+": true, "-": true, "*": true, "/": true,
}

var allowedUnaryOps = map[string]bool{
	"!": true, "not": true, "-": true,
}

// CompiledTrigger holds a validated, compiled trigger condition program and the
// maximum window duration referenced by its host calls.
type CompiledTrigger struct {
	Source    string
	ProbeType ProbeType
	Program   *vm.Program
	MaxWindow time.Duration
}

// CompileTriggerExpr validates and compiles a trigger condition using the full
// TriggerEnv (all probe types accepted when probeType is omitted).
func CompileTriggerExpr(src string, maxWindow time.Duration) (*CompiledTrigger, error) {
	return CompileTriggerExprForProbe(src, "", maxWindow)
}

// CompileTriggerExprForProbe validates and compiles a trigger condition strictly
// against probeType's allowed scalars and window function fields (docs/design.md §506-515).
func CompileTriggerExprForProbe(src string, probeType ProbeType, maxWindow time.Duration) (*CompiledTrigger, error) {
	if len(src) == 0 || len(src) > MaxTriggerExprBytes {
		return nil, fmt.Errorf("trigger condition length %d out of range [1, %d]", len(src), MaxTriggerExprBytes)
	}
	if maxWindow <= 0 {
		maxWindow = DefaultLimits().MaxTriggerWindow.Duration
	}

	prog, err := expr.Compile(
		src,
		expr.Env(TriggerEnv{}),
		expr.AsBool(),
		expr.DisableAllBuiltins(),
		expr.Optimize(false),
		expr.MaxNodes(256),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid trigger condition %q: %w", src, err)
	}
	v := &triggerASTValidator{
		probeType: probeType,
		maxWindow: maxWindow,
	}
	if err := v.check(prog.Node(), 0); err != nil {
		return nil, fmt.Errorf("trigger condition rejected by AST allowlist: %w", err)
	}
	return &CompiledTrigger{
		Source:    src,
		ProbeType: probeType,
		Program:   prog,
		MaxWindow: v.seenMaxWindow,
	}, nil
}

type triggerASTValidator struct {
	probeType     ProbeType
	maxWindow     time.Duration
	seenMaxWindow time.Duration
}

func (v *triggerASTValidator) isAllowedScalar(name string) bool {
	if commonScalars[name] {
		return true
	}
	if v.probeType != "" {
		return probeAllowedScalars[v.probeType][name]
	}
	for _, m := range probeAllowedScalars {
		if m[name] {
			return true
		}
	}
	return false
}

func (v *triggerASTValidator) isAllowedNumericField(name string) bool {
	if v.probeType != "" {
		return probeNumericFields[v.probeType][name]
	}
	for _, m := range probeNumericFields {
		if m[name] {
			return true
		}
	}
	return false
}

func (v *triggerASTValidator) isAllowedBoolField(name string) bool {
	if v.probeType != "" {
		return probeBoolFields[v.probeType][name]
	}
	for _, m := range probeBoolFields {
		if m[name] {
			return true
		}
	}
	return false
}

func (v *triggerASTValidator) checkDurationArg(fn string, arg ast.Node) error {
	strNode, ok := arg.(*ast.StringNode)
	if !ok {
		return fmt.Errorf("function %s window argument must be a string literal", fn)
	}
	d, err := time.ParseDuration(strNode.Value)
	if err != nil {
		return fmt.Errorf("function %s invalid window duration %q: %w", fn, strNode.Value, err)
	}
	if d <= 0 || d > v.maxWindow {
		return fmt.Errorf("function %s window %s out of range (0, %s]", fn, d, v.maxWindow)
	}
	if d > v.seenMaxWindow {
		v.seenMaxWindow = d
	}
	return nil
}

func extractNumericLiteral(n ast.Node) (float64, bool) {
	switch x := n.(type) {
	case *ast.FloatNode:
		return x.Value, true
	case *ast.IntegerNode:
		return float64(x.Value), true
	case *ast.UnaryNode:
		if x.Operator == "-" {
			if v, ok := extractNumericLiteral(x.Node); ok {
				return -v, true
			}
		}
	}
	return 0, false
}

func (v *triggerASTValidator) check(n ast.Node, depth int) error {
	if depth > MaxTriggerExprDepth {
		return fmt.Errorf("AST depth exceeds maximum %d", MaxTriggerExprDepth)
	}
	switch x := n.(type) {
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.StringNode:
		return nil
	case *ast.IdentifierNode:
		if _, ok := allowedWindowFuncs[x.Value]; ok {
			return nil
		}
		if v.isAllowedScalar(x.Value) {
			return nil
		}
		return fmt.Errorf("identifier %q is not in trigger allowlist for probe type %q", x.Value, v.probeType)
	case *ast.UnaryNode:
		if !allowedUnaryOps[x.Operator] {
			return fmt.Errorf("unary operator %q is not allowed", x.Operator)
		}
		return v.check(x.Node, depth+1)
	case *ast.BinaryNode:
		if !allowedBinaryOps[x.Operator] {
			return fmt.Errorf("binary operator %q is not allowed", x.Operator)
		}
		if err := v.check(x.Left, depth+1); err != nil {
			return err
		}
		return v.check(x.Right, depth+1)
	case *ast.CallNode:
		id, ok := x.Callee.(*ast.IdentifierNode)
		if !ok {
			return fmt.Errorf("indirect or method calls are not allowed")
		}
		arity, ok := allowedWindowFuncs[id.Value]
		if !ok {
			return fmt.Errorf("function %q is not in trigger allowlist", id.Value)
		}
		if len(x.Arguments) != arity {
			return fmt.Errorf("function %s expects %d argument(s), got %d", id.Value, arity, len(x.Arguments))
		}
		switch id.Value {
		case "count", "loss_ratio", "loss_count":
			return v.checkDurationArg(id.Value, x.Arguments[0])
		case "mean", "min", "max":
			fn, ok := x.Arguments[0].(*ast.StringNode)
			if !ok || !v.isAllowedNumericField(fn.Value) {
				return fmt.Errorf("function %s invalid numeric field argument for probe type %q", id.Value, v.probeType)
			}
			return v.checkDurationArg(id.Value, x.Arguments[1])
		case "count_true":
			fn, ok := x.Arguments[0].(*ast.StringNode)
			if !ok || !v.isAllowedBoolField(fn.Value) {
				return fmt.Errorf("function %s invalid bool field argument for probe type %q", id.Value, v.probeType)
			}
			return v.checkDurationArg(id.Value, x.Arguments[1])
		case "quantile":
			fn, ok := x.Arguments[0].(*ast.StringNode)
			if !ok || !v.isAllowedNumericField(fn.Value) {
				return fmt.Errorf("function quantile invalid numeric field argument for probe type %q", v.probeType)
			}
			q, ok := extractNumericLiteral(x.Arguments[1])
			if !ok || q <= 0 || q >= 1 {
				return fmt.Errorf("function quantile q must be a numeric literal in (0, 1)")
			}
			return v.checkDurationArg(id.Value, x.Arguments[2])
		case "rate_exceeding":
			fn, ok := x.Arguments[0].(*ast.StringNode)
			if !ok || !v.isAllowedNumericField(fn.Value) {
				return fmt.Errorf("function rate_exceeding invalid numeric field argument for probe type %q", v.probeType)
			}
			if _, ok := extractNumericLiteral(x.Arguments[1]); !ok {
				return fmt.Errorf("function rate_exceeding threshold must be a numeric literal")
			}
			return v.checkDurationArg(id.Value, x.Arguments[2])
		}
		return nil
	default:
		return fmt.Errorf("disallowed AST node type %T", n)
	}
}
