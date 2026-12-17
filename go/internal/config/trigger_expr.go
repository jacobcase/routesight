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
// condition expressions (docs/design.md §Cross-probe triggers,
// docs/security-spec.md §Trigger expression sandbox).
type TriggerEnv struct {
	LossRate            func(window string) float64 `expr:"loss_rate"`
	AvgRTT              func(window string) float64 `expr:"avg_rtt"`
	P95RTT              func(window string) float64 `expr:"p95_rtt"`
	P99RTT              func(window string) float64 `expr:"p99_rtt"`
	MaxRTT              func(window string) float64 `expr:"max_rtt"`
	MinRTT              func(window string) float64 `expr:"min_rtt"`
	JitterP95           func(window string) float64 `expr:"jitter_p95"`
	ConsecutiveFailures func() int                  `expr:"consecutive_failures"`
	SampleCount         func(window string) int     `expr:"sample_count"`
}

var allowedWindowFuncs = map[string]int{
	"loss_rate":            1,
	"avg_rtt":              1,
	"p95_rtt":              1,
	"p99_rtt":              1,
	"max_rtt":              1,
	"min_rtt":              1,
	"jitter_p95":           1,
	"sample_count":         1,
	"consecutive_failures": 0,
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
	Program   *vm.Program
	MaxWindow time.Duration
}

// CompileTriggerExpr validates and compiles a trigger condition using a closed
// AST allowlist, with all builtins and optimizer passes disabled.
func CompileTriggerExpr(src string, maxWindow time.Duration) (*CompiledTrigger, error) {
	if len(src) == 0 || len(src) > MaxTriggerExprBytes {
		return nil, fmt.Errorf("trigger condition length %d out of range [1, %d]", len(src), MaxTriggerExprBytes)
	}
	if maxWindow <= 0 {
		maxWindow = DefaultLimits().MaxTriggerWindow.Duration
	}

	v := &triggerASTValidator{maxWindow: maxWindow}
	prog, err := expr.Compile(
		src,
		expr.Env(TriggerEnv{}),
		expr.AsBool(),
		expr.DisableAllBuiltins(),
		expr.Optimize(false),
		expr.MaxNodes(256),
		expr.Patch(v),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid trigger condition %q: %w", src, err)
	}
	if v.err != nil {
		return nil, fmt.Errorf("trigger condition rejected by AST allowlist: %w", v.err)
	}
	return &CompiledTrigger{
		Source:    src,
		Program:   prog,
		MaxWindow: v.seenMaxWindow,
	}, nil
}

type triggerASTValidator struct {
	maxWindow     time.Duration
	seenMaxWindow time.Duration
	err           error
}

func (v *triggerASTValidator) Visit(node *ast.Node) {
	if v.err != nil || node == nil || *node == nil {
		return
	}
	// Perform a full depth-bounded allowlist walk once at the root.
	v.err = v.check(*node, 0)
}

func (v *triggerASTValidator) check(n ast.Node, depth int) error {
	if depth > MaxTriggerExprDepth {
		return fmt.Errorf("AST depth exceeds maximum %d", MaxTriggerExprDepth)
	}
	switch x := n.(type) {
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.StringNode:
		return nil
	case *ast.IdentifierNode:
		if _, ok := allowedWindowFuncs[x.Value]; !ok {
			return fmt.Errorf("identifier %q is not in trigger allowlist", x.Value)
		}
		return nil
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
		if arity == 1 {
			strNode, ok := x.Arguments[0].(*ast.StringNode)
			if !ok {
				return fmt.Errorf("function %s window argument must be a string literal", id.Value)
			}
			d, err := time.ParseDuration(strNode.Value)
			if err != nil {
				return fmt.Errorf("function %s invalid window duration %q: %w", id.Value, strNode.Value, err)
			}
			if d <= 0 || d > v.maxWindow {
				return fmt.Errorf("function %s window %s out of range (0, %s]", id.Value, d, v.maxWindow)
			}
			if d > v.seenMaxWindow {
				v.seenMaxWindow = d
			}
		}
		return nil
	default:
		return fmt.Errorf("disallowed AST node type %T", n)
	}
}
