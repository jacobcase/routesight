package cp

import (
	"fmt"
	"strings"
)

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDelete
	diffInsert
)

type diffOp struct {
	kind diffOpKind
	line string
}

// unifiedDiff computes a standard LCS unified diff with 3 lines of context
// (fixing the order-insensitive bag diff in simpleLineDiff).
func unifiedDiff(oldName, newName, oldStr, newStr string) string {
	if oldStr == newStr {
		return ""
	}
	oldLines := splitLines(oldStr)
	newLines := splitLines(newStr)

	ops := computeLCSDiff(oldLines, newLines)
	if len(ops) == 0 {
		return ""
	}

	const ctxLines = 3
	type hunkRange struct {
		start, end int // indices into ops
	}
	var hunks []hunkRange
	i := 0
	for i < len(ops) {
		if ops[i].kind == diffEqual {
			i++
			continue
		}
		start := i - ctxLines
		if start < 0 {
			start = 0
		}
		end := i
		for end < len(ops) {
			if ops[end].kind != diffEqual {
				end++
				continue
			}
			// Peek ahead: if another edit is within 2*ctxLines, merge hunks.
			eqRun := 0
			for end+eqRun < len(ops) && ops[end+eqRun].kind == diffEqual {
				eqRun++
			}
			if end+eqRun < len(ops) && eqRun <= 2*ctxLines {
				end += eqRun
				continue
			}
			trail := ctxLines
			if trail > eqRun {
				trail = eqRun
			}
			end += trail
			break
		}
		if len(hunks) > 0 && start <= hunks[len(hunks)-1].end {
			hunks[len(hunks)-1].end = end
		} else {
			hunks = append(hunks, hunkRange{start: start, end: end})
		}
		i = end
	}

	if len(hunks) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "--- %s\n+++ %s\n", oldName, newName)

	// Precompute 1-based line numbers at each op index.
	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	oLine, nLine := 1, 1
	for idx, op := range ops {
		oldPos[idx] = oLine
		newPos[idx] = nLine
		switch op.kind {
		case diffEqual:
			oLine++
			nLine++
		case diffDelete:
			oLine++
		case diffInsert:
			nLine++
		}
	}
	oldPos[len(ops)] = oLine
	newPos[len(ops)] = nLine

	for _, h := range hunks {
		var oCount, nCount int
		for idx := h.start; idx < h.end; idx++ {
			switch ops[idx].kind {
			case diffEqual:
				oCount++
				nCount++
			case diffDelete:
				oCount++
			case diffInsert:
				nCount++
			}
		}
		oStart := oldPos[h.start]
		nStart := newPos[h.start]
		if oCount == 0 && oStart > 0 {
			oStart--
		}
		if nCount == 0 && nStart > 0 {
			nStart--
		}
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", oStart, oCount, nStart, nCount)
		for idx := h.start; idx < h.end; idx++ {
			op := ops[idx]
			switch op.kind {
			case diffEqual:
				b.WriteByte(' ')
				b.WriteString(op.line)
				b.WriteByte('\n')
			case diffDelete:
				b.WriteByte('-')
				b.WriteString(op.line)
				b.WriteByte('\n')
			case diffInsert:
				b.WriteByte('+')
				b.WriteString(op.line)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// computeLCSDiff computes an exact LCS diff for reasonable file sizes and falls
// back to a common-prefix/suffix linear diff for giant inputs (> 4000 lines)
// so memory stays strictly bounded.
func computeLCSDiff(a, b []string) []diffOp {
	// Trim common prefix and suffix first to keep DP matrix minimal.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]

	var ops []diffOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}

	if len(midA)*len(midB) > 4_000_000 {
		// Bounded fallback for massive diffs.
		for _, l := range midA {
			ops = append(ops, diffOp{kind: diffDelete, line: l})
		}
		for _, l := range midB {
			ops = append(ops, diffOp{kind: diffInsert, line: l})
		}
	} else if len(midA) > 0 || len(midB) > 0 {
		m, n := len(midA), len(midB)
		dp := make([][]int, m+1)
		for i := range dp {
			dp[i] = make([]int, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if midA[i] == midB[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m && j < n {
			if midA[i] == midB[j] {
				ops = append(ops, diffOp{kind: diffEqual, line: midA[i]})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				ops = append(ops, diffOp{kind: diffDelete, line: midA[i]})
				i++
			} else {
				ops = append(ops, diffOp{kind: diffInsert, line: midB[j]})
				j++
			}
		}
		for ; i < m; i++ {
			ops = append(ops, diffOp{kind: diffDelete, line: midA[i]})
		}
		for ; j < n; j++ {
			ops = append(ops, diffOp{kind: diffInsert, line: midB[j]})
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}
	return ops
}
