package server

import (
	"strings"
)

// ---------------------------------------------------------------------------
// Deterministic LCS line diff.

// lineDiff returns the line diff of a → b as [{op, text}] using a
// deterministic LCS: in ties the common subsequence is chosen earliest-first.
func lineDiff(a, b string) []diffOp {
	la := splitLines(a)
	lb := splitLines(b)
	n, m := len(la), len(lb)

	// dp[i][j] = LCS length of la[i:], lb[j:].
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if la[i] == lb[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var out []diffOp
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case la[i] == lb[j]:
			out = append(out, diffOp{Op: "=", Text: la[i]})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			out = append(out, diffOp{Op: "-", Text: la[i]})
			i++
		default:
			out = append(out, diffOp{Op: "+", Text: lb[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, diffOp{Op: "-", Text: la[i]})
	}
	for ; j < m; j++ {
		out = append(out, diffOp{Op: "+", Text: lb[j]})
	}
	return out
}

// splitLines splits text into lines, stripping a single trailing newline.
func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return []string{""}
	}
	return strings.Split(s, "\n")
}
