// Package render sanitizes untrusted operator-supplied and agent-reported
// strings before terminal display (docs/security-spec.md §Operator-supplied strings).
package render

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Untrusted escapes C0/C1 control characters, DEL, BOM, zero-width, and bidi
// override runes, and strips ANSI CSI and OSC escape sequences.
func Untrusted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == 0x1b && i+1 < len(s) {
			switch s[i+1] {
			case '[': // ECMA-48 CSI: ESC [ (0x20..0x3F)* (0x40..0x7E)
				j := i + 2
				for j < len(s) && s[j] >= 0x20 && s[j] <= 0x3f {
					j++
				}
				if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
					i = j + 1
					continue
				}
			case ']': // OSC: ESC ] ... BEL or ST (ESC \), bounded to single line
				j := i + 2
				terminated := false
				for j < len(s) && s[j] != '\n' && s[j] != '\r' {
					if s[j] == 0x07 {
						j++
						terminated = true
						break
					}
					if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
						j += 2
						terminated = true
						break
					}
					j++
				}
				if terminated {
					i = j
					continue
				}
			}
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		if isUnsafeRune(r) {
			fmt.Fprintf(&b, "\\u%04X", r)
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func isUnsafeRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch {
	case r == 0x061c: // Arabic letter mark (bidi)
		return true
	case r == 0xfeff: // BOM
		return true
	case r >= 0x200b && r <= 0x200f: // zero-width & LRM/RLM
		return true
	case r == 0x2060: // word joiner
		return true
	case r >= 0x202a && r <= 0x202e: // bidi embeddings/overrides
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	}
	return false
}
