// Package output is the sole package in internal/cli permitted to reference
// os.Stdout, os.Stderr, and os.Stdin (enforced by internal/lint/importgraph_test.go).
// All untrusted strings are sanitized through internal/render before printing.
package output

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/jacobcase/routesight/go/internal/render"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Streams bundles sanitized stdout/stderr/stdin writers and output format selection.
type Streams struct {
	In    io.Reader
	Out   io.Writer
	Err   io.Writer
	JSON  bool
	Quiet bool
}

// Std returns Streams bound to os.Stdin, os.Stdout, and os.Stderr.
func Std(jsonOut bool) *Streams {
	return &Streams{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, JSON: jsonOut}
}

// Println writes a sanitized line to stdout.
func (s *Streams) Println(a ...any) {
	parts := make([]any, len(a))
	for i, v := range a {
		if str, ok := v.(string); ok {
			parts[i] = render.Untrusted(str)
		} else {
			parts[i] = v
		}
	}
	_, _ = fmt.Fprintln(s.Out, parts...)
}

// Printf writes a formatted string to stdout, sanitizing all string arguments.
func (s *Streams) Printf(format string, a ...any) {
	_, _ = fmt.Fprintf(s.Out, format, sanitizeArgs(a)...)
}

// Errf writes a formatted string to stderr, sanitizing all string arguments.
func (s *Streams) Errf(format string, a ...any) {
	_, _ = fmt.Fprintf(s.Err, format, sanitizeArgs(a)...)
}

// Bannerf writes a status banner to stderr unless Quiet or JSON output is active.
func (s *Streams) Bannerf(format string, a ...any) {
	if s.Quiet || s.JSON {
		return
	}
	s.Errf(format, a...)
}

// Confirm prompts on stderr and reads a single line from s.In, returning true
// iff the trimmed response equals expected (or "y"/"yes" when expected == "y").
func (s *Streams) Confirm(prompt, expected string) bool {
	if s.In == nil {
		return false
	}
	s.Errf("%s", prompt)
	sc := bufio.NewScanner(s.In)
	if !sc.Scan() {
		return false
	}
	ans := strings.TrimSpace(sc.Text())
	if expected == "y" {
		return strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")
	}
	return ans == expected
}

func sanitizeArgs(a []any) []any {
	parts := make([]any, len(a))
	for i, v := range a {
		switch x := v.(type) {
		case string:
			parts[i] = render.Untrusted(x)
		case error:
			parts[i] = render.Untrusted(x.Error())
		default:
			parts[i] = v
		}
	}
	return parts
}

// WriteRaw writes raw bytes (e.g. YAML export) to stdout.
func (s *Streams) WriteRaw(b []byte) {
	_, _ = s.Out.Write(b)
}

// WriteSanitizedLines writes raw text lines to stdout after passing every line
// through render.Untrusted (preventing terminal escape / bidi injection).
func (s *Streams) WriteSanitizedLines(raw []byte) {
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		_, _ = fmt.Fprintln(s.Out, render.Untrusted(sc.Text()))
	}
}

// WriteJSON emits v as a single-line newline-terminated JSON document (NDJSON).
// Protobuf messages use canonical protojson (snake_case field names, populated defaults).
func (s *Streams) WriteJSON(v any) error {
	if pm, ok := v.(proto.Message); ok {
		b, err := protojson.MarshalOptions{
			EmitUnpopulated: true,
			UseProtoNames:   true,
			Multiline:       false,
		}.Marshal(pm)
		if err != nil {
			return err
		}
		_, err = s.Out.Write(append(b, '\n'))
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.Out.Write(append(b, '\n'))
	return err
}

// Table renders an aligned, sanitized text table to stdout.
func (s *Streams) Table(headers []string, rows [][]string) {
	tw := tabwriter.NewWriter(s.Out, 0, 2, 2, ' ', 0)
	for i, h := range headers {
		if i > 0 {
			_, _ = fmt.Fprint(tw, "\t")
		}
		_, _ = fmt.Fprint(tw, render.Untrusted(h))
	}
	_, _ = fmt.Fprintln(tw)
	for _, row := range rows {
		for i, col := range row {
			if i > 0 {
				_, _ = fmt.Fprint(tw, "\t")
			}
			_, _ = fmt.Fprint(tw, render.Untrusted(col))
		}
		_, _ = fmt.Fprintln(tw)
	}
	_ = tw.Flush()
}
