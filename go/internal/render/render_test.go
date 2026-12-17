package render

import "testing"

func TestUntrusted(t *testing.T) {
	in := "ok \x1b[31mred\x1b[0m \x1b]0;title\x07 \u202ebidi\u200b\ufeff\n\x7f"
	got := Untrusted(in)
	want := `ok red  \u202Ebidi\u200B\uFEFF\u000A\u007F`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
