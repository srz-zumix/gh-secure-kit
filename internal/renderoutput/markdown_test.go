package renderoutput

import (
	"fmt"
	"io"
	"testing"

	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

func TestRenderDetail(t *testing.T) {
	const detail = "Example\n````\n<details>literal</details>\n"
	plain := func(r *render.Renderer, text string) error {
		if r.Markdown || r.IO.IsStdoutTTY() {
			t.Fatal("buffered detail rendering must use non-terminal plain text")
		}
		_, err := io.WriteString(r.IO.Out, text)
		return err
	}
	for _, tt := range []struct {
		format, detail, want string
	}{
		{"", detail, detail},
		{"markdown", detail, "`````\n" + detail + "`````\n"},
		{"md", detail, "`````\n" + detail + "`````\n"},
		{"markdown", "", ""},
	} {
		t.Run(fmt.Sprintf("%s/%t", tt.format, tt.detail != ""), func(t *testing.T) {
			r := render.NewStringRenderer(nil)
			r.Renderer.Markdown = tt.format != ""
			if err := RenderDetail(&r.Renderer, tt.detail, plain); err != nil {
				t.Fatal(err)
			}
			if got := r.Stdout.String(); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
