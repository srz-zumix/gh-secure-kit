package renderoutput

import (
	"bytes"
	"io"
	"strings"

	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// Writer adapts a non-terminal destination to the renderer's output interface.
type Writer struct{ io.Writer }

func (Writer) Fd() uintptr { return ^uintptr(0) }

// RenderDetail wraps plain-text detail in a Markdown fence without changing JSON or text output.
func RenderDetail[T any](r *render.Renderer, data T, plain func(*render.Renderer, T) error) error {
	if !r.Markdown || r.HasExporter() {
		return plain(r, data)
	}

	var output bytes.Buffer
	raw := render.NewRenderer(render.RendererOptions{})
	raw.IO.Out = Writer{&output}
	raw.IO.SetStdoutTTY(false)
	raw.IO.SetColorEnabled(false)
	if err := plain(raw, data); err != nil {
		return err
	}
	if output.Len() == 0 {
		return nil
	}

	content := output.String()
	length, run := 3, 0
	for _, char := range content {
		if char == '`' {
			run++
			length = max(length, run+1)
		} else {
			run = 0
		}
	}
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	fence := strings.Repeat("`", length)
	block := fence + "\n" + content + fence + "\n"
	n, err := io.WriteString(r.IO.Out, block)
	if err == nil && n != len(block) {
		return io.ErrShortWrite
	}
	return err
}
