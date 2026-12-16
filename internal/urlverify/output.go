package urlverify

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
	"github.com/srz-zumix/gh-secure-kit/internal/renderoutput"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// OutputFormatHelp lists the accepted result formats for CLI usage and errors.
const OutputFormatHelp = "table, json, jsonl, markdown, or md"

func isOutputFormat(format string) bool {
	switch format {
	case "table", "json", "jsonl", render.FormatMarkdown, render.FormatMarkdownShort:
		return true
	default:
		return false
	}
}

// RenderResults writes plain-text table, Markdown table, JSON array, or JSON Lines output.
func RenderResults(writer io.Writer, format string, results []Result) error {
	return RenderResultsWithFingerprint(writer, format, results, FingerprintNone, "")
}

// RenderResultsWithFingerprint renders results using the configured fingerprint presentation.
func RenderResultsWithFingerprint(writer io.Writer, format string, results []Result, method, keyID string) error {
	if results == nil {
		results = []Result{}
	}
	switch format {
	case "json":
		encoder := json.NewEncoder(writer)
		encoder.SetEscapeHTML(true)
		if err := encoder.Encode(results); err != nil {
			return fmt.Errorf("failed to write JSON results")
		}
		return nil
	case "jsonl":
		encoder := json.NewEncoder(writer)
		encoder.SetEscapeHTML(true)
		for _, result := range results {
			if err := encoder.Encode(result); err != nil {
				return fmt.Errorf("failed to write JSONL results")
			}
		}
		return nil
	case "table", render.FormatMarkdown, render.FormatMarkdownShort:
		return renderTable(writer, format, results, method, keyID)
	default:
		return fmt.Errorf("unsupported output format")
	}
}

func renderTable(writer io.Writer, format string, results []Result, method, keyID string) error {
	headers := []string{"INPUT", "LOCATION", "REPOSITORY", "FILE", "LINE", "PATTERN"}
	if method != FingerprintNone {
		headers = append(headers, "FINGERPRINT")
	}
	headers = append(headers, "PATTERN MODE", "REPOSITORY STATUS", "REPOSITORY HTTP", "RESOURCE STATUS", "RESOURCE STAGE", "HTTP STATUS", "STRUCTURED STATUS")
	showContentFormat := slices.ContainsFunc(results, func(result Result) bool { return result.ContentFormat != "" })
	if showContentFormat {
		headers = append(headers, "CONTENT FORMAT")
	}
	headers = append(headers, "DETECTION", "VERIFICATION", "ALERT VALIDITY", "DETAIL")
	showVerification := slices.ContainsFunc(results, func(result Result) bool { return len(result.Verification) > 0 })
	if showVerification {
		headers = append(headers, "AUTHENTICATION")
	}
	var appendRow func([]string) error
	var flush func() error
	r := render.NewRenderer(render.RendererOptions{Format: format})
	if r.Markdown {
		r.IO.Out = renderoutput.Writer{Writer: writer}
		table := r.NewTableWriter(headers)
		appendRow = func(fields []string) error {
			table.Append(fields)
			return nil
		}
		flush = table.Render
	} else {
		table := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
		escape := strings.NewReplacer("\t", `\t`, "\n", `\n`, "\r", `\r`)
		appendRow = func(fields []string) error {
			for i, field := range fields {
				fields[i] = escape.Replace(field)
			}
			_, err := fmt.Fprintln(table, strings.Join(fields, "\t"))
			return err
		}
		flush = table.Flush
		if _, err := fmt.Fprintln(table, strings.Join(headers, "\t")); err != nil {
			return fmt.Errorf("failed to write table results")
		}
	}
	for _, result := range results {
		fields := []string{
			fmt.Sprintf("%d", result.InputIndex),
			formatLocationIndex(result.LocationIndex),
			result.Repository,
			result.Path,
			result.MatchedLines,
			result.PatternID,
		}
		if method != FingerprintNone {
			fields = append(fields, shortFingerprint(result.Fingerprint))
		}
		fields = append(fields, result.PatternMode, result.RepositoryStatus, formatHTTPStatus(result.RepositoryHTTPStatus), result.ResourceStatus, result.ResourceStage, formatHTTPStatus(result.HTTPStatus), result.StructuredStatus)
		if showContentFormat {
			fields = append(fields, result.ContentFormat)
		}
		fields = append(fields, result.DetectionStatus, result.VerificationStatus, result.AlertValidity, result.Detail)
		if showVerification {
			fields = append(fields, localscan.FormatVerification(result.Verification))
		}
		if err := appendRow(fields); err != nil {
			return fmt.Errorf("failed to write table results")
		}
	}
	if err := flush(); err != nil {
		return fmt.Errorf("failed to write table results")
	}
	if method == FingerprintHMACSHA256 && keyID != "" {
		if r.Markdown {
			keyID = render.EscapeMarkdownText(keyID)
		}
		if _, err := fmt.Fprintf(writer, "Fingerprint key ID: %s\n", keyID); err != nil {
			return fmt.Errorf("failed to write table results")
		}
	}
	return nil
}

func shortFingerprint(fingerprint string) string {
	if len(fingerprint) > 12 {
		return fingerprint[:12]
	}
	return fingerprint
}

func formatLocationIndex(index int) string {
	if index == 0 {
		return ""
	}
	return fmt.Sprintf("%d", index)
}

func formatHTTPStatus(status int) string {
	if status == 0 {
		return ""
	}
	return fmt.Sprintf("%d", status)
}
