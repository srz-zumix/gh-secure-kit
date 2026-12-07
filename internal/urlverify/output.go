package urlverify

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// RenderResults writes table, JSON array, or JSON Lines output.
func RenderResults(writer io.Writer, format string, results []Result) error {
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
	case "table":
		return renderTable(writer, results)
	default:
		return fmt.Errorf("unsupported output format")
	}
}

func renderTable(writer io.Writer, results []Result) error {
	table := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "INPUT\tLOCATION\tREPOSITORY\tFILE\tLINE\tPATTERN\tFINGERPRINT\tDETECTION\tVERIFICATION\tALERT VALIDITY\tDETAIL"); err != nil {
		return fmt.Errorf("failed to write table results")
	}
	for _, result := range results {
		fields := []string{
			fmt.Sprintf("%d", result.InputIndex),
			formatLocationIndex(result.LocationIndex),
			result.Repository,
			result.Path,
			result.MatchedLines,
			result.PatternID,
			result.Fingerprint,
			result.DetectionStatus,
			result.VerificationStatus,
			result.AlertValidity,
			result.Detail,
		}
		for i := range fields {
			fields[i] = strings.ReplaceAll(fields[i], "\t", `\t`)
			fields[i] = strings.ReplaceAll(fields[i], "\n", `\n`)
			fields[i] = strings.ReplaceAll(fields[i], "\r", `\r`)
		}
		if _, err := fmt.Fprintln(table, strings.Join(fields, "\t")); err != nil {
			return fmt.Errorf("failed to write table results")
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("failed to write table results")
	}
	return nil
}

func formatLocationIndex(index int) string {
	if index == 0 {
		return ""
	}
	return fmt.Sprintf("%d", index)
}
