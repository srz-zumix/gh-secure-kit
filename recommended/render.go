package recommended

import (
	"fmt"
	"strings"

	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

// detailWrapWidth is the maximum width of a line in the Detail table column.
const detailWrapWidth = 60

// wrapText breaks s at word boundaries into lines of at most width characters.
// A single word longer than width is kept on its own line.
func wrapText(s string, width int) string {
	var lines []string
	var line strings.Builder
	for _, word := range strings.Fields(s) {
		if line.Len() > 0 && line.Len()+1+len(word) > width {
			lines = append(lines, line.String())
			line.Reset()
		}
		if line.Len() > 0 {
			line.WriteByte(' ')
		}
		line.WriteString(word)
	}
	if line.Len() > 0 {
		lines = append(lines, line.String())
	}
	return strings.Join(lines, "\n")
}

// resultJSON is the JSON-friendly representation of a Result, omitting the
// Rule's non-serializable Check/Apply function fields.
type resultJSON struct {
	Rule        string   `json:"rule"`
	GHQRID      string   `json:"ghqr_id,omitempty"`
	Severity    Severity `json:"severity"`
	Scope       Scope    `json:"scope"`
	Category    string   `json:"category"`
	Fixable     bool     `json:"fixable"`
	Title       string   `json:"title"`
	Target      string   `json:"target"`
	Status      Status   `json:"status"`
	Detail      string   `json:"detail"`
	SettingsURL string   `json:"settings_url,omitempty"`
}

func newResultJSON(res Result) resultJSON {
	return resultJSON{
		Rule:        res.Rule.ID,
		GHQRID:      res.Rule.GHQRID,
		Severity:    res.Rule.Severity,
		Scope:       res.Rule.Scope,
		Category:    res.Rule.Category,
		Fixable:     res.Rule.Fixable,
		Title:       res.Rule.Title,
		Target:      res.Target,
		Status:      res.Status,
		Detail:      res.Detail,
		SettingsURL: res.SettingsURL,
	}
}

// RenderResults renders the results of evaluating rules against a target as a
// table or Markdown table, or as structured data when an exporter is configured.
func RenderResults(options render.RendererOptions, results []Result) error {
	r := render.NewRenderer(options)
	if r.HasExporter() {
		data := make([]resultJSON, 0, len(results))
		for _, res := range results {
			data = append(data, newResultJSON(res))
		}
		return r.RenderExportedData(data)
	}
	if len(results) == 0 {
		r.WriteLine("No rules evaluated.")
		return nil
	}
	headers := []string{"Rule", "Severity", "Scope", "Target", "Status", "Fixable", "Title", "Detail", "Settings URL"}
	table := r.NewTableWriter(headers)
	for _, res := range results {
		detail := res.Detail
		if !r.Markdown {
			detail = wrapText(detail, detailWrapWidth)
		}
		table.Append([]string{
			res.Rule.ID,
			string(res.Rule.Severity),
			string(res.Rule.Scope),
			res.Target,
			string(res.Status),
			fmt.Sprintf("%t", res.Rule.Fixable),
			res.Rule.Title,
			detail,
			res.SettingsURL,
		})
	}
	return table.Render()
}

// ruleJSON is the JSON-friendly representation of a Rule, omitting its
// non-serializable Check/Apply function fields.
type ruleJSON struct {
	Rule     string   `json:"rule"`
	GHQRID   string   `json:"ghqr_id,omitempty"`
	Scope    Scope    `json:"scope"`
	Category string   `json:"category"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Fixable  bool     `json:"fixable"`
}

func newRuleJSON(rule Rule) ruleJSON {
	return ruleJSON{
		Rule:     rule.ID,
		GHQRID:   rule.GHQRID,
		Scope:    rule.Scope,
		Category: rule.Category,
		Severity: rule.Severity,
		Title:    rule.Title,
		Fixable:  rule.Fixable,
	}
}

// RenderRules renders the rule catalog as a table or Markdown table, or as
// structured data when an exporter is configured.
func RenderRules(options render.RendererOptions, rules []Rule) error {
	r := render.NewRenderer(options)
	if r.HasExporter() {
		data := make([]ruleJSON, 0, len(rules))
		for _, rule := range rules {
			data = append(data, newRuleJSON(rule))
		}
		return r.RenderExportedData(data)
	}
	if len(rules) == 0 {
		r.WriteLine("No rules found.")
		return nil
	}
	headers := []string{"Rule", "GHQR ID", "Severity", "Scope", "Category", "Fixable", "Title"}
	table := r.NewTableWriter(headers)
	for _, rule := range rules {
		table.Append([]string{
			rule.ID,
			rule.GHQRID,
			string(rule.Severity),
			string(rule.Scope),
			rule.Category,
			fmt.Sprintf("%t", rule.Fixable),
			rule.Title,
		})
	}
	return table.Render()
}

// applyResultJSON is the JSON-friendly representation of an ApplyResult.
type applyResultJSON struct {
	resultJSON
	Applied bool   `json:"applied"`
	DryRun  bool   `json:"dry_run"`
	Error   string `json:"error,omitempty"`
}

// RenderApplyResults renders the results of applying fixes as a table, or as
// structured data when an exporter is configured. Only the rules a fix was (or
// would be) applied to are reported, along with any fix that failed.
func RenderApplyResults(options render.RendererOptions, results []ApplyResult, dryRun bool) error {
	r := render.NewRenderer(options)
	filtered := make([]ApplyResult, 0, len(results))
	for _, res := range results {
		if res.Applied || res.Error != nil {
			filtered = append(filtered, res)
		}
	}
	results = filtered
	if r.HasExporter() {
		data := make([]applyResultJSON, 0, len(results))
		for _, res := range results {
			entry := applyResultJSON{resultJSON: newResultJSON(res.Result), Applied: res.Applied, DryRun: res.DryRun}
			if res.Error != nil {
				entry.Error = res.Error.Error()
			}
			data = append(data, entry)
		}
		return r.RenderExportedData(data)
	}
	if len(results) == 0 {
		if dryRun {
			r.WriteLine("No fixes would be applied.")
			return nil
		}
		r.WriteLine("No fixes applied.")
		return nil
	}
	headers := []string{"Rule", "Severity", "Target", "Status", "Applied", "Title", "Detail", "Settings URL"}
	table := r.NewTableWriter(headers)
	for _, res := range results {
		applied := ""
		if res.Status == StatusFail && res.Rule.Fixable {
			if res.Error != nil {
				applied = "error: " + res.Error.Error()
			} else if res.Applied && res.DryRun {
				applied = "would apply"
			} else if res.Applied {
				applied = "true"
			} else {
				applied = "false"
			}
		}
		detail := res.Detail
		if !r.Markdown {
			detail = wrapText(detail, detailWrapWidth)
		}
		table.Append([]string{
			res.Rule.ID,
			string(res.Rule.Severity),
			res.Target,
			string(res.Status),
			applied,
			res.Rule.Title,
			detail,
			res.SettingsURL,
		})
	}
	return table.Render()
}
