package kova

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoadFindings reads a JSONL findings file (ignoring malformed lines).
func LoadFindings(jsonlPath string) ([]Finding, error) {
	fh, err := os.Open(jsonlPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer fh.Close()

	var out []Finding
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var f Finding
		if err := json.Unmarshal([]byte(line), &f); err == nil && f.Rule != "" {
			out = append(out, f)
		}
	}
	return out, sc.Err()
}

// BuildSARIF builds a SARIF 2.1.0 document from Kova findings.
func BuildSARIF(findings []Finding) map[string]any {
	seenRules := make(map[string]bool)
	ruleList := make([]map[string]any, 0)
	results := make([]map[string]any, 0, len(findings))

	for _, f := range findings {
		if !seenRules[f.Rule] {
			seenRules[f.Rule] = true
			ruleMeta, ok := Rules[f.Rule]
			title := f.Rule
			summary := f.Message
			if ok {
				title = ruleMeta.Title
				summary = ruleMeta.Summary
			}
			props := map[string]any{
				"security-severity": sarifScore(f.Severity),
			}
			if f.CWE != "" {
				props["tags"] = []string{"security", "external/cwe/" + strings.ToLower(f.CWE)}
			}
			ruleList = append(ruleList, map[string]any{
				"id":               f.Rule,
				"name":             title,
				"shortDescription": map[string]any{"text": title},
				"fullDescription":  map[string]any{"text": summary},
				"properties":       props,
			})
		}

		uri := f.Location.Relative
		if uri == "" {
			uri = DisplayPath(f.Location.File)
		}
		line := f.Location.Line
		if line < 1 {
			line = 1
		}
		msg := fmt.Sprintf("%s (%s): %s '%s' reached %s", f.Message, f.Kind, f.Source.Origin, f.Source.Name, f.Sink)
		if f.Blocked {
			msg += " [blocked]"
		}
		results = append(results, map[string]any{
			"ruleId":  f.Rule,
			"level":   sarifLevel(f.Severity),
			"message": map[string]any{"text": msg},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": uri},
						"region":           map[string]any{"startLine": line},
					},
				},
			},
			"properties": map[string]any{
				"kind":       f.Kind,
				"severity":   f.Severity,
				"confidence": f.Confidence,
				"blocked":    f.Blocked,
				"sink":       f.Sink,
				"service":    f.Service,
				"language":   f.Language,
			},
		})
	}

	sort.Slice(ruleList, func(i, j int) bool {
		return ruleList[i]["id"].(string) < ruleList[j]["id"].(string)
	})

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "kova",
						"version":        AgentVersion,
						"informationUri": "https://github.com/javixeneize/kova",
						"rules":          ruleList,
					},
				},
				"results": results,
			},
		},
	}
}

// MarshalSARIF returns indented SARIF 2.1.0 JSON for findings.
func MarshalSARIF(findings []Finding) ([]byte, error) {
	return json.MarshalIndent(BuildSARIF(findings), "", "  ")
}

// WriteSARIF writes a SARIF 2.1.0 JSON file atomically.
func WriteSARIF(findings []Finding, outPath string) error {
	data, err := MarshalSARIF(findings)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(outPath, data, 0o644)
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func sarifScore(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "9.5"
	case "high":
		return "7.5"
	case "medium":
		return "5.0"
	default:
		return "2.5"
	}
}
