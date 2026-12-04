package report

import (
	"bytes"
	"encoding/csv"
	"strconv"
	"strings"
)

// csvSafe neutralizes spreadsheet formula injection. Evidence and server names
// can come from attacker-controlled tool descriptions, source lines or URLs.
// A leading single quote reduces formula interpretation in common spreadsheet
// apps when a field starts with an ASCII or full-width formula trigger, tab,
// CR/LF or NUL. Spreadsheet applications differ in how they handle escaped
// cells, so CSV should still be treated as untrusted input when reopened.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n', '\x00':
		return "'" + s
	}
	if strings.HasPrefix(s, "＝") || strings.HasPrefix(s, "＋") || strings.HasPrefix(s, "－") || strings.HasPrefix(s, "＠") {
		return "'" + s
	}
	return s
}

// RenderCSV writes one row per finding for GRC/audit teams to open in a
// spreadsheet.
func RenderCSV(r *Report) ([]byte, error) {
	buf := &bytes.Buffer{}
	w := csv.NewWriter(buf)
	_ = w.Write([]string{"server", "grade", "score", "rule", "severity", "owasp", "location", "evidence", "advice"})
	for _, res := range r.Results {
		for _, fnd := range res.Findings {
			_ = w.Write([]string{
				csvSafe(res.Server.Name), csvSafe(res.Grade), strconv.Itoa(res.Score),
				csvSafe(fnd.RuleID), csvSafe(string(fnd.Severity)), csvSafe(fnd.OWASP), csvSafe(fnd.Location),
				csvSafe(fnd.Evidence), csvSafe(fnd.Advice),
			})
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
