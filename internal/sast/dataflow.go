package sast

import "strings"

// guardedBlockRejects reports whether an if guard's body exits the current
// handler/function when its condition matches. It is intentionally limited to
// simple braces or one-line throw/return statements.
func guardedBlockRejects(text string, afterCondition int, keywords ...string) bool {
	for afterCondition < len(text) && (text[afterCondition] == ' ' || text[afterCondition] == '\t' || text[afterCondition] == '\r') {
		afterCondition++
	}
	body := ""
	if afterCondition < len(text) && text[afterCondition] == '{' {
		close := matchClose(text, afterCondition, '{', '}')
		if close < 0 {
			return false
		}
		body = text[afterCondition+1 : close]
	} else {
		end := strings.IndexByte(text[afterCondition:], '\n')
		if end < 0 {
			body = text[afterCondition:]
		} else {
			body = text[afterCondition : afterCondition+end]
		}
	}
	for _, line := range strings.Split(body, "\n") {
		stmt := strings.TrimSpace(line)
		if stmt == "" || strings.HasPrefix(stmt, "//") || strings.HasPrefix(stmt, "/*") || strings.HasPrefix(stmt, "*") {
			continue
		}
		for _, keyword := range keywords {
			if strings.HasPrefix(stmt, keyword) && (len(stmt) == len(keyword) || !isIdentByte(stmt[len(keyword)])) {
				return true
			}
		}
		return false
	}
	return false
}

// splitCallArgs separates a call's arguments while respecting nested
// expressions and quoted strings.
func splitCallArgs(s string) []string {
	var out []string
	for strings.TrimSpace(s) != "" {
		arg, rest := splitTopComma(s)
		out = append(out, strings.TrimSpace(arg))
		if rest == "" || rest == s {
			break
		}
		s = rest
	}
	return out
}
