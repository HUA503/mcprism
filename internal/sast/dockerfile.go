package sast

import (
	"regexp"
	"strconv"
	"strings"
)

var dockerEnvAssignmentRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.-]*)=(?:"([^"]*)"|'([^']*)'|([^\s]+))`)

type dockerSecretVariable struct {
	name     string
	value    string
	hasValue bool
}

type dockerStageUser struct {
	alias    string
	user     string
	userLine srcLine
}

func analyzeDockerfile(path string) []Issue {
	lines, _ := readLines(path)
	lines = dockerLogicalLines(lines)
	var issues []Issue
	stageAliases := make(map[string]bool)
	stageUsers := make(map[string]dockerStageUser)
	var stages []dockerStageUser
	for _, line := range lines {
		instruction, body, ok := dockerInstruction(line.text)
		if !ok {
			continue
		}
		if instruction == "FROM" {
			image, alias, valid := dockerFromImage(body)
			if valid {
				if !dockerBaseImageIsLocalStage(image, stageAliases) && !strings.Contains(image, "$") &&
					!strings.EqualFold(image, "scratch") && !strings.Contains(image, "@") {
					issues = append(issues, Issue{
						RuleID: "MCP809", Title: "Container base image is not pinned by digest", Severity: SeverityMedium,
						File: path, Line: line.num, Code: trimCode(line.text),
						Advice: "Pin the base image to a sha256 digest so builds use the reviewed image. Automate digest updates with Dependabot or Docker Scout to keep security fixes flowing.",
					})
				}
				if alias != "" {
					stageAliases[strings.ToLower(alias)] = true
				}
				stage := dockerStageUser{alias: alias}
				if inherited, ok := stageUsers[strings.ToLower(image)]; ok {
					stage.user = inherited.user
					stage.userLine = inherited.userLine
				}
				stages = append(stages, stage)
				if alias != "" {
					stageUsers[strings.ToLower(alias)] = stage
				}
			}
			continue
		}
		if instruction == "USER" {
			if len(stages) > 0 {
				fields := strings.Fields(body)
				if len(fields) > 0 {
					last := &stages[len(stages)-1]
					last.user = fields[0]
					last.userLine = line
					if last.alias != "" {
						stageUsers[strings.ToLower(last.alias)] = *last
					}
				}
			}
			continue
		}
		if instruction != "ARG" && instruction != "ENV" {
			continue
		}
		for _, variable := range dockerSecretVariables(instruction, body) {
			if !secretNameRe.MatchString(variable.name) || isSecretAllowlisted(line) {
				continue
			}
			if variable.hasValue && isPlaceholderVal(variable.value) {
				continue
			}

			severity := SeverityMedium
			title := "Secret-like Docker build argument or environment variable"
			if variable.hasValue && isKnownSecretValue(variable.value) {
				severity = SeverityHigh
				title = "Hardcoded secret in Docker build definition"
			} else if variable.hasValue && (!isOpaqueSecretCandidate(variable.value) || len(variable.value) < 14 || shannon(variable.value) < 3.8) {
				// A secret-shaped name is not enough to flag an ordinary literal such
				// as "development" or an environment variable reference.
				if !strings.Contains(variable.value, "$") {
					continue
				}
			}

			code := instruction + " " + variable.name
			if variable.hasValue {
				code += "=[REDACTED]"
			}
			issues = append(issues, Issue{
				RuleID: "MCP808", Title: title, Severity: severity,
				File: path, Line: line.num, Code: code,
				Advice: "Do not pass credentials through Docker ARG or ENV. Use a BuildKit --mount=type=secret for build-time secrets, and inject runtime secrets through your deployment platform.",
			})
		}
	}
	if len(stages) > 0 {
		final := stages[len(stages)-1]
		if final.userLine.num > 0 && dockerUserIsRoot(final.user) {
			issues = append(issues, Issue{
				RuleID: "MCP810", Title: "Final container stage explicitly runs as root", Severity: SeverityMedium,
				File: path, Line: final.userLine.num, Code: trimCode(final.userLine.text),
				Advice: "Run the application as a dedicated non-root user with only the filesystem access it needs. Keep privileged setup in build steps, then switch users for the final image.",
			})
		}
	}
	return issues
}

func dockerUserIsRoot(user string) bool {
	name, _, _ := strings.Cut(strings.TrimSpace(user), ":")
	if strings.EqualFold(name, "root") {
		return true
	}
	uid, err := strconv.ParseUint(name, 10, 32)
	return err == nil && uid == 0
}

func dockerFromImage(body string) (image, alias string, ok bool) {
	fields := strings.Fields(body)
	if len(fields) == 0 {
		return "", "", false
	}
	index := 0
	if strings.HasPrefix(fields[index], "--platform=") {
		index++
	} else if fields[index] == "--platform" {
		index += 2
	}
	if index >= len(fields) {
		return "", "", false
	}
	image = fields[index]
	for i := index + 1; i+1 < len(fields); i++ {
		if strings.EqualFold(fields[i], "AS") {
			alias = fields[i+1]
			break
		}
	}
	return image, alias, image != ""
}

func dockerBaseImageIsLocalStage(image string, aliases map[string]bool) bool {
	return aliases[strings.ToLower(image)]
}

// dockerLogicalLines joins instructions continued with Docker's configured
// escape character. The default is backslash; the parser directive can switch
// this to a backtick for Windows-oriented Dockerfiles.
func dockerLogicalLines(lines []srcLine) []srcLine {
	escape := dockerEscapeCharacter(lines)
	var out []srcLine
	var textParts, originalParts []string
	var start srcLine
	continuing := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line.text)
		if continuing && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if !continuing {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			start = line
		}

		part := strings.TrimRight(line.text, " \t\r")
		continued := strings.HasSuffix(part, string(escape))
		if continued {
			part = strings.TrimSuffix(part, string(escape))
		}
		textParts = append(textParts, strings.TrimSpace(part))
		originalParts = append(originalParts, line.original)
		continuing = continued
		if !continuing {
			start.text = strings.Join(textParts, " ")
			start.original = strings.Join(originalParts, " ")
			out = append(out, start)
			textParts = nil
			originalParts = nil
		}
	}
	if continuing {
		start.text = strings.Join(textParts, " ")
		start.original = strings.Join(originalParts, " ")
		out = append(out, start)
	}
	return out
}

func dockerEscapeCharacter(lines []srcLine) rune {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line.text)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "#") {
			break
		}
		key, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(trimmed, "#")), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "escape") {
			value = strings.TrimSpace(value)
			if value == "`" {
				return '`'
			}
			if value == "\\" {
				return '\\'
			}
		}
	}
	return '\\'
}

func dockerInstruction(line string) (instruction, body string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return "", "", false
	}
	cut := strings.Index(trimmed, fields[0]) + len(fields[0])
	return strings.ToUpper(fields[0]), strings.TrimSpace(trimmed[cut:]), true
}

func dockerSecretVariables(instruction, body string) []dockerSecretVariable {
	if instruction == "ARG" {
		var out []dockerSecretVariable
		for _, field := range strings.Fields(body) {
			name, value, hasValue := strings.Cut(field, "=")
			if name == "" {
				continue
			}
			out = append(out, dockerSecretVariable{name: name, value: unquoteDockerValue(value), hasValue: hasValue})
		}
		return out
	}

	fields := strings.Fields(body)
	if len(fields) == 0 {
		return nil
	}
	if !strings.Contains(fields[0], "=") {
		// In the legacy `ENV name value` form, equals signs in the value do not
		// turn it into the modern `ENV name=value` form.
		value := strings.TrimSpace(body[len(fields[0]):])
		return []dockerSecretVariable{{name: fields[0], value: unquoteDockerValue(value), hasValue: value != ""}}
	}

	matches := dockerEnvAssignmentRe.FindAllStringSubmatch(body, -1)
	if len(matches) > 0 {
		out := make([]dockerSecretVariable, 0, len(matches))
		for _, match := range matches {
			value := match[2]
			if value == "" {
				value = match[3]
			}
			if value == "" {
				value = match[4]
			}
			out = append(out, dockerSecretVariable{name: match[1], value: value, hasValue: true})
		}
		return out
	}

	return nil
}

func unquoteDockerValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
		return value[1 : len(value)-1]
	}
	return value
}
