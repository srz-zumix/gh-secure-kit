package localscan

import "strings"

const CurlBasicAuth = "curl_basic_auth"

// ContainsCurlCredential recognizes literal credentials in copied report fields.
func ContainsCurlCredential(text string) bool {
	return len(curlPasswords(text)) > 0
}

type curlWord struct {
	start, end int
}

func curlPasswords(text string) []valueSpan {
	if !strings.Contains(text, "curl") || !strings.Contains(text, "-u") {
		return nil
	}
	var matches []valueSpan
	var words []curlWord
	start, quote := -1, byte(0)
	substitution := 0
	backtick := false
	inline := false
	flushWord := func(end int) {
		if start >= 0 {
			words = append(words, curlWord{start, end})
			start = -1
		}
	}
	for i := 0; i <= len(text); i++ {
		if i == len(text) {
			if quote == 0 && substitution == 0 && !backtick {
				flushWord(i)
				matches = appendCurlPasswords(matches, text, words)
			}
			break
		}
		c := text[i]
		if quote == 0 && c == '`' {
			if start < 0 && len(words) == 0 && !backtick && substitution == 0 && strings.HasPrefix(text[i:], "```") {
				if end := strings.IndexByte(text[i:], '\n'); end >= 0 {
					i += end
				} else {
					break
				}
				continue
			}
			if inline {
				flushWord(i + 1)
				matches = appendCurlPasswords(matches, text, words)
				words = words[:0]
				inline = false
				continue
			}
			if !backtick && start < 0 && substitution == 0 && strings.HasPrefix(text[i+1:], "curl ") {
				start, inline = i, true
				continue
			}
			if start < 0 {
				start = i
			}
			backtick = !backtick
			continue
		}
		if quote == 0 && !backtick && c == '$' && i+1 < len(text) && text[i+1] == '(' {
			if start < 0 {
				start = i
			}
			substitution++
			i++
			continue
		}
		if backtick {
			if c == '\\' && i+1 < len(text) {
				i++
			}
			continue
		}
		if c == '\n' && quote != 0 && substitution == 0 {
			// Unclosed prose quotes must not hide commands on later lines.
			start, quote = -1, 0
			words = words[:0]
			inline = false
			continue
		}
		if c == '\\' && quote != '\'' && i+1 < len(text) {
			if start < 0 && text[i+1] == '\n' {
				i++
				continue
			}
			if start < 0 && strings.HasPrefix(text[i+1:], "\r\n") {
				i += 2
				continue
			}
			if start < 0 {
				start = i
			}
			i++
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if substitution > 0 {
			switch c {
			case '(', ')':
				if c == '(' {
					substitution++
				} else {
					substitution--
				}
			case '"', '\'':
				quote = c
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r':
			flushWord(i)
		case '\n', ';', '|', '&':
			flushWord(i)
			matches = appendCurlPasswords(matches, text, words)
			words = words[:0]
			inline = false
		case '>', '<':
			if c == '>' && start < 0 && len(words) == 0 && i+1 < len(text) && text[i+1] == ' ' {
				start = i
				continue
			}
			// Shell redirection: drop the operator (and any fd prefix such as
			// "2") and its target, then keep parsing the same command.
			if start >= 0 && strings.Trim(text[start:i], "0123456789&") == "" {
				start = -1
			} else {
				flushWord(i)
			}
			j := i + 1
			for j < len(text) && (text[j] == '>' || text[j] == '<' || text[j] == '&' || text[j] == '|') {
				j++
			}
			for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
				j++
			}
			for j < len(text) && !strings.ContainsRune(" \t\r\n;|&<>", rune(text[j])) {
				switch text[j] {
				case '\\':
					if j+1 < len(text) {
						j++
					}
				case '"', '\'':
					// Quoted redirection targets may contain spaces.
					q := text[j]
					for j++; j < len(text) && text[j] != q && text[j] != '\n'; j++ {
						if q == '"' && text[j] == '\\' && j+1 < len(text) {
							j++
						}
					}
					if j >= len(text) || text[j] == '\n' {
						j--
					}
				}
				j++
			}
			i = j - 1
			continue
		case '#':
			if start < 0 {
				if end := strings.IndexByte(text[i:], '\n'); end >= 0 {
					i += end - 1
					continue
				}
				i = len(text) - 1
				continue
			}
		case '"', '\'':
			quote = c
		}
		if start < 0 && c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != ';' && c != '|' && c != '&' {
			start = i
		}
	}
	return matches
}

func appendCurlPasswords(out []valueSpan, text string, words []curlWord) []valueSpan {
	word := func(i int) string { return text[words[i].start:words[i].end] }
	// Also recognize common Markdown inline code, list markers and blockquotes.
	i := 0
	for i < len(words) && (word(i) == ">" || word(i) == "-" || word(i) == "*") {
		i++
	}
	if i >= len(words) || (word(i) != "curl" && word(i) != "`curl") {
		return out
	}
	inline := word(i) == "`curl"
	for i++; i < len(words); i++ {
		arg := word(i)
		offset := words[i].start
		switch {
		case arg == "-u" || arg == "--user":
			i++
			if i >= len(words) {
				return out
			}
			arg, offset = word(i), words[i].start
		case strings.HasPrefix(arg, "-u") && !strings.HasPrefix(arg, "--"):
			arg, offset = arg[len("-u"):], offset+len("-u")
		case strings.HasPrefix(arg, "--user="):
			arg, offset = arg[len("--user="):], offset+len("--user=")
		case arg == "--":
			return out
		case arg == "--next" || arg == "-:":
			// Operation separators start another transfer; keep scanning.
			continue
		case strings.HasPrefix(arg, "-"):
			switch arg {
			case "-s", "-S", "-sS", "-Ss", "-f", "-fsS", "-L", "-k", "-v", "-I", "-i",
				"--compressed", "-g", "--globoff", "-N", "--no-buffer", "-#", "--progress-bar", "-O", "--remote-name", "-J", "--remote-header-name",
				"--http1.1", "--http2", "-4", "-6", "--ipv4", "--ipv6", "--silent", "--show-error", "--fail", "--location", "--insecure", "--verbose", "--head", "--include":
			case "-X", "-H", "-d", "-o", "-A", "-b", "-c", "-F", "-T", "--url", "--request", "--header",
				"--data", "--data-raw", "--data-binary", "--data-urlencode", "--output", "--user-agent", "--cookie", "--cookie-jar", "--form", "--upload-file",
				"-e", "-m", "-w", "-x", "-E", "--referer", "--max-time", "--write-out", "--proxy", "--cert", "--cacert", "--key",
				"--retry", "--retry-delay", "--retry-max-time", "--connect-timeout", "--limit-rate", "--max-filesize", "--resolve":
				i++
			default:
				if !strings.HasPrefix(arg, "--") || !strings.ContainsRune(arg, '=') {
					return out
				}
			}
			continue
		default:
			continue
		}
		if inline && i == len(words)-1 {
			arg = strings.TrimSuffix(arg, "`")
		}
		if span, ok := curlLiteralPassword(arg, offset); ok {
			out = append(out, span)
		}
	}
	return out
}

func curlLiteralPassword(arg string, offset int) (valueSpan, bool) {
	quoted := len(arg) >= 2 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0]
	if quoted {
		arg, offset = arg[1:len(arg)-1], offset+1
	}
	user, password, found := strings.Cut(arg, ":")
	if !found || user == "" || password == "" || strings.ContainsAny(arg, "$`\\\"'\r\n<>{}") ||
		(!quoted && strings.ContainsAny(arg, "*?[]()")) ||
		isCurlPlaceholder(user) || isCurlPlaceholder(password) {
		return valueSpan{}, false
	}
	return valueSpan{start: offset + len(user) + 1, end: offset + len(arg)}, true
}

func isCurlPlaceholder(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "", "user", "username", "pass", "password", "passwd", "secret", "example", "sample", "dummy", "changeme", "redacted", "[redacted]":
		return true
	}
	return credentialPlaceholderValue(value)
}
