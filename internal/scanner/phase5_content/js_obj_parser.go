package phase5

import "unicode"

// extractObjectLiteralKeys parses a string that starts with "{" (possibly with
// leading whitespace) and returns the top-level property names up to the
// matching "}". It understands:
//   - Shorthand:        { name, age }                       → ["name", "age"]
//   - Quoted keys:      { "foo": 1, 'bar': 2 }              → ["foo", "bar"]
//   - Identifier keys:  { a: 1, b: 2 }                      → ["a", "b"]
//   - Nested (top-only): { a: 1, b: { c: 2 }, d: [1,2] }    → ["a", "b", "d"]
//   - Spread:           { ...rest, x: 1 }                   → ["...rest", "x"]
//   - Computed:         { [dynKey]: 1, x: 2 }               → ["[dynKey]", "x"]
//   - Template literals in values (skipped correctly)
//   - Line comments (//) and block comments (/* */) inside the object
//
// Stops at the matching "}". Returns nil if:
//   - Input doesn't start with "{" (after optional whitespace)
//   - Braces don't balance within 2048 chars (bail-out to avoid pathological input)
//
// Does NOT do full JS parsing — it's a depth tracker that only surfaces depth-1
// keys. Values at any depth are skipped.
func extractObjectLiteralKeys(s string) []string {
	const maxScan = 32768

	r := []rune(s)
	i := 0
	for i < len(r) && unicode.IsSpace(r[i]) {
		i++
	}
	if i >= len(r) || r[i] != '{' {
		return nil
	}
	i++

	depth := 1
	var inString rune
	escape := false
	inLineComment := false
	inBlockComment := false
	// tplReturnDepth[] holds the depth values that, when re-reached by a closing
	// '}', should return us to template-literal mode.
	var tplReturnDepth []int
	expectKey := true

	keys := []string{}
	scanned := 0
	closed := false

	for i < len(r) {
		scanned++
		if scanned > maxScan {
			return nil
		}
		c := r[i]

		if inLineComment {
			if c == '\n' {
				inLineComment = false
			}
			i++
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < len(r) && r[i+1] == '/' {
				inBlockComment = false
				i += 2
				continue
			}
			i++
			continue
		}
		if inString != 0 && inString != '`' {
			if escape {
				escape = false
				i++
				continue
			}
			if c == '\\' {
				escape = true
				i++
				continue
			}
			if c == inString {
				inString = 0
			}
			i++
			continue
		}
		if inString == '`' {
			if escape {
				escape = false
				i++
				continue
			}
			if c == '\\' {
				escape = true
				i++
				continue
			}
			if c == '$' && i+1 < len(r) && r[i+1] == '{' {
				// Enter expression inside template. Record current depth so
				// that when '}' brings us back to this depth we re-enter tpl.
				tplReturnDepth = append(tplReturnDepth, depth)
				depth++
				inString = 0
				i += 2
				continue
			}
			if c == '`' {
				inString = 0
			}
			i++
			continue
		}

		if c == '/' && i+1 < len(r) {
			if r[i+1] == '/' {
				inLineComment = true
				i += 2
				continue
			}
			if r[i+1] == '*' {
				inBlockComment = true
				i += 2
				continue
			}
		}

		if c == '"' || c == '\'' {
			if depth == 1 && expectKey {
				quote := c
				i++
				start := i
				for i < len(r) {
					if r[i] == '\\' {
						i += 2
						continue
					}
					if r[i] == quote {
						break
					}
					i++
				}
				if i >= len(r) {
					return nil
				}
				keys = append(keys, string(r[start:i]))
				i++
				expectKey = false
				continue
			}
			inString = c
			i++
			continue
		}
		if c == '`' {
			inString = '`'
			i++
			continue
		}

		if c == '{' {
			depth++
			i++
			continue
		}
		if c == '}' {
			depth--
			// If this close brings us back to a depth recorded by a ${, re-enter tpl.
			if n := len(tplReturnDepth); n > 0 && depth == tplReturnDepth[n-1] {
				tplReturnDepth = tplReturnDepth[:n-1]
				inString = '`'
				i++
				continue
			}
			if depth == 0 {
				closed = true
				i++
				break
			}
			i++
			continue
		}
		if c == '[' {
			if depth == 1 && expectKey {
				start := i
				i++
				bd := 1
				for i < len(r) && bd > 0 {
					if r[i] == '[' {
						bd++
					} else if r[i] == ']' {
						bd--
					}
					i++
				}
				if bd != 0 {
					return nil
				}
				keys = append(keys, string(r[start:i]))
				expectKey = false
				continue
			}
			depth++
			i++
			continue
		}
		if c == ']' {
			depth--
			i++
			continue
		}
		if c == '(' {
			depth++
			i++
			continue
		}
		if c == ')' {
			depth--
			i++
			continue
		}

		if depth == 1 {
			if c == ',' {
				expectKey = true
				i++
				continue
			}
			if c == ':' {
				i++
				continue
			}
			if expectKey {
				if unicode.IsSpace(c) {
					i++
					continue
				}
				if c == '.' && i+2 < len(r) && r[i+1] == '.' && r[i+2] == '.' {
					i += 3
					start := i
					for i < len(r) && isIdentPart(r[i]) {
						i++
					}
					keys = append(keys, "..."+string(r[start:i]))
					expectKey = false
					continue
				}
				if isIdentStart(c) {
					start := i
					for i < len(r) && isIdentPart(r[i]) {
						i++
					}
					keys = append(keys, string(r[start:i]))
					expectKey = false
					continue
				}
			}
		}

		i++
	}

	if !closed {
		return nil
	}
	return keys
}

func isIdentStart(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r)
}

func isIdentPart(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r) || unicode.IsDigit(r)
}
