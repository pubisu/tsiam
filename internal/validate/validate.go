// Package validate checks untrusted strings.
package validate

import (
	"unicode"
	"unicode/utf8"
)

// HasControlChars reports whether s is invalid UTF-8 or contains a control character, an invisible formatting character, or a line or paragraph separator.
func HasControlChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// IsPrintableASCII reports whether s only contains the ASCII characters from space to tilde.
func IsPrintableASCII(s string) bool {
	for _, b := range []byte(s) {
		if b < ' ' || b > '~' {
			return false
		}
	}
	return true
}
