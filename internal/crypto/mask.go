package crypto

import (
	"strings"
	"unicode"
)

// Redacted is the output of the redact mask.
const Redacted = "[redacted]"

// Mask applies a named mask to a plaintext value.
func Mask(name, s string) string {
	switch name {
	case "email":
		return maskEmail(s)
	case "last4":
		return maskLast4(s)
	case "initials":
		return maskInitials(s)
	default:
		return Redacted
	}
}

// maskEmail keeps the first character of the local part and the domain.
func maskEmail(s string) string {
	at := strings.LastIndexByte(s, '@')
	if at < 0 || at == len(s)-1 {
		return Redacted
	}
	local, domain := s[:at], s[at+1:]
	first := ""
	for _, r := range local {
		first = string(r)
		break
	}
	return first + "***@" + domain
}

// maskLast4 keeps the last four letters or digits and the separators,
// replacing every other letter or digit with '*'. Values with four or fewer
// letters and digits are fully masked.
func maskLast4(s string) string {
	runes := []rune(s)
	total := 0
	for _, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			total++
		}
	}
	keepFrom := total - 4
	if total <= 4 {
		keepFrom = total
	}
	seen := 0
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if seen < keepFrom {
				runes[i] = '*'
			}
			seen++
		}
	}
	return string(runes)
}

// maskInitials turns "Jane Doe" into "J. D.".
func maskInitials(s string) string {
	parts := strings.Fields(s)
	if len(parts) == 0 {
		return Redacted
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		for _, r := range p {
			out = append(out, string(unicode.ToUpper(r))+".")
			break
		}
	}
	return strings.Join(out, " ")
}
