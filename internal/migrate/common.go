// Package migrate converts live databases to and from protected form. Every
// command is idempotent and resumable and never prints a protected value.
package migrate

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

// Env carries what every command needs.
type Env struct {
	Policy *policy.Policy
	Keys   *crypto.Keyring
	Out    io.Writer // progress and results: counts and names only
}

func (e *Env) printf(format string, args ...any) {
	if e.Out != nil {
		_, _ = fmt.Fprintf(e.Out, format, args...)
	}
}

// fieldKeys derives a field's keys.
func (e *Env) fieldKeys(ref policy.FieldRef) (*crypto.FieldKeys, error) {
	return e.Keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
}

// progress reports rows done, rows remaining and rate at most once a second.
type progress struct {
	env       *Env
	what      string
	total     int64
	done      int64
	start     time.Time
	lastPrint time.Time
}

func newProgress(env *Env, what string, total int64) *progress {
	return &progress{env: env, what: what, total: total, start: time.Now()}
}

func (p *progress) add(n int64) {
	p.done += n
	if time.Since(p.lastPrint) >= time.Second {
		p.print()
	}
}

func (p *progress) print() {
	p.lastPrint = time.Now()
	remaining := p.total - p.done
	if remaining < 0 {
		remaining = 0
	}
	rate := float64(p.done) / time.Since(p.start).Seconds()
	p.env.printf("%s: %d rows done, %d remaining, %.0f rows/s\n", p.what, p.done, remaining, rate)
}

func (p *progress) finish() {
	rate := float64(p.done) / max(time.Since(p.start).Seconds(), 0.001)
	p.env.printf("%s: finished, %d rows in %s (%.0f rows/s)\n", p.what, p.done, time.Since(p.start).Round(time.Millisecond), rate)
}

// ---------------------------------------------------------------------------
// Detectors for scan

var (
	reEmail = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$`)
	reSSN   = regexp.MustCompile(`^\d{3}-\d{2}-\d{4}$`)
	reNine  = regexp.MustCompile(`^\d{9}$`)
	rePhone = regexp.MustCompile(`^\+?[\d\s().-]{7,20}$`)
)

// Detector kinds.
const (
	KindEmail   = "email"
	KindSSN     = "ssn"
	KindPhone   = "phone"
	KindCard    = "card"
	KindName    = "name"
	KindAddress = "address"
	KindGovID   = "government id"

	// kindNineDigits is an undashed 9-digit number. Medical codes, ZIP+4 and
	// account numbers look the same, so it counts as an SSN only in a column
	// whose name says so.
	kindNineDigits = "nine digits"
)

func digits(s string) string { return crypto.Normalize(policy.NormalizeDigitsOnly, s) }

// luhn reports whether a 13-19 digit string passes the Luhn check.
func luhn(d string) bool {
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

// classify returns the detector a single value matches, if any.
func classify(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return ""
	case reEmail.MatchString(v):
		return KindEmail
	case reSSN.MatchString(v):
		return KindSSN
	case reNine.MatchString(v):
		return kindNineDigits
	}
	d := digits(v)
	if luhn(d) && len(d) >= 13 && strings.Trim(v, "0123456789 -") == "" {
		return KindCard
	}
	if rePhone.MatchString(v) && len(d) >= 10 && len(d) <= 15 {
		return KindPhone
	}
	return ""
}

// Column-name hints, for personal data whose values have no recognisable
// pattern (names, street addresses, licence and passport numbers).
var columnHints = map[string]string{
	"name": KindName, "full_name": KindName, "fullname": KindName, "display_name": KindName,
	"first": KindName, "first_name": KindName, "firstname": KindName, "fname": KindName, "given_name": KindName,
	"middle": KindName, "middle_name": KindName,
	"last": KindName, "last_name": KindName, "lastname": KindName, "lname": KindName, "surname": KindName,
	"family_name": KindName, "maiden": KindName, "maiden_name": KindName,
	"address": KindAddress, "address1": KindAddress, "address2": KindAddress, "address_line1": KindAddress,
	"address_line2": KindAddress, "street": KindAddress, "street_address": KindAddress, "addr": KindAddress,
	"ssn": KindSSN, "social_security_number": KindSSN, "tax_id": KindSSN, "tin": KindSSN, "national_id": KindSSN,
	"drivers": KindGovID, "drivers_license": KindGovID, "driver_license": KindGovID, "drivers_licence": KindGovID,
	"license_number": KindGovID, "licence_number": KindGovID, "passport": KindGovID, "passport_number": KindGovID,
}

// Suffixes that carry the same meaning: home_address, patient_ssn.
var hintSuffixes = map[string]string{"_address": KindAddress, "_street": KindAddress, "_ssn": KindSSN,
	"_passport": KindGovID, "_passport_number": KindGovID, "_license_number": KindGovID}

// Not personal data despite the suffix.
var hintExceptions = map[string]bool{"ip_address": true, "mac_address": true, "email_address": true,
	"wallet_address": true, "contract_address": true}

// columnHint returns the kind of personal data a column or field name
// suggests, or "". Only the last path element of a MongoDB path counts.
func columnHint(col string) string {
	c := strings.ToLower(col)
	if i := strings.LastIndexByte(c, '.'); i >= 0 {
		c = c[i+1:]
	}
	if k, ok := columnHints[c]; ok {
		return k
	}
	if hintExceptions[c] {
		return ""
	}
	for suf, k := range hintSuffixes {
		if strings.HasSuffix(c, suf) {
			return k
		}
	}
	return ""
}

// Finding is one flagged column or path. It holds rates, never values.
type Finding struct {
	Namespace string
	Field     string
	Kind      string
	Sampled   int
	Matched   int
	// ByName is true when only the column name, not the values, flagged it.
	ByName bool
}

// Rate returns the share of sampled values that matched.
func (f Finding) Rate() float64 {
	if f.Sampled == 0 {
		return 0
	}
	return float64(f.Matched) / float64(f.Sampled)
}

// tally accumulates detector matches for one column.
type tally struct {
	sampled int
	counts  map[string]int
}

func (t *tally) add(v string) {
	if t.counts == nil {
		t.counts = map[string]int{}
	}
	t.sampled++
	if k := classify(v); k != "" {
		t.counts[k]++
	}
}

// finding returns the best detector if at least half the values match, or
// the column-name hint if there is one.
func (t *tally) finding(ns, field string) (Finding, bool) {
	hint := columnHint(field)
	best, bestN := "", 0
	for k, n := range t.counts {
		if k == kindNineDigits {
			continue
		}
		if k == KindSSN && hint == KindSSN {
			n += t.counts[kindNineDigits]
		}
		if n > bestN || (n == bestN && k < best) {
			best, bestN = k, n
		}
	}
	if hint == KindSSN && bestN == 0 {
		best, bestN = KindSSN, t.counts[kindNineDigits]
	}
	if t.sampled > 0 && bestN*2 >= t.sampled {
		return Finding{Namespace: ns, Field: field, Kind: best, Sampled: t.sampled, Matched: bestN}, true
	}
	if hint != "" {
		return Finding{Namespace: ns, Field: field, Kind: hint, Sampled: t.sampled, Matched: t.sampled, ByName: true}, true
	}
	return Finding{}, false
}

// fieldOptions returns the draft policy options for a finding.
func fieldOptions(kind string) string {
	switch kind {
	case KindEmail:
		return "{ encrypt: true, blind_index: true, normalize: lower_trim, mask: email }"
	case KindSSN:
		return "{ encrypt: true, blind_index: true, normalize: digits_only, mask: last4 }"
	case KindPhone:
		return "{ encrypt: true, blind_index: true, normalize: digits_only, mask: last4 }"
	case KindCard:
		return "{ encrypt: true, mask: last4 }"
	case KindName:
		return "{ encrypt: true, mask: initials }"
	case KindGovID:
		return "{ encrypt: true, blind_index: true, normalize: lower_trim, mask: last4 }"
	}
	return "{ encrypt: true, mask: redact }"
}

// isPlainSQL is the SQL predicate for "holds a value not yet encrypted".
func isPlainSQL(col string) string {
	return fmt.Sprintf("(%s IS NOT NULL AND left(%s, %d) <> '%s')", col, col, len(crypto.Prefix), crypto.Prefix)
}
