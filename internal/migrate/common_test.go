package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benc-data/hedgerow/internal/policy"
)

func tallyOf(vals ...string) *tally {
	t := &tally{}
	for _, v := range vals {
		t.add(v)
	}
	return t
}

func TestClassify(t *testing.T) {
	for v, want := range map[string]string{
		"jane@example.com":    KindEmail,
		"123-45-6789":         KindSSN,
		"123456789":           kindNineDigits, // an SSN only in an SSN-named column
		"185345009":           kindNineDigits, // SNOMED code
		"02138-1234":          "",             // ZIP+4: was misread as an SSN
		"4111 1111 1111 1111": KindCard,
		"+1 (617) 555-0100":   KindPhone,
		"Hawthorn Close":      "",
		"":                    "",
	} {
		if got := classify(v); got != want {
			t.Errorf("classify(%q) = %q, want %q", v, got, want)
		}
	}
}

// TestFindings uses the shapes of columns in the Synthea sample, where the
// first scan flagged medical codes and ZIP+4 codes as SSNs and missed names,
// addresses and identity documents.
func TestFindings(t *testing.T) {
	cases := []struct {
		field  string
		vals   []string
		kind   string // "" means no finding
		byName bool
	}{
		{"code", []string{"185345009", "40055000", "10509002", "162864005"}, "", false},
		{"zip", []string{"02138-1234", "01453", "02081-4410"}, "", false},
		{"ssn", []string{"999766866", "999251469", "999361234"}, KindSSN, false},
		{"ssn", []string{"999-76-6866", "999-25-1469"}, KindSSN, false},
		{"patient_ssn", []string{}, KindSSN, true},
		{"first", []string{"Sharyl439", "José Eduardo181"}, KindName, true},
		{"last", []string{"Williamson769", "Gómez206"}, KindName, true},
		{"maiden", []string{"Howe413"}, KindName, true},
		{"address", []string{"998 Schmidt Skyway Unit 59"}, KindAddress, true},
		{"home_address", []string{"1 Main St"}, KindAddress, true},
		{"drivers", []string{"S99969096", "S99965692"}, KindGovID, true},
		{"passport", []string{"X50184731X"}, KindGovID, true},
		{"customer.address.street", []string{"10 Hedgerow Lane"}, KindAddress, true},
		{"email_address", []string{"a@example.com", "b@example.org"}, KindEmail, false},
		{"ip_address", []string{"10.0.0.1"}, "", false},
		{"last_login", []string{"2026-01-01"}, "", false},
		{"description", []string{"Acute bronchitis (disorder)"}, "", false},
	}
	for _, c := range cases {
		f, ok := tallyOf(c.vals...).finding("ns", c.field)
		if c.kind == "" {
			if ok {
				t.Errorf("%s: unexpected finding %+v", c.field, f)
			}
			continue
		}
		if !ok || f.Kind != c.kind || f.ByName != c.byName {
			t.Errorf("%s: got %+v (ok=%v), want kind %q byName=%v", c.field, f, ok, c.kind, c.byName)
		}
	}
}

// TestDraftWithEveryKindParses: a draft holding every kind of finding must be
// a valid policy once its key settings are filled in.
func TestDraftWithEveryKindParses(t *testing.T) {
	var fs []Finding
	for i, k := range []string{KindEmail, KindSSN, KindPhone, KindCard, KindName, KindAddress, KindGovID} {
		fs = append(fs, Finding{Namespace: "public.people", Field: fmt.Sprintf("c%d", i), Kind: k, Sampled: 4, Matched: 4,
			ByName: k == KindAddress})
	}
	var b strings.Builder
	if err := WriteDraftPolicy(&b, DraftInput{PGFindings: fs, PGPrimaryKeys: map[string]string{"public.people": "id"},
		PGUpstream: "db:5432"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "# column name suggests address") {
		t.Errorf("draft lacks the column-name comment:\n%s", b.String())
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "root.key")
	if err := os.WriteFile(key, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	draft := strings.ReplaceAll(b.String(), "/secrets/root.key", key)
	if _, err := policy.Parse("draft", []byte(draft)); err != nil {
		t.Fatalf("draft does not parse: %v\n%s", err, draft)
	}
}
