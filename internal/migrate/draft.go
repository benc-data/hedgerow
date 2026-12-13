package migrate

import (
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"io"
	"sort"
	"strings"
	"time"
)

// DraftInput is what scan found.
type DraftInput struct {
	PGFindings    []Finding
	PGPrimaryKeys map[string]string
	PGUpstream    string
	MongoFindings []Finding
	MongoUpstream string
}

// WriteDraftPolicy writes a draft policy in observe mode with match rates
// as comments. It contains names and rates only.
func WriteDraftPolicy(w io.Writer, in DraftInput) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Draft policy written by `%s scan` on %s.\n", brand.CLI, time.Now().UTC().Format(time.RFC3339))
	b.WriteString("# Review every entry. Start the proxy in observe mode and watch its log before switching to enforce.\n")
	b.WriteString(`version: 1
mode: observe
keys:
  provider: local
  local:
    root_key_file: ./secrets/root.key
alerts:
  webhook_url: http://alert-sink:8080/hook
  on_canary: alert
audit:
  path: ./audit.jsonl
canary:
  email_domain: canary.example.org   # replace with a domain you control
callers:
  "*": { default: ciphertext }
`)
	if len(in.PGFindings) > 0 {
		fmt.Fprintf(&b, "postgres:\n  listen: 0.0.0.0:6432\n  upstream: %s\n  catalog_dsn_env: %s\n  tables:\n", orDefault(in.PGUpstream, "postgres:5432"), brand.Env("PG_CATALOG_DSN"))
		byTable := group(in.PGFindings)
		for _, ns := range sortedNS(byTable) {
			pk, ok := in.PGPrimaryKeys[ns]
			if !ok {
				fmt.Fprintf(&b, "    # skipped %s: it needs a single-column primary key\n", ns)
				continue
			}
			fmt.Fprintf(&b, "    %s:\n      primary_key: %s\n      columns:\n", ns, pk)
			for _, f := range byTable[ns] {
				fmt.Fprintf(&b, "        %s: %s   # %s\n", f.Field, fieldOptions(f.Kind), rateComment(f))
			}
		}
	}
	if len(in.MongoFindings) > 0 {
		fmt.Fprintf(&b, "mongo:\n  listen: 0.0.0.0:27018\n  upstream: %s\n  collections:\n", orDefault(in.MongoUpstream, "mongo:27017"))
		byColl := group(in.MongoFindings)
		for _, ns := range sortedNS(byColl) {
			fmt.Fprintf(&b, "    %s:\n      fields:\n", ns)
			for _, f := range byColl[ns] {
				fmt.Fprintf(&b, "        %s: %s   # %s\n", f.Field, fieldOptions(f.Kind), rateComment(f))
			}
		}
	}
	if len(in.PGFindings) == 0 && len(in.MongoFindings) == 0 {
		b.WriteString("# scan found no columns that look like personal data\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func rateComment(f Finding) string {
	if f.Kind == KindName && f.Matched == f.Sampled {
		return "name-like column name"
	}
	return fmt.Sprintf("%s: %d/%d sampled values matched (%.1f%%)", f.Kind, f.Matched, f.Sampled, 100*f.Rate())
}

func group(fs []Finding) map[string][]Finding {
	out := map[string][]Finding{}
	for _, f := range fs {
		out[f.Namespace] = append(out[f.Namespace], f)
	}
	return out
}

func sortedNS(m map[string][]Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
