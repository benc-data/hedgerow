// Package policy loads and validates the policy file that drives both the
// proxy and the CLI.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Mode selects whether the proxy protects traffic or only reports.
type Mode string

// Modes.
const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

// View is what a caller sees for a protected field.
type View string

// Views.
const (
	ViewPlaintext  View = "plaintext"
	ViewMasked     View = "masked"
	ViewCiphertext View = "ciphertext"
)

// Normalizers applied before blind indexing.
const (
	NormalizeNone       = "none"
	NormalizeLowerTrim  = "lower_trim"
	NormalizeDigitsOnly = "digits_only"
)

// Masks.
const (
	MaskEmail    = "email"
	MaskLast4    = "last4"
	MaskInitials = "initials"
	MaskRedact   = "redact"
)

// Limit actions and canary actions.
const (
	OnLimitBlock = "block"
	OnLimitAlert = "alert"

	OnCanaryAlert         = "alert"
	OnCanaryAlertAndBlock = "alert_and_block"
)

// BidxSuffix is appended to a protected column or path to name its blind index.
const BidxSuffix = "__bidx"

// Policy is the parsed policy file.
type Policy struct {
	Version  int                   `yaml:"version"`
	Mode     Mode                  `yaml:"mode"`
	Keys     Keys                  `yaml:"keys"`
	Alerts   Alerts                `yaml:"alerts"`
	Audit    Audit                 `yaml:"audit"`
	Canary   Canary                `yaml:"canary"`
	Callers  map[string]CallerRule `yaml:"callers"`
	Postgres *Postgres             `yaml:"postgres"`
	Mongo    *Mongo                `yaml:"mongo"`
	Limits   Limits                `yaml:"limits"`
	TLS      *TLS                  `yaml:"tls"`

	// Path is the file the policy was loaded from, for messages.
	Path string `yaml:"-"`
}

// Keys selects the key provider.
type Keys struct {
	Provider string    `yaml:"provider"`
	Local    LocalKeys `yaml:"local"`
	AWSKMS   AWSKMS    `yaml:"aws_kms"`
}

// LocalKeys configures the local key-file provider.
type LocalKeys struct {
	RootKeyFile string `yaml:"root_key_file"`
}

// AWSKMS configures the AWS KMS provider.
type AWSKMS struct {
	KeyID              string `yaml:"key_id"`
	WrappedRootKeyFile string `yaml:"wrapped_root_key_file"`
	Region             string `yaml:"region"`
	Endpoint           string `yaml:"endpoint"`
}

// Alerts configures alert delivery.
type Alerts struct {
	WebhookURL string `yaml:"webhook_url"`
	// WebhookURLEnv names an environment variable holding the webhook URL,
	// for URLs that carry a token (Slack, Teams) and must stay out of the
	// policy file.
	WebhookURLEnv string `yaml:"webhook_url_env"`
	OnCanary      string `yaml:"on_canary"`
}

// ResolveWebhookURL returns the webhook URL from the policy or from the
// environment variable it names ("" when neither is set).
func (a Alerts) ResolveWebhookURL(getenv func(string) string) (string, error) {
	if a.WebhookURLEnv == "" {
		return a.WebhookURL, nil
	}
	u := getenv(a.WebhookURLEnv)
	if u == "" {
		return "", fmt.Errorf("alerts.webhook_url_env: environment variable %s is not set", a.WebhookURLEnv)
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return "", fmt.Errorf("alerts.webhook_url_env: %s must hold an http:// or https:// URL", a.WebhookURLEnv)
	}
	return u, nil
}

// Audit configures the audit log.
type Audit struct {
	Path string `yaml:"path"`
}

// TLS configures client-facing TLS on both listeners. When present, clients
// must use TLS.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// RequirePostQuantum allows only hybrid post-quantum key exchange
	// (X25519MLKEM768 and the other ML-KEM hybrids), and so TLS 1.3 only.
	RequirePostQuantum bool `yaml:"require_post_quantum"`
}

// UpstreamTLS turns on TLS to a database, with full certificate
// verification.
type UpstreamTLS struct {
	CAFile     string `yaml:"ca_file"`     // PEM bundle; empty = system roots
	ServerName string `yaml:"server_name"` // name to verify; default the upstream host
}

// Limits protects the client listeners. Every field is optional.
type Limits struct {
	MaxConnections   int           `yaml:"max_connections"`   // per listener; default 1000
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"` // default 30s
	MessageTimeout   time.Duration `yaml:"message_timeout"`   // default 30s
	IdleTimeout      time.Duration `yaml:"idle_timeout"`      // default 0 (never)
	MaxMessageBytes  int           `yaml:"max_message_bytes"` // default 64 MiB
}

// Canary configures canary generation.
type Canary struct {
	EmailDomain string `yaml:"email_domain"`
}

// CallerRule is the access rule for one database user.
type CallerRule struct {
	Default              View            `yaml:"default"`
	Fields               map[string]View `yaml:"fields"`
	MaxDecryptsPerMinute int             `yaml:"max_decrypts_per_minute"`
	OnLimit              string          `yaml:"on_limit"`
}

// Field describes protection for one column or document path.
type Field struct {
	Encrypt    bool   `yaml:"encrypt"`
	BlindIndex bool   `yaml:"blind_index"`
	Normalize  string `yaml:"normalize"`
	Mask       string `yaml:"mask"`
}

// Postgres configures the PostgreSQL proxy.
type Postgres struct {
	Listen        string            `yaml:"listen"`
	Upstream      string            `yaml:"upstream"`
	CatalogDSNEnv string            `yaml:"catalog_dsn_env"`
	UpstreamTLS   *UpstreamTLS      `yaml:"upstream_tls"`
	Tables        map[string]*Table `yaml:"tables"`
}

// Table is a protected PostgreSQL table.
type Table struct {
	PrimaryKey string            `yaml:"primary_key"`
	Columns    map[string]*Field `yaml:"columns"`
}

// Mongo configures the MongoDB proxy.
type Mongo struct {
	Listen      string                 `yaml:"listen"`
	Upstream    string                 `yaml:"upstream"`
	UpstreamTLS *UpstreamTLS           `yaml:"upstream_tls"`
	Collections map[string]*Collection `yaml:"collections"`
}

// Collection is a protected MongoDB collection.
type Collection struct {
	Fields map[string]*Field `yaml:"fields"`
}

// FieldRef identifies a protected field: namespace is schema.table or
// db.collection, Name is the column or dotted path.
type FieldRef struct {
	Namespace string
	Name      string
	Field     *Field
}

// Key is the fully qualified "<namespace>.<field>" string used for key
// derivation, AAD and caller overrides.
func (r FieldRef) Key() string { return r.Namespace + "." + r.Name }

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return Parse(path, data)
}

// Parse validates policy bytes. name is used in error messages.
func Parse(name string, data []byte) (*Policy, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	p.Path = name
	v := &validator{name: name, root: &root}
	p.applyDefaults()
	p.validate(v)
	if len(v.errs) > 0 {
		return nil, errors.Join(v.errs...)
	}
	return &p, nil
}

func (p *Policy) applyDefaults() {
	if p.Limits.MaxConnections == 0 {
		p.Limits.MaxConnections = 1000
	}
	if p.Limits.HandshakeTimeout == 0 {
		p.Limits.HandshakeTimeout = 30 * time.Second
	}
	if p.Limits.MessageTimeout == 0 {
		p.Limits.MessageTimeout = 30 * time.Second
	}
	if p.Limits.MaxMessageBytes == 0 {
		p.Limits.MaxMessageBytes = 64 << 20
	}
	if p.Alerts.OnCanary == "" {
		p.Alerts.OnCanary = OnCanaryAlert
	}
	if p.Callers == nil {
		p.Callers = map[string]CallerRule{}
	}
	if _, ok := p.Callers["*"]; !ok {
		p.Callers["*"] = CallerRule{Default: ViewCiphertext}
	}
	for name, c := range p.Callers {
		if c.MaxDecryptsPerMinute > 0 && c.OnLimit == "" {
			c.OnLimit = OnLimitBlock
			p.Callers[name] = c
		}
	}
	fill := func(f *Field) {
		if f == nil {
			return
		}
		if f.Normalize == "" {
			f.Normalize = NormalizeNone
		}
		if f.Mask == "" {
			f.Mask = MaskRedact
		}
	}
	if p.Postgres != nil {
		for _, t := range p.Postgres.Tables {
			if t == nil {
				continue
			}
			for _, f := range t.Columns {
				fill(f)
			}
		}
	}
	if p.Mongo != nil {
		for _, c := range p.Mongo.Collections {
			if c == nil {
				continue
			}
			for _, f := range c.Fields {
				fill(f)
			}
		}
	}
}

// ValidationError names the line and field of a policy problem.
type ValidationError struct {
	File string
	Line int
	Path string
	Msg  string
}

func (e *ValidationError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d: %s: %s", e.File, e.Line, e.Path, e.Msg)
	}
	return fmt.Sprintf("%s: %s: %s", e.File, e.Path, e.Msg)
}

type validator struct {
	name string
	root *yaml.Node
	errs []error
}

// fail records an error for the YAML path given as key segments.
func (v *validator) fail(path []string, format string, args ...any) {
	v.errs = append(v.errs, &ValidationError{
		File: v.name,
		Line: lineOf(v.root, path),
		Path: strings.Join(path, "."),
		Msg:  fmt.Sprintf(format, args...),
	})
}

// lineOf finds the line of the deepest existing key along path.
func lineOf(root *yaml.Node, path []string) int {
	n := root
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	line := 0
	for _, seg := range path {
		if n == nil || n.Kind != yaml.MappingNode {
			break
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == seg {
				line = n.Content[i].Line
				next = n.Content[i+1]
				break
			}
		}
		if next == nil {
			break
		}
		n = next
	}
	return line
}

func oneOf(s string, allowed ...string) bool {
	for _, a := range allowed {
		if s == a {
			return true
		}
	}
	return false
}

func (p *Policy) validate(v *validator) {
	if p.Version != 1 {
		v.fail([]string{"version"}, "must be 1, got %d", p.Version)
	}
	if !oneOf(string(p.Mode), string(ModeObserve), string(ModeEnforce)) {
		v.fail([]string{"mode"}, "must be observe or enforce, got %q", p.Mode)
	}
	switch p.Keys.Provider {
	case "local":
		if p.Keys.Local.RootKeyFile == "" {
			v.fail([]string{"keys", "local", "root_key_file"}, "is required for provider local")
		}
	case "aws-kms":
		if p.Keys.AWSKMS.KeyID == "" {
			v.fail([]string{"keys", "aws_kms", "key_id"}, "is required for provider aws-kms")
		}
		if p.Keys.AWSKMS.WrappedRootKeyFile == "" {
			v.fail([]string{"keys", "aws_kms", "wrapped_root_key_file"}, "is required for provider aws-kms")
		}
	default:
		v.fail([]string{"keys", "provider"}, "must be local or aws-kms, got %q", p.Keys.Provider)
	}
	if p.Limits.MaxConnections < 0 {
		v.fail([]string{"limits", "max_connections"}, "must not be negative")
	}
	if p.Limits.HandshakeTimeout < 0 || p.Limits.MessageTimeout < 0 || p.Limits.IdleTimeout < 0 {
		v.fail([]string{"limits"}, "timeouts must not be negative")
	}
	if m := p.Limits.MaxMessageBytes; m < 0 || (m > 0 && m < 1<<20) || m > 1<<30 {
		v.fail([]string{"limits", "max_message_bytes"}, "must be between 1 MiB and 1 GiB")
	}
	if t := p.TLS; t != nil {
		if t.CertFile == "" {
			v.fail([]string{"tls", "cert_file"}, "is required when tls is set")
		}
		if t.KeyFile == "" {
			v.fail([]string{"tls", "key_file"}, "is required when tls is set")
		}
	}
	if u := p.Alerts.WebhookURL; u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		v.fail([]string{"alerts", "webhook_url"}, "must be an http:// or https:// URL")
	}
	if p.Alerts.WebhookURL != "" && p.Alerts.WebhookURLEnv != "" {
		v.fail([]string{"alerts", "webhook_url_env"}, "set webhook_url or webhook_url_env, not both")
	}
	if !oneOf(p.Alerts.OnCanary, OnCanaryAlert, OnCanaryAlertAndBlock) {
		v.fail([]string{"alerts", "on_canary"}, "must be alert or alert_and_block, got %q", p.Alerts.OnCanary)
	}
	if d := p.Canary.EmailDomain; d == "" {
		v.fail([]string{"canary", "email_domain"}, "is required (a domain you control)")
	} else if strings.ContainsAny(d, "@ /") || !strings.Contains(d, ".") {
		v.fail([]string{"canary", "email_domain"}, "must be a bare domain such as canary.example.org")
	}
	if p.Postgres == nil && p.Mongo == nil {
		v.fail([]string{"postgres"}, "at least one of postgres or mongo must be configured")
	}

	known := map[string]bool{}
	if p.Postgres != nil {
		p.validatePostgres(v, known)
	}
	if p.Mongo != nil {
		p.validateMongo(v, known)
	}

	for _, name := range sortedKeys(p.Callers) {
		c := p.Callers[name]
		base := []string{"callers", name}
		if !validView(c.Default) {
			v.fail(append(base, "default"), "must be plaintext, masked or ciphertext, got %q", c.Default)
		}
		for _, fk := range sortedKeys(c.Fields) {
			if !validView(c.Fields[fk]) {
				v.fail(append(base, "fields", fk), "must be plaintext, masked or ciphertext, got %q", c.Fields[fk])
			}
			if !known[fk] {
				v.fail(append(base, "fields", fk), "is not a protected field in this policy")
			}
		}
		if c.MaxDecryptsPerMinute < 0 {
			v.fail(append(base, "max_decrypts_per_minute"), "must not be negative")
		}
		if c.OnLimit != "" && !oneOf(c.OnLimit, OnLimitBlock, OnLimitAlert) {
			v.fail(append(base, "on_limit"), "must be block or alert, got %q", c.OnLimit)
		}
	}
}

func validView(x View) bool {
	return oneOf(string(x), string(ViewPlaintext), string(ViewMasked), string(ViewCiphertext))
}

func (p *Policy) validatePostgres(v *validator, known map[string]bool) {
	pg := p.Postgres
	if pg.Listen == "" {
		v.fail([]string{"postgres", "listen"}, "is required")
	}
	if pg.Upstream == "" {
		v.fail([]string{"postgres", "upstream"}, "is required")
	}
	for _, tname := range sortedKeys(pg.Tables) {
		t := pg.Tables[tname]
		base := []string{"postgres", "tables", tname}
		parts := strings.Split(tname, ".")
		if len(parts) != 2 || !validIdent(parts[0]) || !validIdent(parts[1]) {
			v.fail(base, "table must be written schema.table with plain lower-case identifiers")
			continue
		}
		if t == nil {
			v.fail(base, "table needs primary_key and columns")
			continue
		}
		if !validIdent(t.PrimaryKey) {
			v.fail(append(base, "primary_key"), "is required and must be a plain lower-case identifier")
		}
		if len(t.Columns) == 0 {
			v.fail(append(base, "columns"), "at least one column is required")
		}
		for _, cname := range sortedKeys(t.Columns) {
			cb := append(append([]string{}, base...), "columns", cname)
			if !validIdent(cname) || strings.HasSuffix(cname, BidxSuffix) {
				v.fail(cb, "column must be a plain lower-case identifier not ending in %s", BidxSuffix)
				continue
			}
			if cname == t.PrimaryKey {
				v.fail(cb, "the primary key cannot be a protected column")
			}
			validateField(v, cb, t.Columns[cname])
			known[tname+"."+cname] = true
		}
	}
}

func (p *Policy) validateMongo(v *validator, known map[string]bool) {
	m := p.Mongo
	if m.Listen == "" {
		v.fail([]string{"mongo", "listen"}, "is required")
	}
	if m.Upstream == "" {
		v.fail([]string{"mongo", "upstream"}, "is required")
	}
	for _, cname := range sortedKeys(m.Collections) {
		c := m.Collections[cname]
		base := []string{"mongo", "collections", cname}
		db, coll, ok := strings.Cut(cname, ".")
		if !ok || db == "" || coll == "" || strings.ContainsAny(db, "$ /\\") || strings.Contains(coll, "$") {
			v.fail(base, "collection must be written db.collection")
			continue
		}
		if c == nil || len(c.Fields) == 0 {
			v.fail(append(base, "fields"), "at least one field is required")
			continue
		}
		paths := sortedKeys(c.Fields)
		for _, path := range paths {
			fb := append(append([]string{}, base...), "fields", path)
			if !validPath(path) {
				v.fail(fb, "field path must be dotted names without $, empty parts or a %s suffix", BidxSuffix)
				continue
			}
			if path == "_id" || strings.HasPrefix(path, "_id.") {
				v.fail(fb, "_id cannot be protected")
			}
			for _, other := range paths {
				if other != path && strings.HasPrefix(other, path+".") {
					v.fail(fb, "protected path is a prefix of protected path %q", other)
				}
			}
			validateField(v, fb, c.Fields[path])
			if known[cname+"."+path] {
				// Keys and AAD derive from "<namespace>.<field>", so two
				// fields with the same full name would share keys and
				// ciphertext would move between them undetected.
				v.fail(fb, "has the same full name (%s) as another protected field, so it would share its keys; rename one of them", cname+"."+path)
			}
			known[cname+"."+path] = true
		}
	}
}

func validateField(v *validator, base []string, f *Field) {
	if f == nil {
		v.fail(base, "field options are required")
		return
	}
	if !f.Encrypt {
		v.fail(append(base, "encrypt"), "must be true; only encrypted fields are supported")
	}
	if !oneOf(f.Normalize, NormalizeNone, NormalizeLowerTrim, NormalizeDigitsOnly) {
		v.fail(append(base, "normalize"), "must be none, lower_trim or digits_only, got %q", f.Normalize)
	}
	if f.Normalize != NormalizeNone && !f.BlindIndex {
		v.fail(append(base, "normalize"), "only applies when blind_index is true")
	}
	if !oneOf(f.Mask, MaskEmail, MaskLast4, MaskInitials, MaskRedact) {
		v.fail(append(base, "mask"), "must be email, last4, initials or redact, got %q", f.Mask)
	}
}

func validIdent(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func validPath(p string) bool {
	if strings.HasSuffix(p, BidxSuffix) || strings.Contains(p, "$") {
		return false
	}
	for _, part := range strings.Split(p, ".") {
		if part == "" {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Caller returns the rule for a database user, falling back to "*".
func (p *Policy) Caller(user string) CallerRule {
	if c, ok := p.Callers[user]; ok {
		return c
	}
	return p.Callers["*"]
}

// ViewFor returns what user sees for the fully qualified field key.
func (p *Policy) ViewFor(user, fieldKey string) View {
	c := p.Caller(user)
	if v, ok := c.Fields[fieldKey]; ok {
		return v
	}
	return c.Default
}

// CallerName returns the rule name that applies to user ("*" for unknown users).
func (p *Policy) CallerName(user string) string {
	if _, ok := p.Callers[user]; ok {
		return user
	}
	return "*"
}

// PGTable returns the protected table schema.table, or nil.
func (p *Policy) PGTable(schema, table string) *Table {
	if p.Postgres == nil {
		return nil
	}
	return p.Postgres.Tables[schema+"."+table]
}

// MongoCollection returns the protected collection db.coll, or nil.
func (p *Policy) MongoCollection(db, coll string) *Collection {
	if p.Mongo == nil {
		return nil
	}
	return p.Mongo.Collections[db+"."+coll]
}

// PGFields lists every protected PostgreSQL column in a stable order.
func (p *Policy) PGFields() []FieldRef {
	var out []FieldRef
	if p.Postgres == nil {
		return out
	}
	for _, tn := range sortedKeys(p.Postgres.Tables) {
		t := p.Postgres.Tables[tn]
		for _, cn := range sortedKeys(t.Columns) {
			out = append(out, FieldRef{Namespace: tn, Name: cn, Field: t.Columns[cn]})
		}
	}
	return out
}

// MongoFields lists every protected MongoDB path in a stable order.
func (p *Policy) MongoFields() []FieldRef {
	var out []FieldRef
	if p.Mongo == nil {
		return out
	}
	for _, cn := range sortedKeys(p.Mongo.Collections) {
		c := p.Mongo.Collections[cn]
		for _, path := range sortedKeys(c.Fields) {
			out = append(out, FieldRef{Namespace: cn, Name: path, Field: c.Fields[path]})
		}
	}
	return out
}

// SortedKeys returns map keys in sorted order.
func SortedKeys[V any](m map[string]V) []string { return sortedKeys(m) }
