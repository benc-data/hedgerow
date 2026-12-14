// Package protect holds the per-session and per-statement logic shared by
// the PostgreSQL and MongoDB proxies: decrypting values, applying the
// caller's view, rate limits, canary detection, alerts and auditing.
package protect

import (
	"errors"
	"log/slog"
	"sort"
	"sync/atomic"

	"github.com/benc-data/hedgerow/internal/access"
	"github.com/benc-data/hedgerow/internal/alert"
	"github.com/benc-data/hedgerow/internal/audit"
	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

// Errors returned by Reveal. They name no values.
var (
	ErrLimit  = errors.New("decrypt rate limit exceeded")
	ErrTamper = errors.New("protected value failed authentication")
)

// Engine is shared by every session of a proxy process.
type Engine struct {
	Policy  *policy.Policy
	Keys    *crypto.Keyring
	Limiter *access.Limiter
	Alerts  *alert.Dispatcher
	Audit   *audit.Writer
	Log     *slog.Logger

	// PendingPlaintext counts values served that were not yet encrypted.
	PendingPlaintext atomic.Int64
}

// FieldKeys returns the derived keys for a protected field.
func (e *Engine) FieldKeys(ref policy.FieldRef) (*crypto.FieldKeys, error) {
	return e.Keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
}

// Session describes one client connection.
type Session struct {
	Engine *Engine
	Proto  string
	// User is the authenticated database user. Set it before the session
	// is shared between goroutines; afterwards use SetUser.
	User       string
	ClientAddr string
	Database   string

	user atomic.Pointer[string] // set by SetUser; overrides User
}

// SetUser records the authenticated user. It is safe to call while other
// goroutines read the session.
func (s *Session) SetUser(u string) { s.user.Store(&u) }

// UserName returns the authenticated user ("" before authentication).
func (s *Session) UserName() string {
	if u := s.user.Load(); u != nil {
		return *u
	}
	return s.User
}

// Caller returns the rule name in force for the session's user.
func (s *Session) Caller() string { return s.Engine.Policy.CallerName(s.UserName()) }

// Rule returns the caller rule in force.
func (s *Session) Rule() policy.CallerRule { return s.Engine.Policy.Caller(s.UserName()) }

// LimitExhausted reports whether the caller's decrypt budget is used up and
// the rule says to block.
func (s *Session) LimitExhausted() bool {
	r := s.Rule()
	if r.MaxDecryptsPerMinute <= 0 || r.OnLimit != policy.OnLimitBlock {
		return false
	}
	return s.Engine.Limiter.Exhausted(s.Caller(), r.MaxDecryptsPerMinute)
}

// Statement tallies one statement's decryptions.
type Statement struct {
	s           *Session
	fingerprint string
	fields      map[string]bool
	namespaces  map[string]bool
	decrypted   int
	canary      int
	alerted     map[string]bool
	blocked     bool
	// CloseConn is set when a canary hit must close the connection.
	CloseConn bool
}

// Begin starts a statement tally.
func (s *Session) Begin(fingerprint string) *Statement {
	return &Statement{s: s, fingerprint: fingerprint, fields: map[string]bool{}, namespaces: map[string]bool{}, alerted: map[string]bool{}}
}

// Fingerprint returns the statement fingerprint.
func (st *Statement) Fingerprint() string { return st.fingerprint }

// SetFingerprint replaces the fingerprint (used when it is learnt late).
func (st *Statement) SetFingerprint(fp string) { st.fingerprint = fp }

// Reveal turns a stored value into what this caller may see. It always
// authenticates envelopes so canaries are caught whatever the view.
//
// Values without the envelope prefix are plaintext awaiting backfill: they
// are served under the same view (masked, or freshly encrypted for a
// ciphertext view) so a pending value never leaks past a caller's rule.
func (st *Statement) Reveal(ref policy.FieldRef, value string) (string, error) {
	eng := st.s.Engine
	key := ref.Key()
	view := eng.Policy.ViewFor(st.s.UserName(), key)
	fk, err := eng.FieldKeys(ref)
	if err != nil {
		return "", err
	}

	var plain string
	if !crypto.IsEnvelope(value) {
		eng.PendingPlaintext.Add(1)
		if view == policy.ViewCiphertext {
			return fk.Encrypt(value)
		}
		plain = value
	} else {
		pt, canary, derr := fk.Decrypt(value)
		if derr != nil {
			st.emit(alert.KindTamper, ref, "error")
			eng.Log.Error("tampered ciphertext", "namespace", ref.Namespace, "field", ref.Name, "caller", st.s.Caller())
			return "", ErrTamper
		}
		if canary {
			st.canary++
			action := eng.Policy.Alerts.OnCanary
			if action == policy.OnCanaryAlertAndBlock {
				st.CloseConn = true
			}
			st.emit(alert.KindCanary, ref, action)
		}
		if view == policy.ViewCiphertext {
			return value, nil
		}
		plain = pt
	}

	rule := st.s.Rule()
	if rule.MaxDecryptsPerMinute > 0 && !eng.Limiter.Take(st.s.Caller(), rule.MaxDecryptsPerMinute, 1) {
		if rule.OnLimit == policy.OnLimitBlock {
			st.blocked = true
			st.emit(alert.KindRateLimit, ref, "block")
			return "", ErrLimit
		}
		st.emit(alert.KindRateLimit, ref, "alert")
	}
	st.decrypted++
	st.fields[key] = true
	st.namespaces[ref.Namespace] = true
	if view == policy.ViewMasked {
		return crypto.Mask(ref.Field.Mask, plain), nil
	}
	return plain, nil
}

func (st *Statement) emit(kind string, ref policy.FieldRef, action string) {
	id := kind + "|" + ref.Key()
	if st.alerted[id] {
		return
	}
	st.alerted[id] = true
	st.s.Engine.Alerts.Emit(alert.Event{
		Kind:        kind,
		Proto:       st.s.Proto,
		Caller:      st.s.Caller(),
		User:        st.s.UserName(),
		ClientAddr:  st.s.ClientAddr,
		Namespace:   ref.Namespace,
		Field:       ref.Name,
		Fingerprint: st.fingerprint,
		Action:      action,
	})
}

// MarkBlocked records that the statement was refused by a rate limit.
func (st *Statement) MarkBlocked() { st.blocked = true }

// Decrypted returns the number of values revealed so far.
func (st *Statement) Decrypted() int { return st.decrypted }

// Finish writes the audit record when anything was decrypted, a canary was
// hit or the statement was blocked.
func (st *Statement) Finish() {
	if st == nil || (st.decrypted == 0 && st.canary == 0 && !st.blocked) {
		return
	}
	ev := audit.Event{
		Proto:       st.s.Proto,
		Caller:      st.s.Caller(),
		User:        st.s.UserName(),
		ClientAddr:  st.s.ClientAddr,
		Database:    st.s.Database,
		Namespaces:  keys(st.namespaces),
		Fields:      keys(st.fields),
		Decrypted:   st.decrypted,
		CanaryHits:  st.canary,
		Blocked:     st.blocked,
		Fingerprint: st.fingerprint,
	}
	if err := st.s.Engine.Audit.Write(ev); err != nil {
		st.s.Engine.Log.Error("audit write failed", "err", err)
	}
	st.decrypted, st.canary, st.blocked = 0, 0, false
	st.fields, st.namespaces = map[string]bool{}, map[string]bool{}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
