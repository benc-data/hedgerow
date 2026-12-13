package decoy

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fieldveil/fieldveil/internal/crypto"
	"github.com/fieldveil/fieldveil/internal/policy"
)

// Env carries what decoy commands need.
type Env struct {
	Policy *policy.Policy
	Keys   *crypto.Keyring
	Out    io.Writer
}

func (e *Env) printf(format string, args ...any) {
	if e.Out != nil {
		_, _ = fmt.Fprintf(e.Out, format, args...)
	}
}

func splitNS(ns string) (string, string) {
	a, b, _ := strings.Cut(ns, ".")
	return a, b
}

func pgIdent(ns string) string {
	s, t := splitNS(ns)
	return pgx.Identifier{s, t}.Sanitize()
}

func qcol(c string) string { return pgx.Identifier{c}.Sanitize() }

func (e *Env) pgTable(ns string) (*policy.Table, []policy.FieldRef, error) {
	if e.Policy.Postgres == nil || e.Policy.Postgres.Tables[ns] == nil {
		return nil, nil, fmt.Errorf("table %s is not in the policy", ns)
	}
	t := e.Policy.Postgres.Tables[ns]
	var refs []policy.FieldRef
	for _, c := range policy.SortedKeys(t.Columns) {
		refs = append(refs, policy.FieldRef{Namespace: ns, Name: c, Field: t.Columns[c]})
	}
	return t, refs, nil
}

// PGPlant inserts count canary rows into ns and returns their primary keys.
func PGPlant(ctx context.Context, env *Env, conn *pgx.Conn, ns string, count int) ([]any, error) {
	t, refs, err := env.pgTable(ns)
	if err != nil {
		return nil, err
	}
	rows, err := conn.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, a.atthasdef, a.attidentity, a.attgenerated
		FROM pg_attribute a WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, pgIdent(ns))
	if err != nil {
		return nil, err
	}
	type col struct {
		name, typ           string
		notNull, hasDefault bool
		identity, generated string
	}
	var cols []col
	for rows.Next() {
		var c col
		if err := rows.Scan(&c.name, &c.typ, &c.notNull, &c.hasDefault, &c.identity, &c.generated); err != nil {
			rows.Close()
			return nil, err
		}
		cols = append(cols, c)
	}
	rows.Close()

	gen := NewGenerator(env.Policy.Canary.EmailDomain)
	var pks []any
	for i := 0; i < count; i++ {
		var names, ph []string
		var args []any
		add := func(name string, v any) {
			args = append(args, v)
			names = append(names, qcol(name))
			ph = append(ph, fmt.Sprintf("$%d", len(args)))
		}
		for _, ref := range refs {
			fk, err := env.Keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
			if err != nil {
				return nil, err
			}
			plain := gen.ProtectedValue(ref.Name, ref.Field.Mask)
			envl, err := fk.EncryptCanary(plain)
			if err != nil {
				return nil, err
			}
			add(ref.Name, envl)
			if ref.Field.BlindIndex {
				add(ref.Name+policy.BidxSuffix, fk.BlindIndex(plain))
			}
		}
		for _, c := range cols {
			if t.Columns[c.name] != nil || strings.HasSuffix(c.name, policy.BidxSuffix) || c.name == t.PrimaryKey {
				continue
			}
			if !c.notNull || c.hasDefault || c.identity != "" || c.generated != "" {
				continue
			}
			v, ok := gen.PlainValue(c.name, c.typ)
			if !ok {
				return nil, fmt.Errorf("cannot generate a value for required column %s.%s of type %s", ns, c.name, c.typ)
			}
			add(c.name, v)
		}
		var pk any
		q := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s) RETURNING %s`, pgIdent(ns), strings.Join(names, ", "), strings.Join(ph, ", "), qcol(t.PrimaryKey))
		if err := conn.QueryRow(ctx, q, args...).Scan(&pk); err != nil {
			return nil, fmt.Errorf("insert canary: %w", err)
		}
		pks = append(pks, pk)
	}
	env.printf("decoy: planted %d canary rows in %s\n", len(pks), ns)
	return pks, nil
}

// PGList returns the primary keys of rows whose protected values open
// with the canary key.
func PGList(ctx context.Context, env *Env, conn *pgx.Conn, ns string) ([]any, error) {
	t, refs, err := env.pgTable(ns)
	if err != nil {
		return nil, err
	}
	var sel, conds []string
	for _, r := range refs {
		sel = append(sel, qcol(r.Name))
		conds = append(conds, fmt.Sprintf("left(%s, %d) = '%s'", qcol(r.Name), len(crypto.Prefix), crypto.Prefix))
	}
	rows, err := conn.Query(ctx, fmt.Sprintf(`SELECT %s, %s FROM %s WHERE %s`, qcol(t.PrimaryKey), strings.Join(sel, ", "), pgIdent(ns), strings.Join(conds, " OR ")))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []any
	for rows.Next() {
		vals := make([]*string, len(refs))
		var pk any
		dest := []any{&pk}
		for i := range vals {
			dest = append(dest, &vals[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		for i, r := range refs {
			if vals[i] == nil || !crypto.IsEnvelope(*vals[i]) {
				continue
			}
			fk, err := env.Keys.For(r.Namespace, r.Name, r.Field.Normalize)
			if err != nil {
				return nil, err
			}
			if _, canary, err := fk.Decrypt(*vals[i]); err == nil && canary {
				out = append(out, pk)
				break
			}
		}
	}
	return out, rows.Err()
}

// PGRemove deletes every canary row in ns.
func PGRemove(ctx context.Context, env *Env, conn *pgx.Conn, ns string) (int, error) {
	t, _, err := env.pgTable(ns)
	if err != nil {
		return 0, err
	}
	pks, err := PGList(ctx, env, conn, ns)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, pk := range pks {
		ct, err := conn.Exec(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = $1`, pgIdent(ns), qcol(t.PrimaryKey)), pk)
		if err != nil {
			return n, err
		}
		n += int(ct.RowsAffected())
	}
	env.printf("decoy: removed %d canary rows from %s\n", n, ns)
	return n, nil
}
