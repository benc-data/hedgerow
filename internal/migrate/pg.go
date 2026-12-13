package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

const metaTable = "field_protection_meta"

// PGTables returns the protected tables to act on: all of them, or the
// one named by filter.
func (e *Env) PGTables(filter string) ([]string, error) {
	if e.Policy.Postgres == nil {
		return nil, errors.New("policy has no postgres section")
	}
	if filter != "" {
		if e.Policy.Postgres.Tables[filter] == nil {
			return nil, fmt.Errorf("table %s is not in the policy", filter)
		}
		return []string{filter}, nil
	}
	return policy.SortedKeys(e.Policy.Postgres.Tables), nil
}

func qident(ns string) string {
	schema, table, _ := strings.Cut(ns, ".")
	return pgx.Identifier{schema, table}.Sanitize()
}

func qcol(c string) string { return pgx.Identifier{c}.Sanitize() }

func (e *Env) pgRefs(ns string) []policy.FieldRef {
	t := e.Policy.Postgres.Tables[ns]
	out := make([]policy.FieldRef, 0, len(t.Columns))
	for _, c := range policy.SortedKeys(t.Columns) {
		out = append(out, policy.FieldRef{Namespace: ns, Name: c, Field: t.Columns[c]})
	}
	return out
}

func bidxIndexName(ns, col string) string {
	_, table, _ := strings.Cut(ns, ".")
	n := "fv_" + table + "_" + col + "_bidx"
	if len(n) > 63 {
		n = n[:63]
	}
	return n
}

type uniqueDef struct {
	Kind string `json:"kind"` // constraint or index
	Name string `json:"name"`
	Def  string `json:"def"`
}

// ---------------------------------------------------------------------------
// prepare

// PGPrepare records original types and constraints, widens protected
// columns to text, adds blind-index columns and indexes, and moves unique
// constraints to the blind index.
func PGPrepare(ctx context.Context, env *Env, conn *pgx.Conn, filter string) error {
	tables, err := env.PGTables(filter)
	if err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS `+metaTable+` (
		table_name text NOT NULL,
		column_name text NOT NULL,
		original_type text NOT NULL,
		uniques jsonb NOT NULL DEFAULT '[]',
		PRIMARY KEY (table_name, column_name))`); err != nil {
		return fmt.Errorf("create %s: %w", metaTable, err)
	}
	for _, ns := range tables {
		for _, ref := range env.pgRefs(ns) {
			if err := prepareColumn(ctx, env, conn, ref); err != nil {
				return fmt.Errorf("prepare %s: %w", ref.Key(), err)
			}
		}
		env.printf("prepare: %s ready\n", ns)
	}
	return nil
}

func prepareColumn(ctx context.Context, env *Env, conn *pgx.Conn, ref policy.FieldRef) error {
	tbl, col := qident(ref.Namespace), qcol(ref.Name)
	var curType string
	err := conn.QueryRow(ctx, `SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a
		WHERE a.attrelid = $1::regclass AND a.attname = $2 AND NOT a.attisdropped`, tbl, ref.Name).Scan(&curType)
	if err != nil {
		return fmt.Errorf("column lookup: %w", err)
	}

	var uniques []uniqueDef
	var metaJSON []byte
	err = conn.QueryRow(ctx, `SELECT uniques FROM `+metaTable+` WHERE table_name = $1 AND column_name = $2`, ref.Namespace, ref.Name).Scan(&metaJSON)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		uniques, err = singleColumnUniques(ctx, conn, tbl, ref.Name)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(uniques)
		if _, err := conn.Exec(ctx, `INSERT INTO `+metaTable+` (table_name, column_name, original_type, uniques) VALUES ($1, $2, $3, $4)`,
			ref.Namespace, ref.Name, curType, b); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(metaJSON, &uniques); err != nil {
			return err
		}
	}
	if multi, _ := multiColumnUniques(ctx, conn, tbl, ref.Name); multi > 0 {
		env.printf("prepare: warning: %s is part of %d multi-column unique constraint(s); they will compare ciphertext\n", ref.Key(), multi)
	}

	if curType != "text" {
		if _, err := conn.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s TYPE text`, tbl, col)); err != nil {
			return fmt.Errorf("widen to text: %w", err)
		}
		env.printf("prepare: %s widened from %s to text\n", ref.Key(), curType)
	}
	if !ref.Field.BlindIndex {
		if len(uniques) > 0 {
			env.printf("prepare: warning: %s has a unique constraint but no blind index; uniqueness will compare ciphertext\n", ref.Key())
		}
		return nil
	}
	bcol := qcol(ref.Name + policy.BidxSuffix)
	if _, err := conn.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s ADD COLUMN IF NOT EXISTS %s text`, tbl, bcol)); err != nil {
		return fmt.Errorf("add blind-index column: %w", err)
	}
	idx := bidxIndexName(ref.Namespace, ref.Name)
	schema, _, _ := strings.Cut(ref.Namespace, ".")
	var valid *bool
	_ = conn.QueryRow(ctx, `SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relname = $1 AND n.nspname = $2`, idx, schema).Scan(&valid)
	if valid != nil && !*valid {
		if _, err := conn.Exec(ctx, fmt.Sprintf(`DROP INDEX CONCURRENTLY IF EXISTS %s`, pgx.Identifier{schema, idx}.Sanitize())); err != nil {
			return err
		}
	}
	unique := ""
	if len(uniques) > 0 {
		unique = "UNIQUE "
	}
	if _, err := conn.Exec(ctx, fmt.Sprintf(`CREATE %sINDEX CONCURRENTLY IF NOT EXISTS %s ON %s (%s)`, unique, qcol(idx), tbl, bcol)); err != nil {
		return fmt.Errorf("create blind-index index: %w", err)
	}
	for _, u := range uniques {
		switch u.Kind {
		case "constraint":
			_, err = conn.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s DROP CONSTRAINT IF EXISTS %s`, tbl, qcol(u.Name)))
		default:
			_, err = conn.Exec(ctx, fmt.Sprintf(`DROP INDEX CONCURRENTLY IF EXISTS %s`, pgx.Identifier{schema, u.Name}.Sanitize()))
		}
		if err != nil {
			return fmt.Errorf("move unique constraint: %w", err)
		}
	}
	if len(uniques) > 0 {
		env.printf("prepare: %s uniqueness moved to %s\n", ref.Key(), idx)
	}
	return nil
}

func singleColumnUniques(ctx context.Context, conn *pgx.Conn, tbl, col string) ([]uniqueDef, error) {
	rows, err := conn.Query(ctx, `
		SELECT ic.relname, con.conname, pg_get_indexdef(i.indexrelid), pg_get_constraintdef(con.oid)
		FROM pg_index i
		JOIN pg_class ic ON ic.oid = i.indexrelid
		JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
		LEFT JOIN pg_constraint con ON con.conindid = i.indexrelid AND con.contype = 'u'
		WHERE i.indrelid = $1::regclass AND i.indisunique AND NOT i.indisprimary
		  AND i.indnatts = 1 AND i.indexprs IS NULL AND a.attname = $2
		ORDER BY 1`, tbl, col)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uniqueDef
	for rows.Next() {
		var idx string
		var conname, idxdef, condef *string
		if err := rows.Scan(&idx, &conname, &idxdef, &condef); err != nil {
			return nil, err
		}
		if conname != nil && condef != nil {
			out = append(out, uniqueDef{Kind: "constraint", Name: *conname, Def: *condef})
		} else if idxdef != nil {
			out = append(out, uniqueDef{Kind: "index", Name: idx, Def: *idxdef})
		}
	}
	return out, rows.Err()
}

func multiColumnUniques(ctx context.Context, conn *pgx.Conn, tbl, col string) (int, error) {
	var n int
	err := conn.QueryRow(ctx, `
		SELECT count(*) FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
		WHERE i.indrelid = $1::regclass AND i.indisunique AND i.indnatts > 1 AND a.attname = $2`, tbl, col).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// backfill

// BackfillOptions tunes backfill and rollback.
type BackfillOptions struct {
	Batch int
	Pause time.Duration
}

func (o BackfillOptions) norm() BackfillOptions {
	if o.Batch <= 0 {
		o.Batch = 500
	}
	return o
}

func pkOf(env *Env, ns string) string { return env.Policy.Postgres.Tables[ns].PrimaryKey }

// pendingWhere selects rows with plaintext values or missing blind indexes.
func pendingWhere(refs []policy.FieldRef) string {
	var parts []string
	for _, r := range refs {
		parts = append(parts, isPlainSQL(qcol(r.Name)))
		if r.Field.BlindIndex {
			parts = append(parts, fmt.Sprintf("(%s IS NOT NULL AND %s IS NULL)", qcol(r.Name), qcol(r.Name+policy.BidxSuffix)))
		}
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// PGBackfill encrypts plaintext values in primary-key order. Each update
// applies only if the row still holds what was read, so concurrent writes
// through the proxy are never lost; skipped rows are retried in a later pass.
func PGBackfill(ctx context.Context, env *Env, conn *pgx.Conn, filter string, opts BackfillOptions) error {
	opts = opts.norm()
	tables, err := env.PGTables(filter)
	if err != nil {
		return err
	}
	for _, ns := range tables {
		if err := backfillTable(ctx, env, conn, ns, opts); err != nil {
			return fmt.Errorf("backfill %s: %w", ns, err)
		}
	}
	return nil
}

func backfillTable(ctx context.Context, env *Env, conn *pgx.Conn, ns string, opts BackfillOptions) error {
	refs := env.pgRefs(ns)
	tbl, pk := qident(ns), qcol(pkOf(env, ns))
	where := pendingWhere(refs)
	var total int64
	if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, tbl, where)).Scan(&total); err != nil {
		return err
	}
	prog := newProgress(env, "backfill "+ns, total)
	keys := make([]*crypto.FieldKeys, len(refs))
	for i, r := range refs {
		fk, err := env.fieldKeys(r)
		if err != nil {
			return err
		}
		keys[i] = fk
	}

	var selCols []string
	for _, r := range refs {
		selCols = append(selCols, qcol(r.Name))
		if r.Field.BlindIndex {
			selCols = append(selCols, qcol(r.Name+policy.BidxSuffix))
		}
	}
	for pass := 1; pass <= 50; pass++ {
		var last any
		passUpdated, passConflicts := 0, 0
		for {
			q := fmt.Sprintf(`SELECT %s, %s FROM %s WHERE %s`, pk, strings.Join(selCols, ", "), tbl, where)
			args := []any{}
			if last != nil {
				q += fmt.Sprintf(` AND %s > $1`, pk)
				args = append(args, last)
			}
			q += fmt.Sprintf(` ORDER BY %s LIMIT %d`, pk, opts.Batch)
			rows, err := conn.Query(ctx, q, args...)
			if err != nil {
				return err
			}
			type rowData struct {
				pk   any
				vals []*string
			}
			var batch []rowData
			for rows.Next() {
				vals := make([]*string, len(selCols))
				dest := []any{new(any)}
				for i := range vals {
					dest = append(dest, &vals[i])
				}
				if err := rows.Scan(dest...); err != nil {
					rows.Close()
					return err
				}
				batch = append(batch, rowData{pk: *(dest[0].(*any)), vals: vals})
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if len(batch) == 0 {
				break
			}

			b := &pgx.Batch{}
			for _, row := range batch {
				var sets, conds []string
				args := []any{row.pk}
				conds = append(conds, fmt.Sprintf("%s = $1", pk))
				k := 0
				for i, r := range refs {
					old := row.vals[k]
					var oldBidx *string
					if r.Field.BlindIndex {
						oldBidx = row.vals[k+1]
					}
					k++
					if r.Field.BlindIndex {
						k++
					}
					if old == nil {
						continue
					}
					args = append(args, *old)
					conds = append(conds, fmt.Sprintf("%s = $%d", qcol(r.Name), len(args)))
					plain := *old
					if crypto.IsEnvelope(*old) {
						if !r.Field.BlindIndex || oldBidx != nil {
							continue
						}
						pt, _, err := keys[i].Decrypt(*old)
						if err != nil {
							return fmt.Errorf("value in %s failed authentication; refusing to continue", r.Key())
						}
						plain = pt
					} else {
						env, err := keys[i].Encrypt(plain)
						if err != nil {
							return err
						}
						args = append(args, env)
						sets = append(sets, fmt.Sprintf("%s = $%d", qcol(r.Name), len(args)))
					}
					if r.Field.BlindIndex {
						args = append(args, keys[i].BlindIndex(plain))
						sets = append(sets, fmt.Sprintf("%s = $%d", qcol(r.Name+policy.BidxSuffix), len(args)))
					}
				}
				if len(sets) == 0 {
					continue
				}
				b.Queue(fmt.Sprintf(`UPDATE %s SET %s WHERE %s`, tbl, strings.Join(sets, ", "), strings.Join(conds, " AND ")), args...)
			}
			updated, err := runBatch(ctx, conn, b)
			if err != nil {
				return err
			}
			passUpdated += updated
			passConflicts += b.Len() - updated
			prog.add(int64(updated))
			last = batch[len(batch)-1].pk
			if opts.Pause > 0 {
				time.Sleep(opts.Pause)
			}
		}
		var remaining int64
		if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, tbl, where)).Scan(&remaining); err != nil {
			return err
		}
		if remaining == 0 {
			prog.finish()
			return nil
		}
		env.printf("backfill %s: pass %d done (%d updated, %d skipped by concurrent writes); %d rows left, starting another pass\n",
			ns, pass, passUpdated, passConflicts, remaining)
	}
	return errors.New("plaintext rows keep appearing; are writers bypassing the proxy?")
}

// runBatch executes a batch in one transaction and returns rows affected.
func runBatch(ctx context.Context, conn *pgx.Conn, b *pgx.Batch) (int, error) {
	if b.Len() == 0 {
		return 0, nil
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	res := tx.SendBatch(ctx, b)
	n := 0
	for i := 0; i < b.Len(); i++ {
		ct, err := res.Exec()
		if err != nil {
			_ = res.Close()
			return 0, err
		}
		n += int(ct.RowsAffected())
	}
	if err := res.Close(); err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// ---------------------------------------------------------------------------
// verify

// VerifyReport summarises verification for one table or collection.
type VerifyReport struct {
	Namespace       string
	Plaintext       int64
	MissingBidx     int64
	Sampled         int
	DecryptFailures int
	BidxMismatches  int
	Canaries        int
}

// OK reports whether verification passed.
func (r VerifyReport) OK() bool {
	return r.Plaintext == 0 && r.MissingBidx == 0 && r.DecryptFailures == 0 && r.BidxMismatches == 0
}

func (e *Env) printReport(r VerifyReport) {
	status := "OK"
	if !r.OK() {
		status = "FAILED"
	}
	e.printf("verify %s: plaintext=%d missing_bidx=%d sampled=%d decrypt_failures=%d bidx_mismatches=%d %s\n",
		r.Namespace, r.Plaintext, r.MissingBidx, r.Sampled, r.DecryptFailures, r.BidxMismatches, status)
}

// PGVerify checks that no plaintext remains and that a random sample
// decrypts and matches its blind index.
func PGVerify(ctx context.Context, env *Env, conn *pgx.Conn, filter string, sample int) ([]VerifyReport, error) {
	tables, err := env.PGTables(filter)
	if err != nil {
		return nil, err
	}
	var reports []VerifyReport
	for _, ns := range tables {
		refs := env.pgRefs(ns)
		tbl := qident(ns)
		r := VerifyReport{Namespace: ns}
		var sel []string
		for _, ref := range refs {
			var n int64
			if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, tbl, isPlainSQL(qcol(ref.Name)))).Scan(&n); err != nil {
				return nil, err
			}
			r.Plaintext += n
			sel = append(sel, qcol(ref.Name))
			if ref.Field.BlindIndex {
				if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s IS NOT NULL AND %s IS NULL`,
					tbl, qcol(ref.Name), qcol(ref.Name+policy.BidxSuffix))).Scan(&n); err != nil {
					return nil, err
				}
				r.MissingBidx += n
				sel = append(sel, qcol(ref.Name+policy.BidxSuffix))
			}
		}
		rows, err := conn.Query(ctx, fmt.Sprintf(`SELECT %s FROM %s ORDER BY random() LIMIT %d`, strings.Join(sel, ", "), tbl, sample))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			vals := make([]*string, len(sel))
			dest := make([]any, len(sel))
			for i := range vals {
				dest[i] = &vals[i]
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return nil, err
			}
			r.Sampled++
			k := 0
			for _, ref := range refs {
				v := vals[k]
				var b *string
				if ref.Field.BlindIndex {
					b = vals[k+1]
					k++
				}
				k++
				checkValue(env, ref, v, b, &r)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		env.printReport(r)
		reports = append(reports, r)
	}
	return reports, nil
}

func checkValue(env *Env, ref policy.FieldRef, v, b *string, r *VerifyReport) {
	if v == nil || !crypto.IsEnvelope(*v) {
		return
	}
	fk, err := env.fieldKeys(ref)
	if err != nil {
		r.DecryptFailures++
		return
	}
	pt, canary, err := fk.Decrypt(*v)
	if err != nil {
		r.DecryptFailures++
		return
	}
	if canary {
		r.Canaries++
	}
	if ref.Field.BlindIndex && (b == nil || !crypto.BlindIndexEqual(*b, fk.BlindIndex(pt))) {
		r.BidxMismatches++
	}
}

// ---------------------------------------------------------------------------
// rollback

// RollbackOptions tunes rollback.
type RollbackOptions struct {
	BackfillOptions
	KeepDecoys bool // keep canary rows as plaintext instead of deleting them
}

// PGRollback decrypts every value, drops blind-index columns and indexes,
// and restores the original types and constraints.
func PGRollback(ctx context.Context, env *Env, conn *pgx.Conn, filter string, opts RollbackOptions) error {
	opts.BackfillOptions = opts.norm()
	tables, err := env.PGTables(filter)
	if err != nil {
		return err
	}
	var hasMeta bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, metaTable).Scan(&hasMeta); err != nil {
		return err
	}
	for _, ns := range tables {
		if err := decryptTable(ctx, env, conn, ns, opts); err != nil {
			return fmt.Errorf("rollback %s: %w", ns, err)
		}
		if !hasMeta {
			continue
		}
		for _, ref := range env.pgRefs(ns) {
			if err := restoreColumn(ctx, env, conn, ref); err != nil {
				return fmt.Errorf("rollback %s: %w", ref.Key(), err)
			}
		}
		env.printf("rollback: %s restored\n", ns)
	}
	if hasMeta {
		var left int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM `+metaTable).Scan(&left); err == nil && left == 0 {
			_, _ = conn.Exec(ctx, `DROP TABLE `+metaTable)
		}
	}
	return nil
}

func decryptTable(ctx context.Context, env *Env, conn *pgx.Conn, ns string, opts RollbackOptions) error {
	refs := env.pgRefs(ns)
	tbl, pk := qident(ns), qcol(pkOf(env, ns))
	var conds []string
	var sel []string
	for _, r := range refs {
		conds = append(conds, fmt.Sprintf("left(%s, %d) = '%s'", qcol(r.Name), len(crypto.Prefix), crypto.Prefix))
		sel = append(sel, qcol(r.Name))
	}
	where := "(" + strings.Join(conds, " OR ") + ")"
	var total int64
	if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, tbl, where)).Scan(&total); err != nil {
		return err
	}
	prog := newProgress(env, "rollback "+ns, total)
	deleted := 0
	for pass := 1; pass <= 50; pass++ {
		var last any
		for {
			q := fmt.Sprintf(`SELECT %s, %s FROM %s WHERE %s`, pk, strings.Join(sel, ", "), tbl, where)
			args := []any{}
			if last != nil {
				q += fmt.Sprintf(` AND %s > $1`, pk)
				args = append(args, last)
			}
			q += fmt.Sprintf(` ORDER BY %s LIMIT %d`, pk, opts.Batch)
			rows, err := conn.Query(ctx, q, args...)
			if err != nil {
				return err
			}
			type rowData struct {
				pk   any
				vals []*string
			}
			var batch []rowData
			for rows.Next() {
				vals := make([]*string, len(sel))
				dest := []any{new(any)}
				for i := range vals {
					dest = append(dest, &vals[i])
				}
				if err := rows.Scan(dest...); err != nil {
					rows.Close()
					return err
				}
				batch = append(batch, rowData{pk: *(dest[0].(*any)), vals: vals})
			}
			rows.Close()
			if len(batch) == 0 {
				break
			}
			b := &pgx.Batch{}
			for _, row := range batch {
				var cols, envs, plains []string
				isCanary := false
				for i, r := range refs {
					v := row.vals[i]
					if v == nil || !crypto.IsEnvelope(*v) {
						continue
					}
					fk, err := env.fieldKeys(r)
					if err != nil {
						return err
					}
					pt, canary, err := fk.Decrypt(*v)
					if err != nil {
						return fmt.Errorf("a value in %s failed authentication; nothing decrypted for that row", r.Key())
					}
					isCanary = isCanary || canary
					cols, envs, plains = append(cols, qcol(r.Name)), append(envs, *v), append(plains, pt)
				}
				if len(cols) == 0 {
					continue
				}
				// Each change applies only if the row still holds the ciphertext read.
				args := []any{row.pk}
				var cas, sets []string
				for i, c := range cols {
					args = append(args, envs[i])
					cas = append(cas, fmt.Sprintf("%s = $%d", c, len(args)))
				}
				if isCanary && !opts.KeepDecoys {
					b.Queue(fmt.Sprintf(`DELETE FROM %s WHERE %s = $1 AND %s`, tbl, pk, strings.Join(cas, " AND ")), args...)
					deleted++
					continue
				}
				for i, c := range cols {
					args = append(args, plains[i])
					sets = append(sets, fmt.Sprintf("%s = $%d", c, len(args)))
				}
				b.Queue(fmt.Sprintf(`UPDATE %s SET %s WHERE %s = $1 AND %s`, tbl, strings.Join(sets, ", "), pk, strings.Join(cas, " AND ")), args...)
			}
			n, err := runBatch(ctx, conn, b)
			if err != nil {
				return err
			}
			prog.add(int64(n))
			last = batch[len(batch)-1].pk
			if opts.Pause > 0 {
				time.Sleep(opts.Pause)
			}
		}
		var remaining int64
		if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, tbl, where)).Scan(&remaining); err != nil {
			return err
		}
		if remaining == 0 {
			prog.finish()
			if deleted > 0 {
				env.printf("rollback %s: removed %d canary rows\n", ns, deleted)
			}
			return nil
		}
		env.printf("rollback %s: %d encrypted rows left after pass %d; is the proxy still in enforce mode?\n", ns, remaining, pass)
	}
	return errors.New("encrypted rows keep appearing; switch the proxy to observe mode before rollback")
}

func restoreColumn(ctx context.Context, env *Env, conn *pgx.Conn, ref policy.FieldRef) error {
	var origType string
	var uj []byte
	err := conn.QueryRow(ctx, `SELECT original_type, uniques FROM `+metaTable+` WHERE table_name = $1 AND column_name = $2`, ref.Namespace, ref.Name).Scan(&origType, &uj)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var uniques []uniqueDef
	_ = json.Unmarshal(uj, &uniques)
	tbl, col := qident(ref.Namespace), qcol(ref.Name)
	schema, _, _ := strings.Cut(ref.Namespace, ".")
	if _, err := conn.Exec(ctx, fmt.Sprintf(`DROP INDEX CONCURRENTLY IF EXISTS %s`, pgx.Identifier{schema, bidxIndexName(ref.Namespace, ref.Name)}.Sanitize())); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s DROP COLUMN IF EXISTS %s`, tbl, qcol(ref.Name+policy.BidxSuffix))); err != nil {
		return err
	}
	if origType != "text" {
		if _, err := conn.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s TYPE %s USING %s::%s`, tbl, col, origType, col, origType)); err != nil {
			return fmt.Errorf("restore type %s: %w", origType, err)
		}
	}
	for _, u := range uniques {
		var exists bool
		switch u.Kind {
		case "constraint":
			_ = conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = $1::regclass AND conname = $2)`, tbl, u.Name).Scan(&exists)
			if !exists {
				_, err = conn.Exec(ctx, fmt.Sprintf(`ALTER TABLE %s ADD CONSTRAINT %s %s`, tbl, qcol(u.Name), u.Def))
			}
		default:
			_ = conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, pgx.Identifier{schema, u.Name}.Sanitize()).Scan(&exists)
			if !exists {
				_, err = conn.Exec(ctx, u.Def)
			}
		}
		if err != nil {
			return fmt.Errorf("restore unique constraint %s: %w", u.Name, err)
		}
	}
	_, err = conn.Exec(ctx, `DELETE FROM `+metaTable+` WHERE table_name = $1 AND column_name = $2`, ref.Namespace, ref.Name)
	return err
}

// ---------------------------------------------------------------------------
// scan

// PGScan samples text columns of every user table and flags likely
// personal data. It returns findings and each table's primary key.
func PGScan(ctx context.Context, conn *pgx.Conn, sample int) ([]Finding, map[string]string, error) {
	rows, err := conn.Query(ctx, `
		SELECT n.nspname || '.' || c.relname, a.attname
		FROM pg_attribute a
		JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
		  AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
		  AND c.relname <> 'field_protection_meta' AND a.attname NOT LIKE '%\_\_bidx'
		  AND a.atttypid IN ('text'::regtype, 'varchar'::regtype, 'bpchar'::regtype)
		ORDER BY 1, a.attnum`)
	if err != nil {
		return nil, nil, err
	}
	cols := map[string][]string{}
	var order []string
	for rows.Next() {
		var ns, col string
		if err := rows.Scan(&ns, &col); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if _, ok := cols[ns]; !ok {
			order = append(order, ns)
		}
		cols[ns] = append(cols[ns], col)
	}
	rows.Close()

	pks := map[string]string{}
	pkRows, err := conn.Query(ctx, `
		SELECT n.nspname || '.' || c.relname, min(a.attname), count(*)
		FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
		WHERE i.indisprimary GROUP BY 1`)
	if err != nil {
		return nil, nil, err
	}
	for pkRows.Next() {
		var ns, col string
		var n int
		if err := pkRows.Scan(&ns, &col, &n); err == nil && n == 1 {
			pks[ns] = col
		}
	}
	pkRows.Close()

	var findings []Finding
	for _, ns := range order {
		names := cols[ns]
		var sel []string
		for _, c := range names {
			sel = append(sel, qcol(c))
		}
		r, err := conn.Query(ctx, fmt.Sprintf(`SELECT %s FROM %s LIMIT %d`, strings.Join(sel, ", "), qident(ns), sample))
		if err != nil {
			return nil, nil, err
		}
		tallies := make([]tally, len(names))
		for r.Next() {
			vals := make([]*string, len(names))
			dest := make([]any, len(names))
			for i := range vals {
				dest[i] = &vals[i]
			}
			if err := r.Scan(dest...); err != nil {
				r.Close()
				return nil, nil, err
			}
			for i, v := range vals {
				if v != nil && !crypto.IsEnvelope(*v) {
					tallies[i].add(*v)
				}
			}
		}
		r.Close()
		for i, c := range names {
			if c == pks[ns] {
				continue
			}
			if f, ok := tallies[i].finding(ns, c); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings, pks, nil
}
