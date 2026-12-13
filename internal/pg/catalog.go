package pg

import (
	"context"
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/benc-data/hedgerow/internal/policy"
)

// Text-like type OIDs whose binary format is the raw UTF-8 bytes.
const (
	oidText    = 25
	oidVarchar = 1043
	oidBpchar  = 1042
	oidName    = 19
	oidUnknown = 705
)

func textLike(oid uint32) bool {
	switch oid {
	case 0, oidText, oidVarchar, oidBpchar, oidName, oidUnknown:
		return true
	}
	return false
}

type colInfo struct {
	ref  policy.FieldRef
	bidx bool
}

type catalogSnapshot struct {
	database string
	cols     map[uint64]colInfo
	columns  map[string][]string // table -> column names in attnum order
}

func colKey(oid uint32, attnum uint16) uint64 { return uint64(oid)<<16 | uint64(attnum) }

// Catalog maps (table OID, column number) to policy fields. It is loaded at
// startup and refreshed in the background.
type Catalog struct {
	pol  *policy.Policy
	dsn  string
	log  *slog.Logger
	snap atomic.Pointer[catalogSnapshot]
}

// NewCatalog creates an empty catalog; call Load before use.
func NewCatalog(pol *policy.Policy, dsn string, log *slog.Logger) *Catalog {
	c := &Catalog{pol: pol, dsn: dsn, log: log}
	c.snap.Store(&catalogSnapshot{cols: map[uint64]colInfo{}, columns: map[string][]string{}})
	return c
}

// Lookup returns the protected column at (oid, attnum).
func (c *Catalog) Lookup(oid uint32, attnum uint16) (colInfo, bool) {
	ci, ok := c.snap.Load().cols[colKey(oid, attnum)]
	return ci, ok
}

// Database is the database the catalog describes. Table OIDs are only
// meaningful there, so the proxy serves that database alone.
func (c *Catalog) Database() string { return c.snap.Load().database }

// Columns returns a protected table's column names in order.
func (c *Catalog) Columns(ns string) []string { return c.snap.Load().columns[ns] }

// Load reads table metadata with the read-only catalog login. In enforce
// mode it refuses a policy column that is missing, not text, or lacks its
// blind-index column.
func (c *Catalog) Load(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.dsn)
	if err != nil {
		return fmt.Errorf("catalog connect: %w", err)
	}
	defer func() { _ = conn.Close(context.Background()) }()

	var dbname string
	if err := conn.QueryRow(ctx, "SELECT current_database()").Scan(&dbname); err != nil {
		return fmt.Errorf("catalog query: %w", err)
	}
	names := policy.SortedKeys(c.pol.Postgres.Tables)
	rows, err := conn.Query(ctx, `
		SELECT c.oid, n.nspname || '.' || c.relname, a.attnum, a.attname, a.atttypid
		FROM pg_attribute a
		JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE a.attnum > 0 AND NOT a.attisdropped
		  AND c.relkind IN ('r', 'p')
		  AND n.nspname || '.' || c.relname = ANY($1)
		ORDER BY 1, 3`, names)
	if err != nil {
		return fmt.Errorf("catalog query: %w", err)
	}
	type attr struct {
		oid    uint32
		attnum uint16
		typ    uint32
	}
	found := map[string]map[string]attr{}
	snap := &catalogSnapshot{database: dbname, cols: map[uint64]colInfo{}, columns: map[string][]string{}}
	for rows.Next() {
		var oid, typ uint32
		var ns, name string
		var attnum int16
		if err := rows.Scan(&oid, &ns, &attnum, &name, &typ); err != nil {
			return err
		}
		if found[ns] == nil {
			found[ns] = map[string]attr{}
		}
		found[ns][name] = attr{oid, uint16(attnum), typ}
		snap.columns[ns] = append(snap.columns[ns], name)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	enforce := c.pol.Mode == policy.ModeEnforce
	var problems []string
	for _, ns := range names {
		t := c.pol.Postgres.Tables[ns]
		cols, ok := found[ns]
		if !ok {
			problems = append(problems, fmt.Sprintf("table %s does not exist", ns))
			continue
		}
		for _, name := range policy.SortedKeys(t.Columns) {
			f := t.Columns[name]
			ref := policy.FieldRef{Namespace: ns, Name: name, Field: f}
			a, ok := cols[name]
			if !ok {
				problems = append(problems, fmt.Sprintf("column %s does not exist", ref.Key()))
				continue
			}
			if enforce && a.typ != oidText {
				problems = append(problems, fmt.Sprintf("column %s is not type text; run `%s prepare` first", ref.Key(), brand.CLI))
			}
			snap.cols[colKey(a.oid, a.attnum)] = colInfo{ref: ref}
			if b, ok := cols[name+policy.BidxSuffix]; ok {
				snap.cols[colKey(b.oid, b.attnum)] = colInfo{ref: ref, bidx: true}
			} else if f.BlindIndex && enforce {
				problems = append(problems, fmt.Sprintf("blind-index column %s%s does not exist; run `%s prepare` first", ref.Key(), policy.BidxSuffix, brand.CLI))
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("catalog check failed: %s", strings.Join(problems, "; "))
	}
	c.snap.Store(snap)
	return nil
}

// Refresh reloads the catalog every interval until ctx ends, keeping the
// previous snapshot when a reload fails.
func (c *Catalog) Refresh(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := c.Load(ctx); err != nil {
				c.log.Error("catalog refresh failed; keeping previous catalog", "err", err)
			}
		}
	}
}
