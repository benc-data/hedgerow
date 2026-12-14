package pg

import (
	"container/list"
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"regexp"
	"strconv"
	"strings"
	"sync"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/benc-data/hedgerow/internal/crypto"
	"github.com/benc-data/hedgerow/internal/policy"
)

// ParamKind says how a parameter value is transformed on Bind.
type ParamKind uint8

// Parameter transforms.
const (
	ParamPass ParamKind = iota
	ParamEncrypt
	ParamBidx
)

// ParamSource describes one parameter the server receives.
type ParamSource struct {
	Src  int // 0-based index into the client's parameters
	Kind ParamKind
	Ref  policy.FieldRef
}

// Analysis is the outcome of analysing one SQL string.
type Analysis struct {
	// SQL is what to send upstream in enforce mode.
	SQL string
	// Rewritten is true when SQL differs from the input.
	Rewritten bool
	// Reject is a reason naming the column; when set, SQL raises it.
	Reject string
	// Touches is true when the statement references a protected table.
	Touches bool
	// Reads is true when the statement returns protected columns.
	Reads bool
	// Fingerprint identifies the statement shape (pg_query fingerprint).
	Fingerprint string
	// ClientParams is how many parameters the client binds.
	ClientParams int
	// Params lists the server's parameters; nil means unchanged.
	Params []ParamSource
	// Cacheable is false when the rewrite embeds fresh ciphertext.
	Cacheable bool
}

// ColumnLister returns a table's column names in attnum order, or nil.
type ColumnLister func(ns string) []string

// Analyzer parses and rewrites SQL for one policy.
type Analyzer struct {
	pol      *policy.Policy
	keys     *crypto.Keyring
	columns  ColumnLister
	relnames []string

	// Dependents, when set, returns relations that reach a protected table
	// through a view, rule or inheritance (from the catalog).
	Dependents func() map[string]string
	// Generation, when set, changes whenever the catalog is reloaded; cached
	// analyses from an earlier catalog are not reused.
	Generation func() uint64

	mu    sync.Mutex
	cache map[string]*list.Element
	lru   *list.List
	limit int
}

type cacheEntry struct {
	key string
	a   *Analysis
}

// maxCachedSQL bounds the size of a cached statement. Each entry holds the
// SQL two or three times, so without it 10,000 entries of near-limit
// messages (64 MiB) would be unbounded; large statements are rarely
// repeated anyway (bulk inserts).
const maxCachedSQL = 64 << 10

// NewAnalyzer builds an analyzer with an LRU cache of 10,000 statements.
func NewAnalyzer(pol *policy.Policy, keys *crypto.Keyring, columns ColumnLister) *Analyzer {
	a := &Analyzer{pol: pol, keys: keys, columns: columns, cache: map[string]*list.Element{}, lru: list.New(), limit: 10000}
	if pol.Postgres != nil {
		for name := range pol.Postgres.Tables {
			_, rel, _ := strings.Cut(name, ".")
			a.relnames = append(a.relnames, rel)
		}
	}
	return a
}

// RejectSQL builds the statement that makes PostgreSQL raise reason.
func RejectSQL(code, reason string) string {
	msg := strings.ReplaceAll(brand.Prefix+reason, "'", "''")
	return "DO $fpreject$BEGIN RAISE EXCEPTION USING ERRCODE = '" + code + "', MESSAGE = '" + msg + "'; END$fpreject$"
}

// Analyze returns the analysis for sql, where declared is the number of
// parameter types the client declared in Parse (0 for simple queries).
func (a *Analyzer) Analyze(sql string, declared int) *Analysis {
	var gen uint64
	if a.Generation != nil {
		gen = a.Generation()
	}
	key := strconv.FormatUint(gen, 10) + "\x00" + strconv.Itoa(declared) + "\x00" + sql
	a.mu.Lock()
	if el, ok := a.cache[key]; ok {
		a.lru.MoveToFront(el)
		an := el.Value.(*cacheEntry).a
		a.mu.Unlock()
		return an
	}
	a.mu.Unlock()

	an := a.analyze(sql, declared)
	if an.Cacheable && len(sql) <= maxCachedSQL {
		a.mu.Lock()
		if _, ok := a.cache[key]; !ok {
			a.cache[key] = a.lru.PushFront(&cacheEntry{key: key, a: an})
			for a.lru.Len() > a.limit {
				old := a.lru.Back()
				a.lru.Remove(old)
				delete(a.cache, old.Value.(*cacheEntry).key)
			}
		}
		a.mu.Unlock()
	}
	return an
}

// mentionsProtected is a cheap prefilter: statements that never name a
// protected table are forwarded without parsing.
func (a *Analyzer) mentionsProtected(sql string) bool {
	low := strings.ToLower(sql)
	if strings.Contains(low, "u&") {
		return true
	}
	// DO blocks and function definitions can reach a protected table
	// without naming it (dynamic SQL), so they are always analysed.
	if hasWord(low, "do", "function", "procedure") {
		return true
	}
	for _, r := range a.relnames {
		if strings.Contains(low, r) {
			return true
		}
	}
	if a.Dependents != nil {
		for name := range a.Dependents() {
			_, rel, _ := strings.Cut(name, ".")
			if strings.Contains(low, strings.ToLower(rel)) {
				return true
			}
		}
	}
	return false
}

// hasWord reports whether low contains one of words as a whole word.
func hasWord(low string, words ...string) bool {
	for _, w := range words {
		for i := 0; ; {
			j := strings.Index(low[i:], w)
			if j < 0 {
				break
			}
			j += i
			before := j == 0 || !isIdentByte(low[j-1])
			after := j+len(w) == len(low) || !isIdentByte(low[j+len(w)])
			if before && after {
				return true
			}
			i = j + 1
		}
	}
	return false
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c >= 0x80
}

func (a *Analyzer) analyze(sql string, declared int) *Analysis {
	pass := &Analysis{SQL: sql, ClientParams: declared, Cacheable: true}
	if !a.mentionsProtected(sql) {
		return pass
	}
	tree, err := pg_query.Parse(sql)
	if err != nil {
		return &Analysis{SQL: RejectSQL("0A000", "statement mentions a protected table but could not be parsed"),
			Reject: "statement mentions a protected table but could not be parsed", Touches: true,
			ClientParams: maxInt(declared, countParams(sql)), Cacheable: true}
	}
	fp, _ := pg_query.Fingerprint(sql)

	w := &walker{pol: a.pol, keys: a.keys, columns: a.columns}
	if a.Dependents != nil {
		w.dependents = a.Dependents()
	}
	rejected := false
	reads := false
	var reasons []string
	for _, raw := range tree.Stmts {
		w.reject = ""
		if out := w.stmt(nil, raw.Stmt); anyProt(out) {
			reads = true
		}
		if w.reject != "" {
			rejected = true
			reasons = append(reasons, w.reject)
			doTree, perr := pg_query.Parse(RejectSQL("0A000", w.reject))
			if perr != nil || len(doTree.Stmts) != 1 {
				return a.rejectAll(sql, w.reject, declared, fp)
			}
			raw.Stmt = doTree.Stmts[0].Stmt
		}
	}
	out := &Analysis{SQL: sql, Touches: w.touches, Reads: reads, Fingerprint: fp, ClientParams: declared, Cacheable: !w.litEnc}
	if rejected {
		out.Reject = strings.Join(reasons, "; ")
		out.Cacheable = true
		// The client binds its own parameters to whatever it sent, so report
		// that count even though the statement it gets is a refusal.
		out.ClientParams = maxInt(declared, countParams(sql))
		if len(tree.Stmts) == 1 {
			out.SQL = RejectSQL("0A000", reasons[0])
			out.Rewritten = true
			return out
		}
	}
	if !w.changed && !rejected {
		out.ClientParams = maxInt(declared, int(w.maxParam))
		return out
	}
	if !rejected {
		out.ClientParams, out.Params = w.assignParams(declared)
	}
	deparsed, err := pg_query.Deparse(tree)
	if err != nil {
		return a.rejectAll(sql, "statement on a protected table could not be rewritten", declared, fp)
	}
	out.SQL = deparsed
	out.Rewritten = true
	return out
}

func (a *Analyzer) rejectAll(sql, reason string, declared int, fp string) *Analysis {
	return &Analysis{SQL: RejectSQL("0A000", reason), Reject: reason, Touches: true, Fingerprint: fp,
		ClientParams: maxInt(declared, countParams(sql)), Rewritten: true, Cacheable: true}
}

// countParams returns the highest $n placeholder in sql (0 if none or if sql
// cannot be scanned). Drivers such as lib/pq declare no parameter types in
// Parse, so the declared count alone can be too low.
func countParams(sql string) int {
	res, err := pg_query.Scan(sql)
	if err != nil {
		return 0
	}
	n := 0
	for _, t := range res.Tokens {
		if t.Token != pg_query.Token_PARAM || int(t.End) > len(sql) || t.Start+1 >= t.End {
			continue
		}
		if v, err := strconv.Atoi(sql[t.Start+1 : t.End]); err == nil && v > n && v <= maxParams {
			n = v
		}
	}
	return n
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// AST walker

type refKind uint8

const (
	refNone refKind = iota
	refTable
	refDerived
)

type rel struct {
	name    string // alias, or relation name
	ns      string // schema.table for base tables
	table   *policy.Table
	derived map[string]policy.FieldRef // protected output columns of a subquery or CTE
	bidx    map[string]bool            // derived outputs that are blind-index columns
}

func (r *rel) lookup(col string) (policy.FieldRef, refKind) {
	if r.table != nil {
		if f := r.table.Columns[col]; f != nil {
			return policy.FieldRef{Namespace: r.ns, Name: col, Field: f}, refTable
		}
	}
	if ref, ok := r.derived[col]; ok {
		return ref, refDerived
	}
	return policy.FieldRef{}, refNone
}

type scope struct {
	parent *scope
	rels   []*rel
	ctes   map[string]*rel
}

func (s *scope) cte(name string) *rel {
	for x := s; x != nil; x = x.parent {
		if r, ok := x.ctes[name]; ok {
			return r
		}
	}
	return nil
}

type outCol struct {
	name string
	ref  policy.FieldRef
	prot bool
}

type paramUse struct {
	node      *pg_query.ParamRef
	num       int32
	kind      ParamKind
	ref       policy.FieldRef
	synthetic bool // added by the rewrite (blind-index companion)
}

type walker struct {
	pol     *policy.Policy
	keys    *crypto.Keyring
	columns ColumnLister
	// dependents: relation -> protected table it reaches (see Analyzer).
	dependents map[string]string
	reject     string
	touches    bool
	changed    bool
	litEnc     bool
	maxParam   int32
	uses       []*paramUse
}

func (w *walker) fail(format string, args ...any) {
	if w.reject == "" {
		w.reject = fmt.Sprintf(format, args...)
	}
}

// stmt analyses a statement node and returns its output columns.
func (w *walker) stmt(parent *scope, n *pg_query.Node) []outCol {
	if n == nil {
		return nil
	}
	switch x := n.Node.(type) {
	case *pg_query.Node_SelectStmt:
		return w.selectStmt(parent, x.SelectStmt)
	case *pg_query.Node_InsertStmt:
		return w.insertStmt(parent, x.InsertStmt)
	case *pg_query.Node_UpdateStmt:
		return w.updateStmt(parent, x.UpdateStmt)
	case *pg_query.Node_DeleteStmt:
		return w.deleteStmt(parent, x.DeleteStmt)
	case *pg_query.Node_ExplainStmt:
		return w.stmt(parent, x.ExplainStmt.Query)
	case *pg_query.Node_DeclareCursorStmt:
		return w.stmt(parent, x.DeclareCursorStmt.Query)
	case *pg_query.Node_CopyStmt:
		if w.touchesProtected(n) {
			w.fail("COPY is not supported on protected table %s", w.firstProtected(n))
		}
	case *pg_query.Node_MergeStmt, *pg_query.Node_CreateTableAsStmt, *pg_query.Node_ViewStmt,
		*pg_query.Node_RuleStmt, *pg_query.Node_PrepareStmt, *pg_query.Node_CreateStmt:
		if w.touchesProtected(n) {
			w.fail("%s is not supported on protected table %s", stmtName(n), w.firstProtected(n))
		}
	case *pg_query.Node_DoStmt, *pg_query.Node_CreateFunctionStmt:
		if t := w.bodyMentions(n); t != "" {
			w.fail("%s bodies that mention protected table %s are not supported", stmtName(n), t)
		} else if bodyDynamic(n) && w.pol.Postgres != nil && len(w.pol.Postgres.Tables) > 0 {
			// Dynamic SQL can name a protected table in pieces
			// ('us' || 'ers'), so it is refused whatever it mentions.
			w.touches = true
			w.fail("%s bodies that run dynamic SQL (EXECUTE) are not supported through the proxy; create them directly on the database", stmtName(n))
		}
	case *pg_query.Node_AlterTableStmt:
		w.alterTable(x.AlterTableStmt)
	case *pg_query.Node_RenameStmt:
		w.rename(x.RenameStmt)
	default:
		// Default deny: a statement type the walker does not understand
		// must not touch a protected table (CREATE TRIGGER, ALTER TABLE
		// ... SET SCHEMA, CREATE POLICY, ...), unless it is known to be
		// unable to move a value into or out of a protected column.
		if !safeStmt(n) && w.touchesProtected(n) {
			w.fail("%s is not supported on protected table %s through the proxy", stmtKind(n), w.firstProtected(n))
		}
	}
	return nil
}

// safeStmt lists statement types that may name a protected table: they
// neither read nor write column values (locks, indexes on ciphertext,
// grants, maintenance, dropping or emptying the table).
func safeStmt(n *pg_query.Node) bool {
	switch n.Node.(type) {
	case *pg_query.Node_TransactionStmt, *pg_query.Node_VariableSetStmt, *pg_query.Node_VariableShowStmt,
		*pg_query.Node_IndexStmt, *pg_query.Node_VacuumStmt, *pg_query.Node_TruncateStmt,
		*pg_query.Node_LockStmt, *pg_query.Node_GrantStmt, *pg_query.Node_CommentStmt,
		*pg_query.Node_DropStmt, *pg_query.Node_ClusterStmt, *pg_query.Node_ReindexStmt,
		*pg_query.Node_FetchStmt, *pg_query.Node_ClosePortalStmt, *pg_query.Node_DiscardStmt,
		*pg_query.Node_NotifyStmt, *pg_query.Node_ListenStmt, *pg_query.Node_UnlistenStmt:
		return true
	}
	return false
}

// stmtKind names a statement type for an error message: "CreateTrigStmt".
func stmtKind(n *pg_query.Node) string {
	if name := stmtName(n); name != "statement" {
		return name
	}
	k := fmt.Sprintf("%T", n.Node)
	return strings.TrimPrefix(k, "*pg_query.Node_")
}

// alterTable allows ALTER TABLE on a protected table unless a subcommand
// names a protected column (SET DEFAULT would store plaintext; TYPE, SET
// EXPRESSION and the like rewrite stored values) or moves the table out of
// the policy's reach (SET SCHEMA is a separate statement, see default).
func (w *walker) alterTable(at *pg_query.AlterTableStmt) {
	if at.Relation == nil {
		return
	}
	ns, t, other := w.lookupTable(at.Relation.Schemaname, at.Relation.Relname)
	if other != "" {
		w.touches = true
		w.fail("ALTER TABLE on %s is ambiguous with protected table %s; schema-qualify it", at.Relation.Relname, other)
		return
	}
	if t == nil {
		return
	}
	w.touches = true
	for _, c := range at.Cmds {
		cmd := c.GetAlterTableCmd()
		if cmd == nil {
			continue
		}
		if _, ok := t.Columns[cmd.Name]; ok && cmd.Name != "" {
			w.fail("ALTER TABLE cannot change protected column %s.%s through the proxy; use hedgerow prepare/rollback or a direct connection", ns, cmd.Name)
			return
		}
		if cmd.Subtype == pg_query.AlterTableType_AT_AddInherit || cmd.Subtype == pg_query.AlterTableType_AT_DropInherit ||
			cmd.Subtype == pg_query.AlterTableType_AT_AddOf {
			w.fail("ALTER TABLE ... INHERIT/OF is not supported on protected table %s", ns)
			return
		}
	}
}

// rename refuses renaming a protected table or one of its protected
// columns: the policy names them, so the renamed object would be
// unprotected from then on.
func (w *walker) rename(r *pg_query.RenameStmt) {
	if r.Relation == nil {
		return
	}
	ns, t, other := w.lookupTable(r.Relation.Schemaname, r.Relation.Relname)
	if other != "" {
		ns, t = other, &policy.Table{}
	}
	if t == nil {
		return
	}
	w.touches = true
	if r.RenameType == pg_query.ObjectType_OBJECT_COLUMN {
		if _, ok := t.Columns[r.Subname]; !ok && other == "" {
			return
		}
	}
	w.fail("renaming protected table %s or its protected columns is not supported through the proxy", ns)
}

func stmtName(n *pg_query.Node) string {
	switch n.Node.(type) {
	case *pg_query.Node_MergeStmt:
		return "MERGE"
	case *pg_query.Node_CreateTableAsStmt:
		return "CREATE TABLE AS"
	case *pg_query.Node_ViewStmt:
		return "CREATE VIEW"
	case *pg_query.Node_RuleStmt:
		return "CREATE RULE"
	case *pg_query.Node_PrepareStmt:
		return "SQL-level PREPARE"
	case *pg_query.Node_CreateStmt:
		return "CREATE TABLE LIKE/INHERITS"
	case *pg_query.Node_DoStmt:
		return "DO block"
	case *pg_query.Node_CreateFunctionStmt:
		return "function"
	}
	return "statement"
}

// resolveRangeVar returns the protected table for a RangeVar, if any.
func (w *walker) resolveRangeVar(sc *scope, rv *pg_query.RangeVar) *rel {
	name := rv.Relname
	if rv.Alias != nil && rv.Alias.Aliasname != "" {
		name = rv.Alias.Aliasname
	}
	if rv.Schemaname == "" && sc != nil {
		if c := sc.cte(rv.Relname); c != nil {
			return &rel{name: name, derived: c.derived, bidx: c.bidx}
		}
	}
	ns, t, other := w.lookupTable(rv.Schemaname, rv.Relname)
	r := &rel{name: name, ns: ns}
	if other != "" {
		w.touches = true
		if w.dependent(rv.Schemaname, rv.Relname) != "" {
			w.fail("relation %s reaches protected table %s through a view, rule or inheritance; this is not supported", rv.Relname, other)
		} else {
			w.fail("table name %s is ambiguous: protected table %s exists; qualify the name with its schema", rv.Relname, other)
		}
		return r
	}
	if t != nil {
		r.table = t
		w.touches = true
	}
	return r
}

// dependent returns the protected table that relation schema.relname
// reaches through a view, rule or inheritance, or "". An unqualified name
// matches a dependent in any schema. A protected table with rules of its
// own is a dependent of itself.
func (w *walker) dependent(schema, relname string) string {
	if len(w.dependents) == 0 {
		return ""
	}
	if schema != "" {
		return w.dependents[schema+"."+relname]
	}
	for name, prot := range w.dependents {
		if _, rel, _ := strings.Cut(name, "."); rel == relname {
			return prot
		}
	}
	return ""
}

// lookupTable resolves a table reference against the policy. Unqualified
// names are taken to be in public. Because the session's search_path could
// resolve an unqualified name to a protected table in another schema, such
// a name is reported in other (the protected table's name) and must be
// refused: guessing would forward plaintext into a protected table.
func (w *walker) lookupTable(schema, relname string) (ns string, t *policy.Table, other string) {
	if dep := w.dependent(schema, relname); dep != "" {
		return schema + "." + relname, nil, dep
	}
	if schema != "" {
		return schema + "." + relname, w.pol.PGTable(schema, relname), ""
	}
	ns = "public." + relname
	if w.pol.Postgres != nil {
		for _, name := range policy.SortedKeys(w.pol.Postgres.Tables) {
			sch, rel, _ := strings.Cut(name, ".")
			if rel == relname && sch != "public" {
				return ns, nil, name
			}
		}
	}
	return ns, w.pol.PGTable("public", relname), ""
}

// fromItem adds the relations of one FROM-clause item to sc.
func (w *walker) fromItem(sc *scope, n *pg_query.Node) {
	switch x := n.Node.(type) {
	case *pg_query.Node_RangeVar:
		sc.rels = append(sc.rels, w.resolveRangeVar(sc, x.RangeVar))
	case *pg_query.Node_RangeSubselect:
		rs := x.RangeSubselect
		inner := &scope{parent: sc.parent, ctes: sc.ctes}
		if rs.Lateral {
			inner = sc
		}
		out := w.stmt(inner, rs.Subquery)
		name := ""
		var colnames []*pg_query.Node
		if rs.Alias != nil {
			name = rs.Alias.Aliasname
			colnames = rs.Alias.Colnames
		}
		sc.rels = append(sc.rels, derivedRel(name, out, colnames))
	case *pg_query.Node_JoinExpr:
		j := x.JoinExpr
		before := len(sc.rels)
		w.fromItem(sc, j.Larg)
		w.fromItem(sc, j.Rarg)
		if j.IsNatural {
			for _, r := range sc.rels[before:] {
				if r.table != nil || len(r.derived) > 0 {
					w.fail("NATURAL JOIN is not supported with protected table %s", r.ns)
					break
				}
			}
		}
		for _, u := range j.UsingClause {
			col := strVal(u)
			for _, r := range sc.rels[before:] {
				if ref, k := r.lookup(col); k != refNone {
					w.fail("protected column %s cannot be used in a join", ref.Key())
				}
			}
		}
		if j.Quals != nil {
			w.expr(sc, j.Quals, false, "a join condition")
		}
	case *pg_query.Node_RangeFunction:
		w.generic(sc, n, "a function argument")
	default:
		w.generic(sc, n, "a FROM clause")
	}
}

func derivedRel(name string, out []outCol, colnames []*pg_query.Node) *rel {
	r := &rel{name: name, derived: map[string]policy.FieldRef{}, bidx: map[string]bool{}}
	for i, c := range out {
		cn := c.name
		if i < len(colnames) {
			cn = strVal(colnames[i])
		}
		if c.prot {
			r.derived[cn] = c.ref
		}
	}
	return r
}

func (w *walker) withClause(sc *scope, wc *pg_query.WithClause) {
	if wc == nil {
		return
	}
	if sc.ctes == nil {
		sc.ctes = map[string]*rel{}
	}
	for _, c := range wc.Ctes {
		cte := c.GetCommonTableExpr()
		if cte == nil {
			continue
		}
		out := w.stmt(&scope{parent: sc}, cte.Ctequery)
		sc.ctes[cte.Ctename] = derivedRel(cte.Ctename, out, cte.Aliascolnames)
	}
}

func (w *walker) selectStmt(parent *scope, s *pg_query.SelectStmt) []outCol {
	if s == nil {
		return nil
	}
	sc := &scope{parent: parent}
	w.withClause(sc, s.WithClause)

	if s.Op != pg_query.SetOperation_SETOP_NONE {
		l := w.selectStmt(sc, s.Larg)
		r := w.selectStmt(sc, s.Rarg)
		// PostgreSQL reports no source column for set-operation output, so
		// the proxy could not decrypt (or alert on, rate-limit and audit)
		// protected values there; UNION ALL could also mix columns.
		for i := range l {
			if l[i].prot || (i < len(r) && r[i].prot) {
				w.fail("UNION, INTERSECT and EXCEPT are not supported on protected column %s", firstRef(l[i], r, i))
			}
		}
		for i := len(l); i < len(r); i++ {
			if r[i].prot {
				w.fail("UNION, INTERSECT and EXCEPT are not supported on protected column %s", r[i].ref.Key())
			}
		}
		w.orderAndLimit(sc, s, l)
		return l
	}

	for _, row := range s.ValuesLists {
		w.expr(sc, row, false, "a VALUES list")
	}
	for _, f := range s.FromClause {
		w.fromItem(sc, f)
	}
	out := w.targetList(sc, s.TargetList)
	if s.IntoClause != nil && anyProt(out) {
		w.fail("SELECT INTO is not supported with protected column %s", firstProt(out))
	}
	if s.WhereClause != nil {
		w.expr(sc, s.WhereClause, true, "a WHERE clause")
	}
	if len(s.DistinctClause) > 0 {
		plain := len(s.DistinctClause) == 1 && (s.DistinctClause[0] == nil || s.DistinctClause[0].Node == nil)
		if !plain {
			for _, d := range s.DistinctClause {
				if d != nil && d.Node != nil {
					w.outputRef(sc, d, out, "DISTINCT ON")
				}
			}
		} else if anyProt(out) {
			w.fail("DISTINCT is not supported on protected column %s", firstProt(out))
		}
	}
	for _, g := range s.GroupClause {
		w.outputRef(sc, g, out, "GROUP BY")
	}
	if s.HavingClause != nil {
		w.expr(sc, s.HavingClause, false, "HAVING")
	}
	for _, win := range s.WindowClause {
		w.generic(sc, win, "a window definition")
	}
	w.orderAndLimit(sc, s, out)
	return out
}

func firstRef(l outCol, r []outCol, i int) string {
	if l.prot {
		return l.ref.Key()
	}
	return r[i].ref.Key()
}

func (w *walker) orderAndLimit(sc *scope, s *pg_query.SelectStmt, out []outCol) {
	for _, o := range s.SortClause {
		if sb := o.GetSortBy(); sb != nil {
			w.outputRef(sc, sb.Node, out, "ORDER BY")
			continue
		}
		w.generic(sc, o, "ORDER BY")
	}
	if s.LimitCount != nil {
		w.expr(sc, s.LimitCount, false, "LIMIT")
	}
	if s.LimitOffset != nil {
		w.expr(sc, s.LimitOffset, false, "OFFSET")
	}
}

// outputRef checks an ORDER BY / GROUP BY / DISTINCT ON item, which may name
// an output column by position or alias.
func (w *walker) outputRef(sc *scope, n *pg_query.Node, out []outCol, ctx string) {
	if c := n.GetAConst(); c != nil {
		if iv, ok := c.Val.(*pg_query.A_Const_Ival); ok {
			k := int(iv.Ival.Ival)
			if k >= 1 && k <= len(out) && out[k-1].prot {
				w.fail("protected column %s cannot be used in %s", out[k-1].ref.Key(), ctx)
			}
			return
		}
	}
	if cr := n.GetColumnRef(); cr != nil && len(cr.Fields) == 1 {
		name := strVal(cr.Fields[0])
		for _, o := range out {
			if o.prot && o.name == name {
				w.fail("protected column %s cannot be used in %s", o.ref.Key(), ctx)
				return
			}
		}
	}
	w.expr(sc, n, false, ctx)
}

// targetList checks a SELECT list or RETURNING list. Plain column
// references to protected columns are allowed: results are decrypted on the
// way back using the column identity PostgreSQL sends.
func (w *walker) targetList(sc *scope, items []*pg_query.Node) []outCol {
	var out []outCol
	for _, item := range items {
		rt := item.GetResTarget()
		if rt == nil {
			w.generic(sc, item, "a select list")
			continue
		}
		if cr := rt.Val.GetColumnRef(); cr != nil {
			if isStar(cr) {
				out = append(out, w.expandStar(sc, cr)...)
				continue
			}
			ref, k := w.resolve(sc, cr)
			if k == refNone {
				w.wholeRow(sc, cr, "a select list")
			}
			name := rt.Name
			if name == "" {
				name = strVal(cr.Fields[len(cr.Fields)-1])
			}
			out = append(out, outCol{name: name, ref: ref, prot: k != refNone})
			continue
		}
		w.expr(sc, rt.Val, false, "a select-list expression")
		out = append(out, outCol{name: rt.Name})
	}
	return out
}

func isStar(cr *pg_query.ColumnRef) bool {
	return len(cr.Fields) > 0 && cr.Fields[len(cr.Fields)-1].GetAStar() != nil
}

func (w *walker) expandStar(sc *scope, cr *pg_query.ColumnRef) []outCol {
	var rels []*rel
	if len(cr.Fields) == 1 {
		rels = sc.rels
	} else if r := findRel(sc, cr.Fields[:len(cr.Fields)-1]); r != nil {
		rels = []*rel{r}
	}
	var out []outCol
	for _, r := range rels {
		if r.table != nil {
			for _, col := range policy.SortedKeys(r.table.Columns) {
				out = append(out, outCol{name: col, ref: policy.FieldRef{Namespace: r.ns, Name: col, Field: r.table.Columns[col]}, prot: true})
			}
		}
		for _, col := range policy.SortedKeys(r.derived) {
			out = append(out, outCol{name: col, ref: r.derived[col], prot: true})
		}
	}
	return out
}

func findRel(sc *scope, qual []*pg_query.Node) *rel {
	names := make([]string, len(qual))
	for i, q := range qual {
		names[i] = strVal(q)
	}
	for s := sc; s != nil; s = s.parent {
		for i := len(s.rels) - 1; i >= 0; i-- {
			r := s.rels[i]
			switch len(names) {
			case 1:
				if r.name == names[0] {
					return r
				}
			case 2:
				if r.ns == names[0]+"."+names[1] && r.name == names[1] {
					return r
				}
			}
		}
	}
	return nil
}

// wholeRow refuses a reference to a whole row (SELECT u FROM users u,
// to_json(u)) of a relation with protected columns: the row value carries
// envelopes and blind indexes that the proxy cannot decrypt inside it.
func (w *walker) wholeRow(sc *scope, cr *pg_query.ColumnRef, ctx string) {
	if len(cr.Fields) == 0 || len(cr.Fields) > 2 || isStar(cr) {
		return
	}
	r := findRel(sc, cr.Fields)
	if r == nil || (r.table == nil && len(r.derived) == 0) {
		return
	}
	if len(cr.Fields) == 1 && w.isColumnInScope(sc, strVal(cr.Fields[0])) {
		return // PostgreSQL resolves a bare name as a column first
	}
	name := r.ns
	if name == "" {
		name = r.name
	}
	w.fail("a whole-row reference to %s, which has protected columns, cannot be used in %s", name, ctx)
}

// isColumnInScope reports whether a visible base table has a column called
// col, according to the catalog.
func (w *walker) isColumnInScope(sc *scope, col string) bool {
	if w.columns == nil {
		return false
	}
	for s := sc; s != nil; s = s.parent {
		for _, r := range s.rels {
			if r.ns == "" {
				continue
			}
			for _, c := range w.columns(r.ns) {
				if c == col {
					return true
				}
			}
		}
	}
	return false
}

// resolve finds what a column reference points at. Unqualified names are
// treated as protected if any visible protected relation has that column.
func (w *walker) resolve(sc *scope, cr *pg_query.ColumnRef) (policy.FieldRef, refKind) {
	if len(cr.Fields) == 0 || isStar(cr) {
		return policy.FieldRef{}, refNone
	}
	col := strVal(cr.Fields[len(cr.Fields)-1])
	if len(cr.Fields) == 1 {
		for s := sc; s != nil; s = s.parent {
			for _, r := range s.rels {
				if ref, k := r.lookup(col); k != refNone {
					return ref, k
				}
			}
		}
		return policy.FieldRef{}, refNone
	}
	if r := findRel(sc, cr.Fields[:len(cr.Fields)-1]); r != nil {
		return r.lookup(col)
	}
	return policy.FieldRef{}, refNone
}

// expr checks an expression. where is true at the top of a WHERE clause
// (and under AND/OR/NOT), the only place equality rewrites are allowed.
func (w *walker) expr(sc *scope, n *pg_query.Node, where bool, ctx string) {
	if n == nil {
		return
	}
	switch x := n.Node.(type) {
	case *pg_query.Node_ColumnRef:
		if isStar(x.ColumnRef) {
			if p := w.expandStar(sc, x.ColumnRef); anyProt(p) {
				w.fail("protected column %s cannot be used in %s", firstProt(p), ctx)
			}
			return
		}
		if ref, k := w.resolve(sc, x.ColumnRef); k != refNone {
			w.fail("protected column %s cannot be used in %s", ref.Key(), ctx)
		} else {
			w.wholeRow(sc, x.ColumnRef, ctx)
		}
	case *pg_query.Node_ParamRef:
		w.useParam(x.ParamRef, ParamPass, policy.FieldRef{})
	case *pg_query.Node_BoolExpr:
		for _, a := range x.BoolExpr.Args {
			w.expr(sc, a, where, ctx)
		}
	case *pg_query.Node_AExpr:
		w.aexpr(sc, x.AExpr, where, ctx)
	case *pg_query.Node_NullTest:
		if cr := x.NullTest.Arg.GetColumnRef(); cr != nil && !isStar(cr) {
			return // IS [NOT] NULL works unchanged on ciphertext
		}
		w.expr(sc, x.NullTest.Arg, false, ctx)
	case *pg_query.Node_TypeCast:
		w.expr(sc, x.TypeCast.Arg, false, "a type cast")
	case *pg_query.Node_FuncCall:
		w.generic(sc, n, "a function argument")
	case *pg_query.Node_SubLink:
		sl := x.SubLink
		if sl.Testexpr != nil {
			w.expr(sc, sl.Testexpr, false, "a subquery comparison")
		}
		out := w.stmt(&scope{parent: sc}, sl.Subselect)
		if sl.SubLinkType != pg_query.SubLinkType_EXISTS_SUBLINK && anyProt(out) {
			w.fail("protected column %s cannot be returned by a subquery expression", firstProt(out))
		}
	case *pg_query.Node_SelectStmt:
		w.selectStmt(sc, x.SelectStmt)
	case *pg_query.Node_InsertStmt, *pg_query.Node_UpdateStmt, *pg_query.Node_DeleteStmt:
		w.stmt(sc, n)
	case *pg_query.Node_RangeVar:
		if r := w.resolveRangeVar(sc, x.RangeVar); r.table != nil {
			w.fail("protected table %s cannot be used in %s", r.ns, ctx)
		}
	default:
		w.generic(sc, n, ctx)
	}
}

// generic walks every child node of n with the given context, so any
// protected column reference in an unrecognised position is rejected.
func (w *walker) generic(sc *scope, n *pg_query.Node, ctx string) {
	if n == nil {
		return
	}
	w.genericMsg(sc, n.ProtoReflect(), ctx, true)
}

func (w *walker) genericMsg(sc *scope, m protoreflect.Message, ctx string, top bool) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind {
			return true
		}
		if fd.IsList() {
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				w.visitMsg(sc, l.Get(i).Message(), ctx)
			}
			return true
		}
		if top {
			// The Node wrapper's single oneof field: walk the concrete node.
			w.genericMsg(sc, v.Message(), ctx, false)
			return true
		}
		w.visitMsg(sc, v.Message(), ctx)
		return true
	})
}

func (w *walker) visitMsg(sc *scope, m protoreflect.Message, ctx string) {
	switch x := m.Interface().(type) {
	case *pg_query.Node:
		w.expr(sc, x, false, ctx)
	case *pg_query.SelectStmt:
		if out := w.selectStmt(sc, x); anyProt(out) {
			w.fail("protected column %s cannot be used in %s", firstProt(out), ctx)
		}
	case *pg_query.RangeVar:
		if r := w.resolveRangeVar(sc, x); r.table != nil {
			w.fail("protected table %s cannot be used in %s", r.ns, ctx)
		}
	default:
		w.genericMsg(sc, m, ctx, false)
	}
}

func opName(names []*pg_query.Node) string {
	if len(names) == 0 {
		return ""
	}
	return strVal(names[len(names)-1])
}

func (w *walker) protectedCol(sc *scope, n *pg_query.Node) (*pg_query.ColumnRef, policy.FieldRef, refKind) {
	cr := n.GetColumnRef()
	if cr == nil || isStar(cr) {
		return nil, policy.FieldRef{}, refNone
	}
	ref, k := w.resolve(sc, cr)
	return cr, ref, k
}

func (w *walker) aexpr(sc *scope, e *pg_query.A_Expr, where bool, ctx string) {
	op := opName(e.Name)
	lcr, lref, lk := w.protectedCol(sc, e.Lexpr)
	rcr, rref, rk := w.protectedCol(sc, e.Rexpr)
	if lk == refNone && rk == refNone {
		w.expr(sc, e.Lexpr, false, ctx)
		w.expr(sc, e.Rexpr, false, ctx)
		return
	}
	col := lref
	if lk == refNone {
		col = rref
	}
	if lk == refDerived || rk == refDerived {
		w.fail("comparisons on protected column %s through a subquery or CTE are not supported", col.Key())
		return
	}
	if !where {
		w.fail("protected column %s cannot be used in %s", col.Key(), ctx)
		return
	}
	switch e.Kind {
	case pg_query.A_Expr_Kind_AEXPR_OP, pg_query.A_Expr_Kind_AEXPR_DISTINCT, pg_query.A_Expr_Kind_AEXPR_NOT_DISTINCT:
		if e.Kind == pg_query.A_Expr_Kind_AEXPR_OP && op != "=" && op != "<>" && op != "!=" {
			w.fail("operator %s is not supported on protected column %s", op, col.Key())
			return
		}
		switch {
		case lk == refTable && rk == refNone && isValue(e.Rexpr):
			w.eqRewrite(lcr, lref, e.Rexpr)
		case rk == refTable && lk == refNone && isValue(e.Lexpr):
			w.eqRewrite(rcr, rref, e.Lexpr)
		default:
			w.fail("protected column %s can only be compared with a literal or parameter", col.Key())
		}
	case pg_query.A_Expr_Kind_AEXPR_IN:
		lst := e.Rexpr.GetList()
		if lk != refTable || lst == nil {
			w.fail("protected column %s can only be used on the left of IN (...)", col.Key())
			return
		}
		for _, item := range lst.Items {
			if !isValue(item) {
				w.fail("IN list for protected column %s must contain only literals or parameters", col.Key())
				return
			}
		}
		if !lref.Field.BlindIndex {
			w.fail("protected column %s has no blind index, so equality lookups are not supported", lref.Key())
			return
		}
		renameToBidx(lcr)
		for _, item := range lst.Items {
			w.transformValue(item, ParamBidx, lref)
		}
		w.changed = true
	case pg_query.A_Expr_Kind_AEXPR_LIKE, pg_query.A_Expr_Kind_AEXPR_ILIKE:
		w.fail("LIKE is not supported on protected column %s", col.Key())
	case pg_query.A_Expr_Kind_AEXPR_SIMILAR:
		w.fail("SIMILAR TO is not supported on protected column %s", col.Key())
	case pg_query.A_Expr_Kind_AEXPR_BETWEEN, pg_query.A_Expr_Kind_AEXPR_NOT_BETWEEN,
		pg_query.A_Expr_Kind_AEXPR_BETWEEN_SYM, pg_query.A_Expr_Kind_AEXPR_NOT_BETWEEN_SYM:
		w.fail("BETWEEN is not supported on protected column %s", col.Key())
	case pg_query.A_Expr_Kind_AEXPR_OP_ANY, pg_query.A_Expr_Kind_AEXPR_OP_ALL:
		w.fail("ANY/ALL comparisons are not supported on protected column %s; use IN (...)", col.Key())
	default:
		w.fail("this operator is not supported on protected column %s", col.Key())
	}
}

func (w *walker) eqRewrite(cr *pg_query.ColumnRef, ref policy.FieldRef, value *pg_query.Node) {
	if !ref.Field.BlindIndex {
		w.fail("protected column %s has no blind index, so equality lookups are not supported", ref.Key())
		return
	}
	renameToBidx(cr)
	w.transformValue(value, ParamBidx, ref)
	w.changed = true
}

func renameToBidx(cr *pg_query.ColumnRef) {
	last := cr.Fields[len(cr.Fields)-1]
	last.Node = &pg_query.Node_String_{String_: &pg_query.String{Sval: strVal(last) + policy.BidxSuffix}}
}

// isValue reports whether n is a literal, parameter or NULL, possibly cast.
func isValue(n *pg_query.Node) bool {
	if n == nil {
		return false
	}
	switch x := n.Node.(type) {
	case *pg_query.Node_AConst:
		_, isBool := x.AConst.Val.(*pg_query.A_Const_Boolval)
		return !isBool
	case *pg_query.Node_ParamRef:
		return true
	case *pg_query.Node_TypeCast:
		return isValue(x.TypeCast.Arg)
	}
	return false
}

func constString(c *pg_query.A_Const) (string, bool) {
	switch v := c.Val.(type) {
	case *pg_query.A_Const_Sval:
		return v.Sval.Sval, true
	case *pg_query.A_Const_Ival:
		return strconv.Itoa(int(v.Ival.Ival)), true
	case *pg_query.A_Const_Fval:
		return v.Fval.Fval, true
	case *pg_query.A_Const_Bsval:
		return v.Bsval.Bsval, true
	}
	return "", false
}

func setConstString(c *pg_query.A_Const, s string) {
	c.Val = &pg_query.A_Const_Sval{Sval: &pg_query.String{Sval: s}}
	c.Isnull = false
}

// transformValue encrypts or blind-indexes a literal in place, or records
// the parameter transform.
func (w *walker) transformValue(n *pg_query.Node, kind ParamKind, ref policy.FieldRef) {
	switch x := n.Node.(type) {
	case *pg_query.Node_AConst:
		if x.AConst.Isnull {
			return
		}
		s, ok := constString(x.AConst)
		if !ok {
			w.fail("unsupported literal for protected column %s", ref.Key())
			return
		}
		fk, err := w.keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
		if err != nil {
			w.fail("key derivation failed for %s", ref.Key())
			return
		}
		switch kind {
		case ParamBidx:
			setConstString(x.AConst, fk.BlindIndex(s))
		case ParamEncrypt:
			env, err := fk.Encrypt(s)
			if err != nil {
				w.fail("encryption failed for %s", ref.Key())
				return
			}
			setConstString(x.AConst, env)
			w.litEnc = true
		}
	case *pg_query.Node_ParamRef:
		w.useParam(x.ParamRef, kind, ref)
	case *pg_query.Node_TypeCast:
		w.transformValue(x.TypeCast.Arg, kind, ref)
	case *pg_query.Node_SetToDefault:
	default:
		w.fail("value for protected column %s must be a literal or parameter", ref.Key())
	}
	w.changed = true
}

// bidxValue builds the blind-index value matching an inserted value. It
// must run before transformValue encrypts a literal.
func (w *walker) bidxValue(n *pg_query.Node, ref policy.FieldRef) *pg_query.Node {
	switch x := n.Node.(type) {
	case *pg_query.Node_AConst:
		if x.AConst.Isnull {
			return &pg_query.Node{Node: &pg_query.Node_AConst{AConst: &pg_query.A_Const{Isnull: true}}}
		}
		s, ok := constString(x.AConst)
		if !ok {
			return nil
		}
		fk, err := w.keys.For(ref.Namespace, ref.Name, ref.Field.Normalize)
		if err != nil {
			return nil
		}
		return pg_query.MakeAConstStrNode(fk.BlindIndex(s), -1)
	case *pg_query.Node_ParamRef:
		p := &pg_query.ParamRef{Number: x.ParamRef.Number, Location: -1}
		if u := w.useParam(p, ParamBidx, ref); u != nil {
			u.synthetic = true
		}
		return &pg_query.Node{Node: &pg_query.Node_ParamRef{ParamRef: p}}
	case *pg_query.Node_TypeCast:
		return w.bidxValue(x.TypeCast.Arg, ref)
	case *pg_query.Node_SetToDefault:
		return &pg_query.Node{Node: &pg_query.Node_SetToDefault{SetToDefault: &pg_query.SetToDefault{Location: -1}}}
	}
	return nil
}

func isDefault(n *pg_query.Node) bool { return n.GetSetToDefault() != nil }

// maxParams is PostgreSQL's limit on bind parameters per statement.
const maxParams = 65535

// useParam records a use of parameter p and returns it, or nil when the
// parameter number is out of range (the statement is then refused).
func (w *walker) useParam(p *pg_query.ParamRef, kind ParamKind, ref policy.FieldRef) *paramUse {
	if p.Number < 1 || p.Number > maxParams {
		// PostgreSQL rejects these too; refuse before they index or size
		// the parameter plan.
		w.fail("parameter $%d is out of range", p.Number)
		return nil
	}
	if p.Number > w.maxParam {
		w.maxParam = p.Number
	}
	u := &paramUse{node: p, num: p.Number, kind: kind, ref: ref}
	w.uses = append(w.uses, u)
	return u
}

// assignParams gives each distinct (parameter, transform) pair its own
// server parameter. The first group for $n keeps $n (a pass-through use
// always wins); others get new numbers after the client's parameters.
func (w *walker) assignParams(declared int) (int, []ParamSource) {
	base := maxInt(declared, int(w.maxParam))
	params := make([]ParamSource, base)
	for i := range params {
		params[i] = ParamSource{Src: i}
	}
	type gkey struct {
		num  int32
		kind ParamKind
		key  string
	}
	keyOf := func(u *paramUse) gkey {
		if u.kind == ParamPass {
			return gkey{u.num, ParamPass, ""}
		}
		return gkey{u.num, u.kind, u.ref.Key()}
	}
	// Original uses claim their number before synthetic companions do, and
	// a pass-through use always keeps its number.
	ordered := make([]*paramUse, 0, len(w.uses))
	for _, u := range w.uses {
		if u.kind == ParamPass {
			ordered = append(ordered, u)
		}
	}
	for _, u := range w.uses {
		if u.kind != ParamPass && !u.synthetic {
			ordered = append(ordered, u)
		}
	}
	for _, u := range w.uses {
		if u.synthetic {
			ordered = append(ordered, u)
		}
	}
	assigned := map[gkey]int32{}
	owned := map[int32]bool{}
	transformed := false
	next := int32(base)
	for _, u := range ordered {
		k := keyOf(u)
		if num, ok := assigned[k]; ok {
			u.node.Number = num
			continue
		}
		if !owned[u.num] {
			owned[u.num] = true
			assigned[k] = u.num
			params[u.num-1] = ParamSource{Src: int(u.num - 1), Kind: u.kind, Ref: u.ref}
			transformed = transformed || u.kind != ParamPass
			continue
		}
		next++
		assigned[k] = next
		u.node.Number = next
		params = append(params, ParamSource{Src: int(u.num - 1), Kind: u.kind, Ref: u.ref})
		transformed = true
	}
	if !transformed {
		return base, nil
	}
	return base, params
}

// ---------------------------------------------------------------------------
// INSERT / UPDATE / DELETE

func (w *walker) insertStmt(parent *scope, s *pg_query.InsertStmt) []outCol {
	sc := &scope{parent: parent}
	w.withClause(sc, s.WithClause)
	target := w.resolveRangeVar(nil, s.Relation)
	tbl := target.table

	if tbl == nil {
		if s.SelectStmt != nil {
			if out := w.stmt(sc, s.SelectStmt); anyProt(out) {
				w.fail("copying protected column %s into another table is not supported", firstProt(out))
			}
		}
		tsc := &scope{parent: sc, rels: []*rel{target}}
		w.onConflict(tsc, s.OnConflictClause, nil, target)
		return w.targetList(tsc, s.ReturningList)
	}

	cols := make([]string, 0, len(s.Cols))
	for _, c := range s.Cols {
		rt := c.GetResTarget()
		if rt == nil {
			continue
		}
		if len(rt.Indirection) > 0 && tbl.Columns[rt.Name] != nil {
			w.fail("subscripted or field assignment to protected column %s is not supported", target.ns+"."+rt.Name)
			return nil
		}
		cols = append(cols, rt.Name)
	}

	sel := s.SelectStmt.GetSelectStmt()
	if s.SelectStmt != nil && (sel == nil || len(sel.ValuesLists) == 0 || len(sel.FromClause) > 0 || sel.Op != pg_query.SetOperation_SETOP_NONE) {
		protCols := cols
		if len(cols) == 0 {
			protCols = policy.SortedKeys(tbl.Columns)
		}
		for _, c := range protCols {
			if tbl.Columns[c] != nil {
				w.fail("INSERT ... SELECT into protected column %s is not supported; use VALUES", target.ns+"."+c)
				return nil
			}
		}
		w.stmt(sc, s.SelectStmt)
	}

	if sel != nil && len(sel.ValuesLists) > 0 && len(sel.FromClause) == 0 && sel.Op == pg_query.SetOperation_SETOP_NONE {
		if len(cols) == 0 {
			first := sel.ValuesLists[0].GetList()
			all := w.columns(target.ns)
			if first == nil || all == nil || len(first.Items) > len(all) {
				w.fail("INSERT into protected table %s needs an explicit column list", target.ns)
				return nil
			}
			cols = all[:len(first.Items)]
			for _, name := range cols {
				s.Cols = append(s.Cols, &pg_query.Node{Node: &pg_query.Node_ResTarget{ResTarget: &pg_query.ResTarget{Name: name, Location: -1}}})
			}
			w.changed = true
		}
		nItems := 0
		if first := sel.ValuesLists[0].GetList(); first != nil {
			nItems = len(first.Items)
		}
		type pcol struct {
			idx int
			ref policy.FieldRef
		}
		var prot []pcol
		for i, c := range cols {
			if f := tbl.Columns[c]; f != nil {
				prot = append(prot, pcol{i, policy.FieldRef{Namespace: target.ns, Name: c, Field: f}})
			}
		}
		for _, row := range sel.ValuesLists {
			lst := row.GetList()
			if lst == nil {
				w.fail("unsupported VALUES row for protected table %s", target.ns)
				return nil
			}
			isProt := map[int]bool{}
			var extra []*pg_query.Node
			for _, p := range prot {
				isProt[p.idx] = true
				if p.idx >= len(lst.Items) {
					continue
				}
				item := lst.Items[p.idx]
				if !isValue(item) && !isDefault(item) {
					w.fail("value for protected column %s must be a literal or parameter", p.ref.Key())
					return nil
				}
				var b *pg_query.Node
				if p.ref.Field.BlindIndex {
					if b = w.bidxValue(item, p.ref); b == nil {
						w.fail("unsupported literal for protected column %s", p.ref.Key())
						return nil
					}
				}
				w.transformValue(item, ParamEncrypt, p.ref)
				if b != nil {
					extra = append(extra, b)
				}
			}
			for i, item := range lst.Items {
				if !isProt[i] {
					w.expr(sc, item, false, "a VALUES list")
				}
			}
			lst.Items = append(lst.Items, extra...)
		}
		for _, p := range prot {
			if p.ref.Field.BlindIndex && p.idx < nItems {
				s.Cols = append(s.Cols, &pg_query.Node{Node: &pg_query.Node_ResTarget{ResTarget: &pg_query.ResTarget{Name: p.ref.Name + policy.BidxSuffix, Location: -1}}})
			}
		}
		if len(prot) > 0 {
			w.changed = true
		}
	}

	tsc := &scope{parent: sc, rels: []*rel{target}}
	w.onConflict(tsc, s.OnConflictClause, tbl, target)
	return w.targetList(tsc, s.ReturningList)
}

func (w *walker) onConflict(sc *scope, oc *pg_query.OnConflictClause, tbl *policy.Table, target *rel) {
	if oc == nil {
		return
	}
	if inf := oc.Infer; inf != nil {
		for _, e := range inf.IndexElems {
			ie := e.GetIndexElem()
			if ie == nil {
				continue
			}
			if tbl != nil && ie.Name != "" {
				if f := tbl.Columns[ie.Name]; f != nil {
					if !f.BlindIndex {
						w.fail("ON CONFLICT on protected column %s needs a blind index", target.ns+"."+ie.Name)
						return
					}
					ie.Name += policy.BidxSuffix
					w.changed = true
				}
			}
			if ie.Expr != nil {
				w.expr(sc, ie.Expr, false, "an ON CONFLICT target")
			}
		}
		if inf.WhereClause != nil {
			w.expr(sc, inf.WhereClause, false, "an ON CONFLICT target")
		}
	}
	if oc.Action != pg_query.OnConflictAction_ONCONFLICT_UPDATE {
		return
	}
	excluded := &rel{name: "excluded", ns: target.ns, table: tbl}
	usc := &scope{parent: sc.parent, rels: append(append([]*rel{}, sc.rels...), excluded)}
	oc.TargetList = w.setClause(usc, tbl, target.ns, oc.TargetList, true)
	if oc.WhereClause != nil {
		w.expr(usc, oc.WhereClause, true, "an ON CONFLICT condition")
	}
}

// setClause handles SET col = value lists, returning the list with any
// added blind-index assignments.
func (w *walker) setClause(sc *scope, tbl *policy.Table, ns string, items []*pg_query.Node, allowExcluded bool) []*pg_query.Node {
	var extra []*pg_query.Node
	for _, item := range items {
		rt := item.GetResTarget()
		if rt == nil {
			w.generic(sc, item, "a SET clause")
			continue
		}
		var f *policy.Field
		if tbl != nil {
			f = tbl.Columns[rt.Name]
		}
		if rt.Val.GetMultiAssignRef() != nil {
			if f != nil {
				w.fail("multi-column assignment to protected column %s is not supported", ns+"."+rt.Name)
				continue
			}
			w.generic(sc, rt.Val, "a SET clause")
			continue
		}
		if f == nil {
			w.expr(sc, rt.Val, false, "a SET clause")
			continue
		}
		ref := policy.FieldRef{Namespace: ns, Name: rt.Name, Field: f}
		if len(rt.Indirection) > 0 {
			w.fail("subscripted or field assignment to protected column %s is not supported", ref.Key())
			continue
		}
		if cr := rt.Val.GetColumnRef(); allowExcluded && cr != nil && len(cr.Fields) == 2 &&
			strVal(cr.Fields[0]) == "excluded" && strVal(cr.Fields[1]) == rt.Name {
			if f.BlindIndex {
				extra = append(extra, resTarget(rt.Name+policy.BidxSuffix, &pg_query.Node{Node: &pg_query.Node_ColumnRef{ColumnRef: &pg_query.ColumnRef{
					Fields: []*pg_query.Node{pg_query.MakeStrNode("excluded"), pg_query.MakeStrNode(rt.Name + policy.BidxSuffix)}, Location: -1}}}))
				w.changed = true
			}
			continue
		}
		if !isValue(rt.Val) && !isDefault(rt.Val) {
			w.fail("value for protected column %s must be a literal or parameter", ref.Key())
			continue
		}
		var b *pg_query.Node
		if f.BlindIndex {
			if b = w.bidxValue(rt.Val, ref); b == nil {
				w.fail("unsupported literal for protected column %s", ref.Key())
				continue
			}
		}
		w.transformValue(rt.Val, ParamEncrypt, ref)
		if b != nil {
			extra = append(extra, resTarget(rt.Name+policy.BidxSuffix, b))
		}
	}
	return append(items, extra...)
}

func resTarget(name string, val *pg_query.Node) *pg_query.Node {
	return &pg_query.Node{Node: &pg_query.Node_ResTarget{ResTarget: &pg_query.ResTarget{Name: name, Val: val, Location: -1}}}
}

func (w *walker) updateStmt(parent *scope, s *pg_query.UpdateStmt) []outCol {
	sc := &scope{parent: parent}
	w.withClause(sc, s.WithClause)
	target := w.resolveRangeVar(sc, s.Relation)
	sc.rels = append(sc.rels, target)
	for _, f := range s.FromClause {
		w.fromItem(sc, f)
	}
	s.TargetList = w.setClause(sc, target.table, target.ns, s.TargetList, false)
	if s.WhereClause != nil {
		w.expr(sc, s.WhereClause, true, "a WHERE clause")
	}
	return w.targetList(sc, s.ReturningList)
}

func (w *walker) deleteStmt(parent *scope, s *pg_query.DeleteStmt) []outCol {
	sc := &scope{parent: parent}
	w.withClause(sc, s.WithClause)
	sc.rels = append(sc.rels, w.resolveRangeVar(sc, s.Relation))
	for _, f := range s.UsingClause {
		w.fromItem(sc, f)
	}
	if s.WhereClause != nil {
		w.expr(sc, s.WhereClause, true, "a WHERE clause")
	}
	return w.targetList(sc, s.ReturningList)
}

// ---------------------------------------------------------------------------
// helpers

func strVal(n *pg_query.Node) string {
	if n == nil {
		return ""
	}
	if s := n.GetString_(); s != nil {
		return s.Sval
	}
	return ""
}

func anyProt(out []outCol) bool {
	for _, o := range out {
		if o.prot {
			return true
		}
	}
	return false
}

func firstProt(out []outCol) string {
	for _, o := range out {
		if o.prot {
			return o.ref.Key()
		}
	}
	return ""
}

// touchesProtected scans any node for a RangeVar naming a protected table.
func (w *walker) touchesProtected(n *pg_query.Node) bool { return w.firstProtected(n) != "" }

func (w *walker) firstProtected(n *pg_query.Node) string {
	found := ""
	var visit func(m protoreflect.Message)
	visit = func(m protoreflect.Message) {
		if found != "" {
			return
		}
		if rv, ok := m.Interface().(*pg_query.RangeVar); ok {
			ns, t, other := w.lookupTable(rv.Schemaname, rv.Relname)
			if other != "" {
				ns, t = other, &policy.Table{}
			}
			if t != nil {
				found = ns
				w.touches = true
				return
			}
		}
		m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			if fd.Kind() != protoreflect.MessageKind {
				return true
			}
			if fd.IsList() {
				l := v.List()
				for i := 0; i < l.Len(); i++ {
					visit(l.Get(i).Message())
				}
			} else {
				visit(v.Message())
			}
			return found == ""
		})
	}
	visit(n.ProtoReflect())
	return found
}

// bodyMentions reports a protected table name found in a DO or function body.
func bodyTexts(n *pg_query.Node) []string {
	var texts []string
	var visit func(m protoreflect.Message)
	visit = func(m protoreflect.Message) {
		if s, ok := m.Interface().(*pg_query.String); ok {
			texts = append(texts, strings.ToLower(s.Sval))
		}
		m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			if fd.Kind() != protoreflect.MessageKind {
				return true
			}
			if fd.IsList() {
				l := v.List()
				for i := 0; i < l.Len(); i++ {
					visit(l.Get(i).Message())
				}
			} else {
				visit(v.Message())
			}
			return true
		})
	}
	visit(n.ProtoReflect())
	return texts
}

func (w *walker) bodyMentions(n *pg_query.Node) string {
	texts := bodyTexts(n)
	if w.pol.Postgres == nil {
		return ""
	}
	for _, name := range policy.SortedKeys(w.pol.Postgres.Tables) {
		_, relname, _ := strings.Cut(name, ".")
		for _, t := range texts {
			if strings.Contains(t, relname) {
				w.touches = true
				return name
			}
		}
	}
	for dep, prot := range w.dependents {
		_, relname, _ := strings.Cut(dep, ".")
		for _, t := range texts {
			if strings.Contains(t, strings.ToLower(relname)) {
				w.touches = true
				return prot
			}
		}
	}
	return ""
}

// dynamicSQL matches code that runs SQL built at run time: PL/pgSQL
// EXECUTE, and functions that execute a query string. The proxy cannot see
// which tables such SQL touches.
var dynamicSQL = regexp.MustCompile(`\b(execute|dblink\w*|query_to_xml\w*|pg_background\w*)\b`)

// bodyDynamic reports whether a DO block or function body runs dynamic SQL.
func bodyDynamic(n *pg_query.Node) bool {
	for _, t := range bodyTexts(n) {
		if dynamicSQL.MatchString(t) {
			return true
		}
	}
	return false
}
