package pg

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/benc-data/hedgerow/internal/netguard"
	"github.com/benc-data/hedgerow/internal/policy"
	"github.com/benc-data/hedgerow/internal/protect"
	"github.com/benc-data/hedgerow/internal/tlsconf"
)

const bufSize = 64 << 10

// SQLSTATE codes the proxy uses.
const (
	codeFeatureNotSupported = "0A000"
	codeLimitExceeded       = "53400"
	codeDataCorrupted       = "XX001"
)

type stmtState struct {
	sql       string // SQL sent upstream
	an        *Analysis
	rejected  bool
	clientOID []uint32
	// set by the server reader, guarded by session.mu
	rows      *rowPlan
	serverOID []uint32
}

type portalState struct {
	stmt *stmtState
	rows *rowPlan // guarded by session.mu
}

type pendKind uint8

const (
	pendParse pendKind = iota + 1
	pendSyntheticParse
	pendSyntheticClose
	pendSyntheticDescribe
	pendBind
	pendDescribeStmt
	pendDescribePortal
	pendExecute
	pendClose
	pendSync
	pendQuery
	pendFunc
)

type pending struct {
	kind   pendKind
	stmt   *stmtState
	portal *portalState
	an     *Analysis
}

type session struct {
	srv    *Server
	log    *slog.Logger
	client net.Conn
	server net.Conn
	cr     *bufio.Reader
	cw     *bufio.Writer
	sr     *bufio.Reader
	sw     *bufio.Writer
	ps     *protect.Session
	guard  *netguard.Guard
	tlsOn  bool

	mu      sync.Mutex
	queue   []*pending
	stmts   map[string]*stmtState
	portals map[string]*portalState
	// descCache remembers row plans by the SQL sent upstream, for drivers
	// that describe a statement once and re-parse it without Describe.
	descCache map[string]*rowPlan

	// server-reader state
	qplan   *rowPlan
	tally   *protect.Statement
	discard bool
}

func newSession(srv *Server, c net.Conn) *session {
	g := &netguard.Guard{Conn: c, Limits: srv.limits}
	return &session{
		srv:       srv,
		log:       srv.log.With("client", c.RemoteAddr().String()),
		client:    c,
		guard:     g,
		cr:        bufio.NewReaderSize(c, bufSize),
		cw:        bufio.NewWriterSize(g.Writer(c), bufSize),
		stmts:     map[string]*stmtState{},
		portals:   map[string]*portalState{},
		descCache: map[string]*rowPlan{},
	}
}

var errCancelHandled = errors.New("cancel request forwarded")

func (s *session) run() {
	defer func() { _ = s.client.Close() }()
	s.guard.Handshake()
	err := s.startup()
	if err != nil {
		if !errors.Is(err, errCancelHandled) && !errors.Is(err, io.EOF) {
			s.log.Info("session ended during startup", "err", err)
		}
		return
	}
	defer func() { _ = s.server.Close() }()
	s.guard.Done()
	done := make(chan error, 1)
	go func() {
		defer netguard.Recover(s.log, "postgres server loop", func() {
			_ = s.client.Close()
			_ = s.server.Close()
			done <- errors.New("panic")
		})
		err := s.serverLoop()
		_ = s.client.Close()
		_ = s.server.Close()
		done <- err
	}()
	cerr := s.clientLoop()
	_ = s.server.Close()
	_ = s.client.Close()
	serr := <-done
	s.log.Debug("session closed", "client_err", cerr, "server_err", serr)
}

// startup handles SSL/GSS negotiation, cancel requests, the startup
// message and the authentication relay.
func (s *session) startup() error {
	for {
		if s.srv.tls != nil && !s.tlsOn {
			// PostgreSQL 17 clients with sslnegotiation=direct start the
			// TLS handshake at once instead of sending SSLRequest.
			b, err := s.cr.Peek(1)
			if err != nil {
				return err
			}
			if b[0] == 0x16 {
				if err := s.startTLS(true); err != nil {
					return err
				}
				continue
			}
		}
		pkt, err := readStartup(s.cr)
		if err != nil {
			return err
		}
		code := binary.BigEndian.Uint32(pkt[4:8])
		switch code {
		case codeSSLRequest:
			if s.srv.tls == nil || s.tlsOn {
				if _, err := s.client.Write([]byte{'N'}); err != nil {
					return err
				}
				continue
			}
			if s.cr.Buffered() > 0 {
				// Bytes sent before the handshake would be trusted as if
				// they came over TLS (CVE-2021-23214).
				return errors.New("client sent data after SSLRequest before the TLS handshake")
			}
			if _, err := s.client.Write([]byte{'S'}); err != nil {
				return err
			}
			if err := s.startTLS(false); err != nil {
				return err
			}
			continue
		case codeGSSENCRequest:
			if _, err := s.client.Write([]byte{'N'}); err != nil {
				return err
			}
			continue
		case codeCancelRequest:
			// Allowed without TLS: it carries only a process id and a
			// random key, and older clients always send it in plaintext.
			up, _, err := s.srv.dialUpstream(5 * time.Second)
			if err != nil {
				return err
			}
			_, _ = up.Write(pkt)
			_ = up.Close()
			s.log.Debug("forwarded cancel request")
			return errCancelHandled
		}
		if code>>16 != 3 {
			return fmt.Errorf("unsupported protocol version %d", code)
		}
		if s.srv.tls != nil && !s.tlsOn {
			s.sendFatal("28000", brand.Prefix+"TLS is required; connect with sslmode=require or stricter")
			return errors.New("client did not use TLS")
		}
		params := startupParams(pkt)
		if params["replication"] != "" && params["replication"] != "false" {
			return errors.New("replication connections are not supported")
		}
		dbname := params["database"]
		if dbname == "" {
			dbname = params["user"]
		}
		if want := s.srv.cat.Database(); want != "" && dbname != want {
			s.sendFatal("3D000", brand.Prefix+"this proxy serves database "+want+" only")
			return fmt.Errorf("client asked for database %q; proxy serves %q", dbname, want)
		}
		up, upState, err := s.srv.dialUpstream(10 * time.Second)
		if err != nil {
			s.log.Error("upstream connection failed", "err", err)
			s.sendFatal("08006", brand.Prefix+"upstream database is unreachable")
			return err
		}
		if upState != nil {
			s.log.Info("upstream tls", tlsconf.Attrs(*upState)...)
		}
		s.server = up
		s.sr = bufio.NewReaderSize(up, bufSize)
		s.sw = bufio.NewWriterSize(up, bufSize)
		s.ps = &protect.Session{Engine: s.srv.eng, Proto: "postgres", User: params["user"], ClientAddr: s.client.RemoteAddr().String(), Database: params["database"]}
		s.log = s.log.With("user", params["user"], "database", params["database"])
		if _, err := up.Write(pkt); err != nil {
			return err
		}
		return s.authRelay()
	}
}

// startTLS performs the client TLS handshake. direct is true for
// PostgreSQL 17 direct TLS (no SSLRequest), which uses ALPN "postgresql".
func (s *session) startTLS(direct bool) error {
	cfg := s.srv.tls
	if direct {
		cfg = cfg.Clone()
		cfg.NextProtos = []string{"postgresql"}
	}
	// prefixConn hands the TLS layer any bytes already buffered (the start
	// of a direct ClientHello).
	tc := tls.Server(&prefixConn{Conn: s.client, r: s.cr}, cfg)
	if err := tc.HandshakeContext(context.Background()); err != nil {
		return fmt.Errorf("client tls handshake: %w", err)
	}
	s.client = tc
	s.cr = bufio.NewReaderSize(tc, bufSize)
	s.cw = bufio.NewWriterSize(s.guard.Writer(tc), bufSize)
	s.guard.Conn = tc
	s.tlsOn = true
	s.log.Info("client tls", append(tlsconf.Attrs(tc.ConnectionState()), "direct", direct)...)
	return nil
}

// prefixConn reads through a bufio.Reader that may already hold bytes from
// the connection.
type prefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *session) sendFatal(code, msg string) {
	b, _ := (&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: msg}).Encode(nil)
	_, _ = s.client.Write(b)
}

// authRelay copies authentication messages byte for byte until the first
// ReadyForQuery.
func (s *session) authRelay() error {
	for {
		typ, body, err := readMsg(s.sr, nil)
		if err != nil {
			return err
		}
		if err := writeMsg(s.cw, typ, body); err != nil {
			return err
		}
		if err := s.cw.Flush(); err != nil {
			return err
		}
		switch typ {
		case 'R':
			if len(body) < 4 {
				return errors.New("short authentication message")
			}
			switch binary.BigEndian.Uint32(body) {
			case 0, 12: // AuthenticationOk, SASLFinal
			default: // a request the client must answer
				ctyp, cbody, err := readMsg(s.cr, s.guard)
				if err != nil {
					return err
				}
				if err := writeMsg(s.sw, ctyp, cbody); err != nil {
					return err
				}
				if err := s.sw.Flush(); err != nil {
					return err
				}
			}
		case 'E':
			return errors.New("authentication failed upstream")
		case 'Z':
			s.log.Debug("authenticated")
			return nil
		}
	}
}

func (s *session) enforce() bool { return s.srv.eng.Policy.Mode == policy.ModeEnforce }

func (s *session) push(p *pending) {
	s.mu.Lock()
	s.queue = append(s.queue, p)
	s.mu.Unlock()
}

// ---------------------------------------------------------------------------
// client -> server

func (s *session) clientLoop() error {
	for {
		typ, body, err := readMsg(s.cr, s.guard)
		if err != nil {
			return err
		}
		s.log.Debug("client message", "type", string(typ))
		if err := s.handleClient(typ, body); err != nil {
			return err
		}
		if s.cr.Buffered() == 0 {
			if err := s.sw.Flush(); err != nil {
				return err
			}
		}
		if typ == 'X' {
			_ = s.sw.Flush()
			return nil
		}
	}
}

func (s *session) handleClient(typ byte, body []byte) error {
	switch typ {
	case 'Q':
		var q pgproto3.Query
		if err := q.Decode(body); err != nil {
			return err
		}
		an := s.srv.an.Analyze(q.String, 0)
		sql := s.chooseSQL(q.String, an)
		if s.enforce() && an.Reads && an.Reject == "" && s.ps.LimitExhausted() {
			sql = RejectSQL(codeLimitExceeded, "decrypt limit exceeded for caller "+s.ps.Caller()+"; try again later")
			s.blocked(an)
		}
		s.push(&pending{kind: pendQuery, an: an})
		return s.sendServer(&pgproto3.Query{String: sql})

	case 'P':
		var p pgproto3.Parse
		if err := p.Decode(body); err != nil {
			return err
		}
		an := s.srv.an.Analyze(p.Query, len(p.ParameterOIDs))
		st := &stmtState{an: an, clientOID: append([]uint32(nil), p.ParameterOIDs...)}
		sql := s.chooseSQL(p.Query, an)
		if s.enforce() && an.Reject != "" {
			st.rejected = true
			p.ParameterOIDs = nil
		}
		p.Query = sql
		st.sql = sql
		s.mu.Lock()
		st.rows = s.descCache[sql]
		s.stmts[p.Name] = st
		s.mu.Unlock()
		s.push(&pending{kind: pendParse, stmt: st})
		return s.sendServer(&p)

	case 'B':
		var b pgproto3.Bind
		if err := b.Decode(body); err != nil {
			return err
		}
		return s.handleBind(&b)

	case 'D':
		var d pgproto3.Describe
		if err := d.Decode(body); err != nil {
			return err
		}
		s.mu.Lock()
		if d.ObjectType == 'S' {
			s.queue = append(s.queue, &pending{kind: pendDescribeStmt, stmt: s.stmts[d.Name]})
		} else {
			s.queue = append(s.queue, &pending{kind: pendDescribePortal, portal: s.portals[d.Name]})
		}
		s.mu.Unlock()

	case 'E':
		var e pgproto3.Execute
		if err := e.Decode(body); err != nil {
			return err
		}
		s.mu.Lock()
		portal := s.portals[e.Portal]
		known := portal == nil || portal.rows != nil || (portal.stmt != nil && portal.stmt.rows != nil)
		if !known {
			// Learn the result shape before rows arrive; the reply is not forwarded.
			s.queue = append(s.queue, &pending{kind: pendSyntheticDescribe, portal: portal})
		}
		s.queue = append(s.queue, &pending{kind: pendExecute, portal: portal})
		s.mu.Unlock()
		if !known {
			if err := s.sendServer(&pgproto3.Describe{ObjectType: 'P', Name: e.Portal}); err != nil {
				return err
			}
		}

	case 'C':
		var c pgproto3.Close
		if err := c.Decode(body); err != nil {
			return err
		}
		s.mu.Lock()
		if c.ObjectType == 'S' {
			delete(s.stmts, c.Name)
		} else {
			delete(s.portals, c.Name)
		}
		s.queue = append(s.queue, &pending{kind: pendClose})
		s.mu.Unlock()

	case 'S':
		s.push(&pending{kind: pendSync})

	case 'F':
		s.push(&pending{kind: pendFunc})
	}
	return writeMsg(s.sw, typ, body)
}

// chooseSQL returns the statement to forward and logs observe-mode findings.
func (s *session) chooseSQL(orig string, an *Analysis) string {
	if s.enforce() {
		if an.Reject != "" {
			s.log.Info("statement rejected", "reason", an.Reject, "fingerprint", an.Fingerprint)
		}
		return an.SQL
	}
	switch {
	case an.Reject != "":
		s.log.Warn("observe: enforce would reject statement", "reason", an.Reject, "fingerprint", an.Fingerprint)
	case an.Rewritten:
		s.log.Info("observe: enforce would rewrite statement", "fingerprint", an.Fingerprint)
	}
	return orig
}

func (s *session) blocked(an *Analysis) {
	st := s.ps.Begin(an.Fingerprint)
	st.MarkBlocked()
	st.Finish()
	s.log.Warn("statement blocked by decrypt limit", "caller", s.ps.Caller(), "fingerprint", an.Fingerprint)
}

func (s *session) sendServer(m pgproto3.FrontendMessage) error {
	b, err := m.Encode(nil)
	if err != nil {
		return err
	}
	return writeRaw(s.sw, b)
}

func (s *session) handleBind(b *pgproto3.Bind) error {
	s.mu.Lock()
	st := s.stmts[b.PreparedStatement]
	portal := &portalState{stmt: st}
	s.portals[b.DestinationPortal] = portal
	var rows *rowPlan
	var serverOID []uint32
	if st != nil {
		rows, serverOID = st.rows, st.serverOID
	}
	s.mu.Unlock()

	if st == nil {
		s.push(&pending{kind: pendBind, portal: portal})
		return s.sendServer(b)
	}
	if st.rejected {
		b.Parameters, b.ParameterFormatCodes, b.ResultFormatCodes = nil, nil, nil
		s.push(&pending{kind: pendBind, portal: portal})
		return s.sendServer(b)
	}
	if s.enforce() {
		if st.an.Reads && s.ps.LimitExhausted() {
			s.blocked(st.an)
			return s.rejectBind(b, portal, codeLimitExceeded, "decrypt limit exceeded for caller "+s.ps.Caller()+"; try again later")
		}
		if st.an.Params != nil {
			if reason := s.transformParams(st, serverOID, b); reason != "" {
				return s.rejectBind(b, portal, codeFeatureNotSupported, reason)
			}
		}
	}
	if rows != nil && rows.dropped > 0 && len(b.ResultFormatCodes) > 1 && len(b.ResultFormatCodes) == len(rows.cols)-rows.dropped {
		codes := make([]int16, 0, len(rows.cols))
		k := 0
		for _, c := range rows.cols {
			if c.drop {
				codes = append(codes, 0)
				continue
			}
			codes = append(codes, b.ResultFormatCodes[k])
			k++
		}
		b.ResultFormatCodes = codes
	}
	s.push(&pending{kind: pendBind, portal: portal})
	return s.sendServer(b)
}

// rejectBind binds the client's portal to a statement that raises reason,
// so PostgreSQL reports the error when the portal is executed.
func (s *session) rejectBind(b *pgproto3.Bind, portal *portalState, code, reason string) error {
	s.log.Info("bind rejected", "reason", reason)
	name := "__fp_reject"
	s.push(&pending{kind: pendSyntheticClose})
	if err := s.sendServer(&pgproto3.Close{ObjectType: 'S', Name: name}); err != nil {
		return err
	}
	s.push(&pending{kind: pendSyntheticParse})
	if err := s.sendServer(&pgproto3.Parse{Name: name, Query: RejectSQL(code, reason)}); err != nil {
		return err
	}
	portal.stmt = &stmtState{rejected: true, an: &Analysis{}}
	s.push(&pending{kind: pendBind, portal: portal})
	return s.sendServer(&pgproto3.Bind{DestinationPortal: b.DestinationPortal, PreparedStatement: name})
}

// transformParams applies the statement's parameter plan to a Bind.
func (s *session) transformParams(st *stmtState, serverOID []uint32, b *pgproto3.Bind) string {
	plan := st.an.Params
	format := func(i int) int16 {
		switch len(b.ParameterFormatCodes) {
		case 0:
			return 0
		case 1:
			return b.ParameterFormatCodes[0]
		}
		if i < len(b.ParameterFormatCodes) {
			return b.ParameterFormatCodes[i]
		}
		return 0
	}
	oid := func(i int) uint32 {
		if i < len(st.clientOID) && st.clientOID[i] != 0 {
			return st.clientOID[i]
		}
		if i < len(serverOID) {
			return serverOID[i]
		}
		return 0
	}
	if len(b.Parameters) != st.an.ClientParams {
		return "" // let PostgreSQL report the count mismatch
	}
	out := make([][]byte, len(plan))
	fmts := make([]int16, len(plan))
	for j, p := range plan {
		v := b.Parameters[p.Src]
		f := format(p.Src)
		fmts[j] = f
		if p.Kind == ParamPass || v == nil {
			out[j] = v
			continue
		}
		if f == 1 && !textLike(oid(p.Src)) {
			return "binary parameter $" + strconv.Itoa(p.Src+1) + " for protected column " + p.Ref.Key() + " must be text"
		}
		fk, err := s.srv.eng.FieldKeys(p.Ref)
		if err != nil {
			return "key derivation failed for " + p.Ref.Key()
		}
		switch p.Kind {
		case ParamEncrypt:
			env, err := fk.Encrypt(string(v))
			if err != nil {
				return "encryption failed for " + p.Ref.Key()
			}
			out[j] = []byte(env)
		case ParamBidx:
			out[j] = []byte(fk.BlindIndex(string(v)))
		}
	}
	b.Parameters = out
	if len(b.ParameterFormatCodes) > 1 {
		b.ParameterFormatCodes = fmts
	}
	return ""
}

// ---------------------------------------------------------------------------
// server -> client

func (s *session) head() *pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return nil
	}
	return s.queue[0]
}

func (s *session) pop() *pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return nil
	}
	p := s.queue[0]
	s.queue = s.queue[1:]
	return p
}

// popUntilSync drops queued items up to (not including) the next Sync,
// as the server does after an error in the extended protocol.
func (s *session) popUntilSync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) > 0 {
		k := s.queue[0].kind
		if k == pendSync || k == pendQuery || k == pendFunc {
			return
		}
		s.queue = s.queue[1:]
	}
}

// popThroughSync drops queued items through the Sync/Query that a
// ReadyForQuery answers.
func (s *session) popThroughSync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) > 0 {
		k := s.queue[0].kind
		s.queue = s.queue[1:]
		if k == pendSync || k == pendQuery || k == pendFunc {
			return
		}
	}
}

func (s *session) serverLoop() error {
	for {
		typ, body, err := readMsg(s.sr, nil)
		if err != nil {
			return err
		}
		forward, out, err := s.handleServer(typ, body)
		if err != nil {
			return err
		}
		if forward && !s.discard {
			if err := writeMsg(s.cw, typ, out); err != nil {
				return err
			}
		}
		if typ == 'Z' {
			if s.discard {
				if err := writeMsg(s.cw, typ, out); err != nil {
					return err
				}
				s.discard = false
			}
		}
		if s.sr.Buffered() == 0 {
			if err := s.cw.Flush(); err != nil {
				return err
			}
		}
	}
}

func (s *session) currentFingerprint() string {
	if h := s.head(); h != nil {
		switch {
		case h.an != nil:
			return h.an.Fingerprint
		case h.portal != nil && h.portal.stmt != nil && h.portal.stmt.an != nil:
			return h.portal.stmt.an.Fingerprint
		}
	}
	return ""
}

func (s *session) finishTally() {
	if s.tally != nil {
		s.tally.Finish()
		s.tally = nil
	}
}

// handleServer processes one server message and returns whether (and what)
// to forward.
func (s *session) handleServer(typ byte, body []byte) (bool, []byte, error) {
	h := s.head()
	switch typ {
	case '1': // ParseComplete
		if p := s.pop(); p != nil && p.kind == pendSyntheticParse {
			return false, nil, nil
		}
	case '3': // CloseComplete
		if p := s.pop(); p != nil && p.kind == pendSyntheticClose {
			return false, nil, nil
		}
	case '2': // BindComplete
		s.pop()
	case 't': // ParameterDescription
		if h != nil && h.kind == pendDescribeStmt && h.stmt != nil {
			return true, s.adjustParamDesc(h.stmt, body), nil
		}
	case 'T': // RowDescription
		var rd pgproto3.RowDescription
		if err := rd.Decode(body); err != nil {
			return false, nil, err
		}
		plan := s.buildRowPlan(&rd)
		if h != nil {
			s.mu.Lock()
			switch h.kind {
			case pendDescribeStmt:
				if h.stmt != nil {
					h.stmt.rows = plan
					if len(s.descCache) > 1000 {
						s.descCache = map[string]*rowPlan{}
					}
					s.descCache[h.stmt.sql] = plan
				}
			case pendDescribePortal, pendSyntheticDescribe:
				if h.portal != nil {
					h.portal.rows = plan
				}
			}
			s.mu.Unlock()
			switch h.kind {
			case pendDescribeStmt, pendDescribePortal:
				s.pop()
			case pendSyntheticDescribe:
				s.pop()
				return false, nil, nil
			case pendQuery:
				s.qplan = plan
			}
		}
		return true, plan.clientDesc, nil
	case 'n': // NoData
		if h != nil && (h.kind == pendDescribeStmt || h.kind == pendDescribePortal) {
			s.pop()
		}
		if h != nil && h.kind == pendSyntheticDescribe {
			s.mu.Lock()
			if h.portal != nil {
				h.portal.rows = &rowPlan{}
			}
			s.mu.Unlock()
			s.pop()
			return false, nil, nil
		}
	case 'D': // DataRow
		if s.discard {
			return false, nil, nil
		}
		plan := s.planFor(h)
		if plan == nil || !plan.active {
			return true, body, nil
		}
		return s.transformRow(plan, body)
	case 'C', 'I': // CommandComplete, EmptyQueryResponse
		s.finishTally()
		if h != nil && h.kind == pendExecute {
			s.pop()
		}
		if h != nil && h.kind == pendQuery {
			s.qplan = nil
		}
	case 's': // PortalSuspended
		s.finishTally()
		if h != nil && h.kind == pendExecute {
			s.pop()
		}
	case 'E': // ErrorResponse
		s.finishTally()
		if h != nil && h.kind == pendQuery {
			s.qplan = nil
		} else {
			s.popUntilSync()
		}
	case 'Z': // ReadyForQuery
		s.finishTally()
		s.qplan = nil
		s.popThroughSync()
	}
	return true, body, nil
}

func (s *session) planFor(h *pending) *rowPlan {
	if h == nil {
		return nil
	}
	switch h.kind {
	case pendQuery:
		return s.qplan
	case pendExecute:
		if h.portal == nil {
			return nil
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if h.portal.rows != nil {
			return h.portal.rows
		}
		if h.portal.stmt != nil {
			return h.portal.stmt.rows
		}
	}
	return nil
}

// adjustParamDesc hides parameters the rewrite added, and reports the
// client's own parameter count for rejected statements.
func (s *session) adjustParamDesc(st *stmtState, body []byte) []byte {
	var pd pgproto3.ParameterDescription
	if err := pd.Decode(body); err != nil {
		return body
	}
	s.mu.Lock()
	st.serverOID = append([]uint32(nil), pd.ParameterOIDs...)
	s.mu.Unlock()
	want := st.an.ClientParams
	if st.rejected {
		oids := make([]uint32, want)
		for i := range oids {
			oids[i] = oidText
			if i < len(st.clientOID) && st.clientOID[i] != 0 {
				oids[i] = st.clientOID[i]
			}
		}
		pd.ParameterOIDs = oids
	} else if st.an.Params != nil && len(pd.ParameterOIDs) > want {
		// Only a rewrite that added parameters (blind indexes) has extra ones
		// to hide. Anything else is the client's statement as sent: forward
		// PostgreSQL's description untouched, since drivers such as lib/pq
		// declare no parameter types and learn the count from it.
		pd.ParameterOIDs = pd.ParameterOIDs[:want]
	} else {
		return body
	}
	enc, err := pd.Encode(nil)
	if err != nil {
		return body
	}
	return enc[5:]
}

func (s *session) transformRow(plan *rowPlan, body []byte) (bool, []byte, error) {
	vals, err := decodeDataRow(body)
	if err != nil {
		return false, nil, err
	}
	if len(vals) != len(plan.cols) {
		return true, body, nil
	}
	if s.tally == nil {
		s.tally = s.ps.Begin(s.currentFingerprint())
	}
	out := vals[:0:0]
	for i, v := range vals {
		c := plan.cols[i]
		if c.drop {
			continue
		}
		if c.ref == nil || v == nil {
			out = append(out, v)
			continue
		}
		pt, rerr := s.tally.Reveal(*c.ref, string(v))
		if s.tally.CloseConn {
			s.log.Warn("canary read; closing connection (alert_and_block)")
			s.tally.Finish()
			return false, nil, errors.New("connection closed after canary read")
		}
		if rerr != nil {
			code, msg := codeDataCorrupted, brand.Prefix+"a protected value in "+c.ref.Key()+" failed authentication"
			if errors.Is(rerr, protect.ErrLimit) {
				code, msg = codeLimitExceeded, brand.Prefix+"decrypt limit exceeded for caller "+s.ps.Caller()+"; try again later"
			}
			s.finishTally()
			if err := s.injectError(code, msg); err != nil {
				return false, nil, err
			}
			return false, nil, nil
		}
		out = append(out, []byte(pt))
	}
	return true, encodeDataRow(out), nil
}

// injectError sends an ErrorResponse to the client and hides the rest of
// the server's output until ReadyForQuery.
func (s *session) injectError(code, msg string) error {
	b, err := (&pgproto3.ErrorResponse{Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: code, Message: msg}).Encode(nil)
	if err != nil {
		return err
	}
	s.discard = true
	return writeRaw(s.cw, b)
}
