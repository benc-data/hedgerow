package mongo

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/benc-data/hedgerow/internal/brand"
	"github.com/benc-data/hedgerow/internal/netguard"
	"github.com/benc-data/hedgerow/internal/protect"
	"github.com/benc-data/hedgerow/internal/tlsconf"
)

const bufSize = 64 << 10

// reqCtx remembers what a request was, so its reply can be processed.
type reqCtx struct {
	cmd         string
	ci          *collInfo
	fingerprint string
	cursorID    int64 // for getMore
}

type session struct {
	srv    *Server
	log    *slog.Logger
	client net.Conn
	server net.Conn
	cr     *bufio.Reader
	sr     *bufio.Reader
	cwMu   sync.Mutex
	ps     *protect.Session
	guard  *netguard.Guard

	mu      sync.Mutex
	pending map[int32]*reqCtx
	cursors map[int64]*collInfo
	nextID  atomic.Int32

	// Caller identity. A user named by the client (SCRAM n=) is only a
	// candidate until the server answers its SASL conversation with ok:1 and
	// done:true; until then the session has the "*" caller's view.
	authCandidate string // guarded by mu
	authUser      string // guarded by mu
}

func newSession(srv *Server, c net.Conn) *session {
	s := &session{
		srv:     srv,
		log:     srv.log.With("client", c.RemoteAddr().String()),
		client:  c,
		guard:   &netguard.Guard{Conn: c, Limits: srv.limits},
		cr:      bufio.NewReaderSize(c, bufSize),
		pending: map[int32]*reqCtx{},
		cursors: map[int64]*collInfo{},
	}
	s.nextID.Store(1 << 30)
	s.ps = &protect.Session{Engine: srv.eng, Proto: "mongo", ClientAddr: c.RemoteAddr().String()}
	return s
}

func (s *session) run() {
	defer func() { _ = s.client.Close() }()
	if s.srv.tls != nil {
		s.guard.Handshake()
		tc := tls.Server(s.client, s.srv.tls)
		if err := tc.HandshakeContext(context.Background()); err != nil {
			s.log.Info("client tls handshake failed", "err", err)
			return
		}
		s.client = tc
		s.cr = bufio.NewReaderSize(tc, bufSize)
		s.guard.Conn = tc
		s.log.Info("client tls", tlsconf.Attrs(tc.ConnectionState())...)
	}
	up, upState, err := s.srv.dialUpstream()
	if err != nil {
		s.log.Error("upstream unreachable", "err", err)
		return
	}
	if upState != nil {
		s.log.Info("upstream tls", tlsconf.Attrs(*upState)...)
	}
	s.server = up
	s.sr = bufio.NewReaderSize(up, bufSize)
	done := make(chan error, 1)
	go func() {
		defer netguard.Recover(s.log, "mongo server loop", func() {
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

func (s *session) writeClient(h header, body []byte) error {
	s.cwMu.Lock()
	defer s.cwMu.Unlock()
	return writeMessage(s.guard.Writer(s.client), h, body)
}

// replyError answers a request with {ok: 0, errmsg, code: 2, codeName: BadValue}.
func (s *session) replyError(reqID int32, msg string) error {
	doc, err := bson.Marshal(bson.D{
		{Key: "ok", Value: 0.0},
		{Key: "errmsg", Value: brand.Prefix + msg},
		{Key: "code", Value: int32(2)},
		{Key: "codeName", Value: "BadValue"},
	})
	if err != nil {
		return err
	}
	m := &opMsgData{body: doc}
	return s.writeClient(header{requestID: s.nextID.Add(1), responseTo: reqID, opCode: opMsg}, m.encode())
}

// ---------------------------------------------------------------------------
// client -> server

func (s *session) clientLoop() error {
	s.guard.Handshake() // the first message must arrive promptly
	for first := true; ; first = false {
		h, body, err := readMessage(s.cr, s.guard)
		if err != nil {
			return err
		}
		if first {
			s.guard.Done()
		}
		s.log.Debug("client message", "opcode", h.opCode)
		switch h.opCode {
		case opCompressed:
			s.log.Error("compressed message received; compression is disabled, closing connection")
			return errors.New("unexpected OP_COMPRESSED")
		case opQuery:
			nb, ok := s.handleLegacyQuery(body)
			if !ok {
				s.log.Warn("legacy OP_QUERY other than hello/isMaster refused; closing connection")
				return errors.New("unsupported OP_QUERY")
			}
			body = nb
		case opMsg:
			out, forward, err := s.handleMsg(h, body)
			if err != nil {
				return err
			}
			if !forward {
				continue
			}
			body = out
		default:
			// OP_INSERT, OP_UPDATE, OP_DELETE and other legacy opcodes would
			// bypass the rewriter (servers up to 5.0 still execute them).
			s.log.Warn("unsupported opcode refused; closing connection", "opcode", h.opCode)
			return fmt.Errorf("unsupported opcode %d", h.opCode)
		}
		if err := writeMessage(s.server, h, body); err != nil {
			return err
		}
	}
}

// handleLegacyQuery applies the hello edits to an OP_QUERY handshake.
// handleLegacyQuery accepts OP_QUERY only for the hello/isMaster handshake
// that drivers send before they switch to OP_MSG. ok is false for anything
// else: servers up to 5.0 would execute other commands sent this way
// without the proxy seeing them.
func (s *session) handleLegacyQuery(body []byte) (out []byte, ok bool) {
	q, err := parseOpQuery(body)
	if err != nil || !strings.HasSuffix(q.coll, ".$cmd") {
		return nil, false
	}
	var doc bson.D
	if bson.Unmarshal(q.query, &doc) != nil || len(doc) == 0 {
		return nil, false
	}
	target := &doc
	var inner bson.D
	wrapped := doc[0].Key == "$query"
	if wrapped {
		var isDoc bool
		if inner, isDoc = doc[0].Value.(bson.D); !isDoc {
			return nil, false
		}
		target = &inner
	}
	if len(*target) == 0 {
		return nil, false
	}
	if n := strings.ToLower((*target)[0].Key); n != "hello" && n != "ismaster" {
		return nil, false
	}
	if !s.handshake(target) {
		return body, true
	}
	if wrapped {
		doc[0].Value = inner
	}
	raw, err := bson.Marshal(doc)
	if err != nil {
		return nil, false
	}
	q.query = raw
	return q.encode(), true
}

// handshake strips compression from hello/isMaster and captures the user
// name. It reports whether the document changed.
func (s *session) handshake(doc *bson.D) bool {
	if len(*doc) == 0 {
		return false
	}
	name := strings.ToLower((*doc)[0].Key)
	if name != "hello" && name != "ismaster" {
		return false
	}
	changed := false
	out := (*doc)[:0:0]
	for _, e := range *doc {
		switch e.Key {
		case "compression":
			changed = true
			continue
		case "speculativeAuthenticate":
			// saslSupportedMechs is not used for identity: it is a client
			// claim the server never verifies.
			if d, ok := e.Value.(bson.D); ok {
				s.setCandidate(scramUser(d))
			}
		}
		out = append(out, e)
	}
	*doc = out
	return changed
}

// scramUser reads n=<user> from a SCRAM client-first message, or "".
func scramUser(d bson.D) string {
	for _, e := range d {
		if e.Key != "payload" {
			continue
		}
		var data []byte
		switch p := e.Value.(type) {
		case bson.Binary:
			data = p.Data
		case string:
			data = []byte(p)
		}
		msg := string(data)
		if i := strings.Index(msg, "n="); i >= 0 {
			rest := msg[i+2:]
			if j := strings.IndexByte(rest, ','); j >= 0 {
				rest = rest[:j]
			}
			return strings.ReplaceAll(strings.ReplaceAll(rest, "=2C", ","), "=3D", "=")
		}
	}
	return ""
}

func (s *session) setCandidate(u string) {
	s.mu.Lock()
	s.authCandidate = u
	s.mu.Unlock()
}

// authReply handles the server's answer to a step of an authentication
// conversation. It reports whether the connection must be closed.
func (s *session) authReply(doc bson.D) bool {
	ok := okValue(doc)
	done, _ := lookup(doc, "done")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		s.authCandidate = ""
		return false
	}
	if d, isBool := done.(bool); !isBool || !d {
		return false
	}
	u := s.authCandidate
	s.authCandidate = ""
	switch {
	case u == "":
		return false
	case s.authUser == "":
		s.authUser = u
		s.ps.SetUser(u)
		s.log = s.log.With("user", u)
		return false
	case s.authUser != u:
		// Older servers let one connection hold several users' rights.
		// Neither user's view is safe for the union, so close.
		s.log.Warn("second authentication as a different user; closing connection")
		return true
	}
	return false
}

// logoutReply resets the caller after a successful logout.
func (s *session) logoutReply(doc bson.D) {
	if !okValue(doc) {
		return
	}
	s.mu.Lock()
	s.authUser, s.authCandidate = "", ""
	s.mu.Unlock()
	s.ps.SetUser("")
}

func okValue(doc bson.D) bool {
	v, _ := lookup(doc, "ok")
	switch n := v.(type) {
	case float64:
		return n == 1
	case int32:
		return n == 1
	case int64:
		return n == 1
	case bool:
		return n
	}
	return false
}

func lookup(d bson.D, key string) (any, bool) {
	for _, e := range d {
		if e.Key == key {
			return e.Value, true
		}
	}
	return nil, false
}

// dupKey returns a key that occurs more than once in d, or "".
func dupKey(d bson.D) string {
	seen := make(map[string]struct{}, len(d))
	for _, e := range d {
		if _, ok := seen[e.Key]; ok {
			return e.Key
		}
		seen[e.Key] = struct{}{}
	}
	return ""
}

func set(d bson.D, key string, v any) bson.D {
	for i, e := range d {
		if e.Key == key {
			d[i].Value = v
			return d
		}
	}
	return append(d, bson.E{Key: key, Value: v})
}

func (s *session) register(reqID int32, rc *reqCtx) {
	s.mu.Lock()
	s.pending[reqID] = rc
	s.mu.Unlock()
}

// handleMsg processes an OP_MSG request. It returns the body to forward,
// or forward=false when the proxy answered (or dropped) the request itself.
// crossCollection lists commands that can read from or write to a
// collection other than the one they are addressed to.
var crossCollection = map[string]bool{
	"aggregate": true, "bulkwrite": true, "explain": true, "mapreduce": true,
	"renamecollection": true, "applyops": true, "clonecollectionascapped": true, "create": true,
}

func (s *session) handleMsg(h header, body []byte) ([]byte, bool, error) {
	m, err := parseOpMsg(body)
	if err != nil {
		return nil, false, err
	}
	var cmd bson.D
	if err := bson.Unmarshal(m.body, &cmd); err != nil || len(cmd) == 0 {
		return nil, false, errMalformed
	}
	name := cmd[0].Key
	lname := strings.ToLower(name)
	db, _ := lookup(cmd, "$db")
	dbs, _ := db.(string)
	if dbs != "" {
		s.ps.Database = dbs
	}

	switch lname {
	case "hello", "ismaster":
		if !s.handshake(&cmd) {
			return body, true, nil
		}
		return s.reencode(m, cmd)
	case "saslstart":
		s.setCandidate(scramUser(cmd))
		s.register(h.requestID, &reqCtx{cmd: lname})
		return body, true, nil
	case "saslcontinue", "logout":
		s.register(h.requestID, &reqCtx{cmd: lname})
		return body, true, nil
	}

	coll, _ := cmd[0].Value.(string)
	var ci *collInfo
	if lname == "getmore" {
		c, _ := lookup(cmd, "collection")
		cs, _ := c.(string)
		ci = s.srv.info(dbs, cs)
		if id, ok := cmd[0].Value.(int64); ok {
			s.mu.Lock()
			if known := s.cursors[id]; known != nil {
				ci = known
			}
			s.mu.Unlock()
		}
	} else {
		ci = s.srv.info(dbs, coll)
	}

	if ci == nil {
		if lname == "explain" {
			// explain wraps a command: {explain: {find: "users", filter: ...}}.
			if inner, ok := cmd[0].Value.(bson.D); ok && len(inner) > 0 {
				if c, ok := inner[0].Value.(string); ok && s.srv.info(dbs, c) != nil {
					return s.refuse(h, m, fmt.Sprintf("explain on protected collection %s.%s is not supported", dbs, c))
				}
			}
		}
		if crossCollection[lname] {
			if n := mentionsCollection(cmd, s.srv.protected); n != "" {
				return s.refuse(h, m, fmt.Sprintf("%s referencing protected collection %s is not supported", name, n))
			}
			if lname == "bulkwrite" {
				for _, seq := range m.seqs {
					for _, d := range seq.docs {
						if ns, err := d.LookupErr("ns"); err == nil {
							if v, ok := ns.StringValueOK(); ok && s.srv.colls[v] != nil {
								return s.refuse(h, m, "bulkWrite on protected collection "+v+" is not supported")
							}
						}
					}
				}
			}
		}
		return body, true, nil
	}

	fp := name + " " + ci.ns
	if !s.srv.enforce() {
		if _, err := s.rewriteCommand(lname, ci, cmd, m); err != nil {
			s.log.Warn("observe: enforce would reject command", "reason", err.Error(), "fingerprint", fp)
		}
		s.register(h.requestID, &reqCtx{cmd: lname, ci: ci, fingerprint: fp})
		return body, true, nil
	}
	if m.flags&flagMoreToCome != 0 {
		s.log.Warn("unacknowledged write to a protected collection dropped; it cannot report an error", "fingerprint", fp)
		return nil, false, nil
	}
	newCmd, err := s.rewriteCommand(lname, ci, cmd, m)
	if err != nil {
		var re *rejectError
		if errors.As(err, &re) {
			s.log.Info("command rejected", "reason", re.msg, "fingerprint", fp)
			return nil, false, s.replyError(h.requestID, re.msg)
		}
		return nil, false, err
	}
	if (lname == "find" || lname == "getmore" || lname == "findandmodify") && s.ps.LimitExhausted() {
		st := s.ps.Begin(fp)
		st.MarkBlocked()
		st.Finish()
		return nil, false, s.replyError(h.requestID, "decrypt limit exceeded for caller "+s.ps.Caller()+"; try again later")
	}
	m.flags &^= flagExhaustAllowed
	rc := &reqCtx{cmd: lname, ci: ci, fingerprint: fp}
	if id, ok := cmd[0].Value.(int64); ok && lname == "getmore" {
		rc.cursorID = id
	}
	s.register(h.requestID, rc)
	return s.reencode(m, newCmd)
}

func (s *session) refuse(h header, _ *opMsgData, msg string) ([]byte, bool, error) {
	if !s.srv.enforce() {
		s.log.Warn("observe: enforce would reject command", "reason", msg)
		return nil, true, nil
	}
	s.log.Info("command rejected", "reason", msg)
	return nil, false, s.replyError(h.requestID, msg)
}

func (s *session) reencode(m *opMsgData, cmd bson.D) ([]byte, bool, error) {
	raw, err := bson.Marshal(cmd)
	if err != nil {
		return nil, false, err
	}
	m.body = raw
	return m.encode(), true, nil
}

// rewriteCommand applies the command table to a command on a protected
// collection. Kind-1 document sequences are rewritten in place.
func (s *session) rewriteCommand(lname string, ci *collInfo, cmd bson.D, m *opMsgData) (bson.D, error) {
	rw := s.srv.rw
	// The rewriter reads the first occurrence of a key. Refuse duplicates
	// rather than rely on which one the server would use.
	if k := dupKey(cmd); k != "" {
		return nil, reject("duplicate field %s in command on protected collection %s", k, ci.ns)
	}
	// docs returns the documents of field, from the command or a kind-1 section.
	eachDoc := func(field string, fn func(bson.D) (bson.D, error)) error {
		if v, ok := lookup(cmd, field); ok {
			arr, ok := v.(bson.A)
			if !ok {
				return reject("%s must be an array", field)
			}
			for i, x := range arr {
				d, ok := x.(bson.D)
				if !ok {
					return reject("%s entries must be documents", field)
				}
				nd, err := fn(d)
				if err != nil {
					return err
				}
				arr[i] = nd
			}
		}
		for si := range m.seqs {
			if m.seqs[si].id != field {
				continue
			}
			for i, raw := range m.seqs[si].docs {
				var d bson.D
				if err := bson.Unmarshal(raw, &d); err != nil {
					return err
				}
				nd, err := fn(d)
				if err != nil {
					return err
				}
				b, err := bson.Marshal(nd)
				if err != nil {
					return err
				}
				m.seqs[si].docs[i] = b
			}
		}
		return nil
	}
	filterOf := func(d bson.D, key string) (bson.D, error) {
		v, ok := lookup(d, key)
		if !ok || v == nil {
			return nil, nil
		}
		f, ok := v.(bson.D)
		if !ok {
			return nil, reject("%s must be a document", key)
		}
		return f, nil
	}

	switch lname {
	case "insert":
		return cmd, eachDoc("documents", func(d bson.D) (bson.D, error) { return rw.transformDoc(ci, d, "") })
	case "update":
		return cmd, eachDoc("updates", func(st bson.D) (bson.D, error) {
			if k := dupKey(st); k != "" {
				return nil, reject("duplicate field %s in update statement", k)
			}
			q, err := filterOf(st, "q")
			if err != nil {
				return nil, err
			}
			nq, err := rw.rewriteFilter(ci, q)
			if err != nil {
				return nil, err
			}
			upsert, _ := lookup(st, "upsert")
			isUpsert, _ := upsert.(bool)
			u, _ := lookup(st, "u")
			nu, err := rw.rewriteUpdate(ci, u, q, isUpsert)
			if err != nil {
				return nil, err
			}
			st = set(st, "q", nq)
			return set(st, "u", nu), nil
		})
	case "delete":
		return cmd, eachDoc("deletes", func(st bson.D) (bson.D, error) {
			if k := dupKey(st); k != "" {
				return nil, reject("duplicate field %s in delete statement", k)
			}
			q, err := filterOf(st, "q")
			if err != nil {
				return nil, err
			}
			nq, err := rw.rewriteFilter(ci, q)
			if err != nil {
				return nil, err
			}
			return set(st, "q", nq), nil
		})
	case "find":
		f, err := filterOf(cmd, "filter")
		if err != nil {
			return nil, err
		}
		if f != nil {
			nf, err := rw.rewriteFilter(ci, f)
			if err != nil {
				return nil, err
			}
			cmd = set(cmd, "filter", nf)
		}
		if v, ok := lookup(cmd, "sort"); ok {
			if err := checkSort(ci, v); err != nil {
				return nil, err
			}
		}
		if v, ok := lookup(cmd, "projection"); ok {
			if err := checkProjection(ci, v); err != nil {
				return nil, err
			}
		}
		for _, k := range []string{"min", "max", "hint"} {
			if v, ok := lookup(cmd, k); ok {
				if err := checkSort(ci, v); err != nil {
					return nil, err
				}
			}
		}
		return cmd, nil
	case "findandmodify":
		q, err := filterOf(cmd, "query")
		if err != nil {
			return nil, err
		}
		if q != nil {
			nq, err := rw.rewriteFilter(ci, q)
			if err != nil {
				return nil, err
			}
			cmd = set(cmd, "query", nq)
		}
		if v, ok := lookup(cmd, "sort"); ok {
			if err := checkSort(ci, v); err != nil {
				return nil, err
			}
		}
		if v, ok := lookup(cmd, "fields"); ok {
			if err := checkProjection(ci, v); err != nil {
				return nil, err
			}
		}
		if u, ok := lookup(cmd, "update"); ok {
			upsert, _ := lookup(cmd, "upsert")
			isUpsert, _ := upsert.(bool)
			nu, err := rw.rewriteUpdate(ci, u, q, isUpsert)
			if err != nil {
				return nil, err
			}
			cmd = set(cmd, "update", nu)
		}
		return cmd, nil
	case "getmore", "killcursors", "listindexes", "createindexes", "dropindexes", "drop", "create", "collstats", "collmod", "validate":
		return cmd, nil
	}
	return nil, reject("%s is not supported on protected collection %s", cmd[0].Key, ci.ns)
}

// ---------------------------------------------------------------------------
// server -> client

func (s *session) serverLoop() error {
	for {
		h, body, err := readMessage(s.sr, nil)
		if err != nil {
			return err
		}
		s.mu.Lock()
		rc := s.pending[h.responseTo]
		delete(s.pending, h.responseTo)
		s.mu.Unlock()
		if rc == nil || h.opCode != opMsg {
			if err := s.writeClient(h, body); err != nil {
				return err
			}
			continue
		}
		out, closeConn, err := s.processReply(rc, h, body)
		if err != nil {
			return err
		}
		if closeConn {
			return errors.New("connection closed by the proxy (canary read or a second authentication)")
		}
		if out == nil {
			continue
		}
		if err := s.writeClient(h, out); err != nil {
			return err
		}
	}
}

// processReply decrypts documents in a reply. On a decrypt error it sends
// an error reply instead.
func (s *session) processReply(rc *reqCtx, h header, body []byte) ([]byte, bool, error) {
	m, err := parseOpMsg(body)
	if err != nil {
		return nil, false, err
	}
	if m.flags&flagMoreToCome != 0 {
		s.register(h.requestID, rc)
	}
	switch rc.cmd {
	case "find", "getmore", "findandmodify", "saslstart", "saslcontinue", "logout":
	default:
		return body, false, nil
	}
	var doc bson.D
	if err := bson.Unmarshal(m.body, &doc); err != nil {
		return nil, false, err
	}
	switch rc.cmd {
	case "saslstart", "saslcontinue":
		return body, s.authReply(doc), nil
	case "logout":
		s.logoutReply(doc)
		return body, false, nil
	}
	st := s.ps.Begin(rc.fingerprint)
	defer st.Finish()
	fail := func(err error) ([]byte, bool, error) {
		if st.CloseConn {
			s.log.Warn("canary read; closing connection (alert_and_block)")
			return nil, true, nil
		}
		msg := "a protected value in " + rc.ci.ns + " failed authentication"
		if errors.Is(err, protect.ErrLimit) {
			msg = "decrypt limit exceeded for caller " + s.ps.Caller() + "; try again later"
		}
		return nil, false, s.replyError(h.responseTo, msg)
	}
	reveal := func(arr bson.A) error {
		for i, x := range arr {
			d, ok := x.(bson.D)
			if !ok {
				continue
			}
			nd, err := revealDoc(st, rc.ci, d, "")
			if err != nil {
				return err
			}
			if st.CloseConn {
				return errors.New("canary")
			}
			arr[i] = nd
		}
		return nil
	}

	switch rc.cmd {
	case "find", "getmore":
		cur, ok := lookup(doc, "cursor")
		cd, ok2 := cur.(bson.D)
		if !ok || !ok2 {
			return body, false, nil
		}
		for i, e := range cd {
			switch e.Key {
			case "firstBatch", "nextBatch":
				if arr, ok := e.Value.(bson.A); ok {
					if err := reveal(arr); err != nil {
						return fail(err)
					}
					cd[i].Value = arr
				}
			case "id":
				if id, ok := e.Value.(int64); ok {
					s.mu.Lock()
					if id != 0 {
						s.cursors[id] = rc.ci
					} else if rc.cursorID != 0 {
						delete(s.cursors, rc.cursorID)
					}
					s.mu.Unlock()
				}
			}
		}
		doc = set(doc, "cursor", cd)
	case "findandmodify":
		if v, ok := lookup(doc, "value"); ok {
			if d, ok := v.(bson.D); ok {
				nd, err := revealDoc(st, rc.ci, d, "")
				if err != nil || st.CloseConn {
					return fail(err)
				}
				doc = set(doc, "value", nd)
			}
		}
	}
	raw, err := bson.Marshal(doc)
	if err != nil {
		return nil, false, err
	}
	m.body = raw
	return m.encode(), false, nil
}
