package mongo

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/benc-data/hedgerow/internal/netguard"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// Opcodes.
const (
	opReply      = 1
	opQuery      = 2004
	opCompressed = 2012
	opMsg        = 2013
)

// OP_MSG flag bits.
const (
	flagChecksumPresent = 1 << 0
	flagMoreToCome      = 1 << 1
	flagExhaustAllowed  = 1 << 16
)

const (
	headerLen     = 16
	maxMessageLen = 64 << 20
)

type header struct {
	length     int32
	requestID  int32
	responseTo int32
	opCode     int32
}

// readMessage reads one message. g sets client read deadlines and the size
// limit; it is nil for upstream reads.
func readMessage(r *bufio.Reader, g *netguard.Guard) (header, []byte, error) {
	var hb [headerLen]byte
	g.AwaitMessage()
	if _, err := io.ReadFull(r, hb[:]); err != nil {
		return header{}, nil, err
	}
	g.InMessage()
	h := header{
		length:     int32(binary.LittleEndian.Uint32(hb[0:])),
		requestID:  int32(binary.LittleEndian.Uint32(hb[4:])),
		responseTo: int32(binary.LittleEndian.Uint32(hb[8:])),
		opCode:     int32(binary.LittleEndian.Uint32(hb[12:])),
	}
	if h.length < headerLen || int(h.length) > g.MaxMessage(maxMessageLen) {
		return header{}, nil, fmt.Errorf("invalid message length %d", h.length)
	}
	body, err := netguard.ReadBody(r, int(h.length-headerLen))
	if err != nil {
		return header{}, nil, err
	}
	return h, body, nil
}

func writeMessage(w io.Writer, h header, body []byte) error {
	buf := make([]byte, headerLen, headerLen+len(body))
	binary.LittleEndian.PutUint32(buf[0:], uint32(headerLen+len(body)))
	binary.LittleEndian.PutUint32(buf[4:], uint32(h.requestID))
	binary.LittleEndian.PutUint32(buf[8:], uint32(h.responseTo))
	binary.LittleEndian.PutUint32(buf[12:], uint32(h.opCode))
	buf = append(buf, body...)
	_, err := w.Write(buf)
	return err
}

// docSeq is a kind-1 section: a named sequence of documents.
type docSeq struct {
	id   string
	docs []bson.Raw
}

// opMsgData is a decoded OP_MSG.
type opMsgData struct {
	flags uint32
	body  bson.Raw
	seqs  []docSeq
}

var errMalformed = errors.New("malformed OP_MSG")

func readDoc(b []byte) (bson.Raw, []byte, error) {
	if len(b) < 5 {
		return nil, nil, errMalformed
	}
	n := int(int32(binary.LittleEndian.Uint32(b)))
	if n < 5 || n > len(b) {
		return nil, nil, errMalformed
	}
	doc := bson.Raw(b[:n])
	if err := doc.Validate(); err != nil {
		return nil, nil, errMalformed
	}
	return doc, b[n:], nil
}

// parseOpMsg decodes an OP_MSG body (after the header).
func parseOpMsg(b []byte) (*opMsgData, error) {
	if len(b) < 5 {
		return nil, errMalformed
	}
	m := &opMsgData{flags: binary.LittleEndian.Uint32(b)}
	rest := b[4:]
	if m.flags&flagChecksumPresent != 0 {
		if len(rest) < 4 {
			return nil, errMalformed
		}
		rest = rest[:len(rest)-4]
	}
	for len(rest) > 0 {
		kind := rest[0]
		rest = rest[1:]
		switch kind {
		case 0:
			if m.body != nil {
				return nil, errMalformed
			}
			doc, r, err := readDoc(rest)
			if err != nil {
				return nil, err
			}
			m.body, rest = doc, r
		case 1:
			if len(rest) < 4 {
				return nil, errMalformed
			}
			size := int(int32(binary.LittleEndian.Uint32(rest)))
			if size < 5 || size > len(rest) {
				return nil, errMalformed
			}
			sec := rest[4:size]
			rest = rest[size:]
			i := bytes.IndexByte(sec, 0)
			if i < 0 {
				return nil, errMalformed
			}
			seq := docSeq{id: string(sec[:i])}
			sec = sec[i+1:]
			for len(sec) > 0 {
				doc, r, err := readDoc(sec)
				if err != nil {
					return nil, err
				}
				seq.docs = append(seq.docs, doc)
				sec = r
			}
			m.seqs = append(m.seqs, seq)
		default:
			return nil, errMalformed
		}
	}
	if m.body == nil {
		return nil, errMalformed
	}
	return m, nil
}

// encode serialises the message without a checksum.
func (m *opMsgData) encode() []byte {
	var buf bytes.Buffer
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], m.flags&^flagChecksumPresent)
	buf.Write(u32[:])
	buf.WriteByte(0)
	buf.Write(m.body)
	for _, s := range m.seqs {
		size := 4 + len(s.id) + 1
		for _, d := range s.docs {
			size += len(d)
		}
		buf.WriteByte(1)
		binary.LittleEndian.PutUint32(u32[:], uint32(size))
		buf.Write(u32[:])
		buf.WriteString(s.id)
		buf.WriteByte(0)
		for _, d := range s.docs {
			buf.Write(d)
		}
	}
	return buf.Bytes()
}

// opQueryData is a legacy OP_QUERY, used only for handshakes.
type opQueryData struct {
	flags    int32
	coll     string
	skip     int32
	ret      int32
	query    bson.Raw
	selector bson.Raw
}

func parseOpQuery(b []byte) (*opQueryData, error) {
	if len(b) < 4 {
		return nil, errMalformed
	}
	q := &opQueryData{flags: int32(binary.LittleEndian.Uint32(b))}
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 || len(rest) < i+9 {
		return nil, errMalformed
	}
	q.coll = string(rest[:i])
	rest = rest[i+1:]
	q.skip = int32(binary.LittleEndian.Uint32(rest))
	q.ret = int32(binary.LittleEndian.Uint32(rest[4:]))
	rest = rest[8:]
	doc, rest, err := readDoc(rest)
	if err != nil {
		return nil, err
	}
	q.query = doc
	if len(rest) > 0 {
		if q.selector, _, err = readDoc(rest); err != nil {
			return nil, err
		}
	}
	return q, nil
}

func (q *opQueryData) encode() []byte {
	var buf bytes.Buffer
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(q.flags))
	buf.Write(u32[:])
	buf.WriteString(q.coll)
	buf.WriteByte(0)
	binary.LittleEndian.PutUint32(u32[:], uint32(q.skip))
	buf.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(q.ret))
	buf.Write(u32[:])
	buf.Write(q.query)
	buf.Write(q.selector)
	return buf.Bytes()
}
