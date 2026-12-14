package pg

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/benc-data/hedgerow/internal/netguard"
)

// maxMessageLen bounds a single protocol message (PostgreSQL's own limit
// for most messages is 1 GB).
const maxMessageLen = 1 << 30

// Protocol codes sent in place of a version in the startup packet.
const (
	codeCancelRequest = 80877102
	codeSSLRequest    = 80877103
	codeGSSENCRequest = 80877104
)

var errMessageTooLarge = errors.New("protocol message too large")

// readMsg reads one typed message: type byte, int32 length, body. g sets
// client read deadlines and the size limit; it is nil for upstream reads.
func readMsg(r *bufio.Reader, g *netguard.Guard) (byte, []byte, error) {
	var hdr [5]byte
	g.AwaitMessage()
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	g.InMessage()
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n < 4 || n > g.MaxMessage(maxMessageLen) {
		return 0, nil, fmt.Errorf("%w: type %q length %d", errMessageTooLarge, hdr[0], n)
	}
	body, err := netguard.ReadBody(r, n-4)
	if err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

// writeMsg writes one typed message.
func writeMsg(w *bufio.Writer, typ byte, body []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(body)+4))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// writeRaw writes an already-encoded message (type, length and body).
func writeRaw(w *bufio.Writer, encoded []byte) error {
	_, err := w.Write(encoded)
	return err
}

// readStartup reads an untyped startup-phase packet and returns it whole,
// including its length prefix.
func readStartup(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < 8 || n > 10000 {
		return nil, fmt.Errorf("invalid startup packet length %d", n)
	}
	pkt := make([]byte, n)
	copy(pkt, hdr[:])
	if _, err := io.ReadFull(r, pkt[4:]); err != nil {
		return nil, err
	}
	return pkt, nil
}

// startupParams parses the key/value pairs of a StartupMessage packet.
func startupParams(pkt []byte) map[string]string {
	out := map[string]string{}
	b := pkt[8:]
	for len(b) > 0 {
		k, rest, ok := cutNull(b)
		if !ok || k == "" {
			break
		}
		v, rest2, ok := cutNull(rest)
		if !ok {
			break
		}
		out[k] = v
		b = rest2
	}
	return out
}

func cutNull(b []byte) (string, []byte, bool) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:], true
		}
	}
	return "", nil, false
}

// dataRow is a decoded DataRow; a nil value is SQL NULL.
func decodeDataRow(body []byte) ([][]byte, error) {
	if len(body) < 2 {
		return nil, errors.New("short DataRow")
	}
	n := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	vals := make([][]byte, n)
	for i := 0; i < n; i++ {
		if len(body) < 4 {
			return nil, errors.New("short DataRow")
		}
		l := int32(binary.BigEndian.Uint32(body))
		body = body[4:]
		if l < 0 {
			continue
		}
		if int(l) > len(body) {
			return nil, errors.New("short DataRow")
		}
		vals[i] = body[:l:l]
		body = body[l:]
	}
	return vals, nil
}

func encodeDataRow(vals [][]byte) []byte {
	size := 2
	for _, v := range vals {
		size += 4 + len(v)
	}
	out := make([]byte, 2, size)
	binary.BigEndian.PutUint16(out, uint16(len(vals)))
	var l [4]byte
	for _, v := range vals {
		if v == nil {
			binary.BigEndian.PutUint32(l[:], 0xFFFFFFFF)
			out = append(out, l[:]...)
			continue
		}
		binary.BigEndian.PutUint32(l[:], uint32(len(v)))
		out = append(out, l[:]...)
		out = append(out, v...)
	}
	return out
}
