package pg

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/benc-data/hedgerow/internal/netguard"
)

func frame(typ byte, body []byte) []byte {
	b := []byte{typ, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(len(body)+4))
	return append(b, body...)
}

func TestReadMsgLimits(t *testing.T) {
	g := &netguard.Guard{Limits: netguard.Limits{MaxMessage: 1 << 20}, Conn: nopConn{}}
	ok := frame('Q', append([]byte("SELECT 1"), 0))
	typ, body, err := readMsg(bufio.NewReader(bytes.NewReader(ok)), g)
	if err != nil || typ != 'Q' || string(body) != "SELECT 1\x00" {
		t.Fatalf("got %q %q %v", typ, body, err)
	}
	// A header announcing more than the limit is refused before reading.
	big := []byte{'Q', 0, 0x20, 0, 0}
	if _, _, err := readMsg(bufio.NewReader(bytes.NewReader(big)), g); !errors.Is(err, errMessageTooLarge) {
		t.Fatalf("2 MiB header: %v", err)
	}
	// Lengths below 4 are malformed.
	if _, _, err := readMsg(bufio.NewReader(bytes.NewReader([]byte{'Q', 0, 0, 0, 3})), g); !errors.Is(err, errMessageTooLarge) {
		t.Fatalf("short length: %v", err)
	}
	// During the handshake the limit is 1 MiB even if configured higher.
	g2 := &netguard.Guard{Limits: netguard.Limits{MaxMessage: 64 << 20}, Conn: nopConn{}}
	g2.Handshake()
	if _, _, err := readMsg(bufio.NewReader(bytes.NewReader([]byte{'p', 0, 0x20, 0, 0})), g2); !errors.Is(err, errMessageTooLarge) {
		t.Fatalf("handshake limit: %v", err)
	}
}

// FuzzPGWire feeds arbitrary client bytes through the startup parser,
// message framing and the decoders the session uses.
func FuzzPGWire(f *testing.F) {
	startup := []byte{0, 0, 0, 0, 0, 3, 0, 0}
	startup = append(startup, "user\x00app\x00database\x00app\x00\x00"...)
	binary.BigEndian.PutUint32(startup, uint32(len(startup)))
	f.Add(append(startup, frame('Q', []byte("SELECT 1\x00"))...))
	p, _ := (&pgproto3.Parse{Name: "s", Query: "SELECT $1", ParameterOIDs: []uint32{25}}).Encode(nil)
	b, _ := (&pgproto3.Bind{PreparedStatement: "s", Parameters: [][]byte{[]byte("x")}}).Encode(nil)
	f.Add(append(append(startup, p...), b...))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bufio.NewReader(bytes.NewReader(data))
		pkt, err := readStartup(r)
		if err != nil {
			return
		}
		_ = startupParams(pkt)
		g := &netguard.Guard{Limits: netguard.Limits{MaxMessage: 1 << 20}, Conn: nopConn{}}
		for i := 0; i < 64; i++ {
			typ, body, err := readMsg(r, g)
			if err != nil {
				return
			}
			var m interface{ Decode([]byte) error }
			switch typ {
			case 'Q':
				m = &pgproto3.Query{}
			case 'P':
				m = &pgproto3.Parse{}
			case 'B':
				m = &pgproto3.Bind{}
			case 'D':
				m = &pgproto3.Describe{}
			case 'E':
				m = &pgproto3.Execute{}
			case 'C':
				m = &pgproto3.Close{}
			default:
				continue
			}
			_ = m.Decode(body)
		}
	})
}

// nopConn is a net.Conn whose deadlines are no-ops, for Guard in tests.
type nopConn struct{ net.Conn }

func (nopConn) SetReadDeadline(time.Time) error { return nil }
