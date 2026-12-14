// Package decoy plants, finds and removes canary records. Canary values are
// realistic but can never belong to a real person: emails use the policy's
// canary domain, phone numbers use the 555-0100..0199 range reserved for
// fiction, and SSN-shaped values use area number 666, which is never issued.
//
// Nothing records which rows are canaries. They are recognised only because
// their protected values open with the canary key.
package decoy

import (
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/brianvoe/gofakeit/v7"
)

// Generator produces fake values.
type Generator struct {
	Domain string
	f      *gofakeit.Faker
	r      *rand.Rand
}

// NewGenerator returns a generator for the canary email domain.
func NewGenerator(domain string) *Generator {
	// The seed comes from crypto/rand: with a guessable seed (say, the
	// planting time) an attacker could regenerate the canary values, find
	// those rows by blind index without decrypting them, and skip them.
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	seed := binary.LittleEndian.Uint64(b[:])
	return &Generator{Domain: domain, f: gofakeit.New(seed), r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} //nolint:gosec
}

// ProtectedValue returns a fake value for a protected field, chosen from
// the field name and its mask.
func (g *Generator) ProtectedValue(field, mask string) string {
	name := strings.ToLower(field)
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	switch {
	case mask == "email" || strings.Contains(name, "email"):
		return g.Email()
	case strings.Contains(name, "ssn") || strings.Contains(name, "social") || strings.Contains(name, "tax_id"):
		return g.SSN()
	case strings.Contains(name, "phone") || strings.Contains(name, "mobile") || strings.Contains(name, "tel"):
		return g.Phone()
	case strings.Contains(name, "card") || strings.Contains(name, "pan"):
		return g.Card()
	case strings.Contains(name, "street") || strings.Contains(name, "address"):
		return g.f.Street()
	case strings.Contains(name, "city"):
		return g.f.City()
	case strings.Contains(name, "zip") || strings.Contains(name, "postal"):
		return g.f.Zip()
	case mask == "initials" || strings.Contains(name, "name"):
		return g.f.FirstName() + " " + g.f.LastName()
	}
	return g.f.Word() + " " + g.f.Word()
}

// Email returns first.last.NNNN@<canary domain>.
func (g *Generator) Email() string {
	return fmt.Sprintf("%s.%s.%04d@%s", strings.ToLower(g.f.FirstName()), strings.ToLower(g.f.LastName()), g.r.IntN(10000), g.Domain)
}

// SSN returns an SSN-shaped value with the never-issued area number 666.
func (g *Generator) SSN() string {
	return fmt.Sprintf("666-%02d-%04d", 1+g.r.IntN(99), 1+g.r.IntN(9999))
}

// Phone returns a number in the 555-0100..0199 fictional range.
func (g *Generator) Phone() string {
	areas := []int{201, 212, 303, 312, 415, 512, 617, 702, 808, 919}
	return fmt.Sprintf("(%d) 555-01%02d", areas[g.r.IntN(len(areas))], g.r.IntN(100))
}

// Card returns a Luhn-valid 16-digit number with major industry
// identifier 0, which is not assigned to card issuers.
func (g *Generator) Card() string {
	d := make([]int, 16)
	for i := 1; i < 15; i++ {
		d[i] = g.r.IntN(10)
	}
	sum := 0
	for i := 14; i >= 0; i-- {
		n := d[i]
		if (14-i)%2 == 0 {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	d[15] = (10 - sum%10) % 10
	var b strings.Builder
	for i, n := range d {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(byte('0' + n))
	}
	return b.String()
}

// PlainValue returns a plausible value for a required, unprotected column
// of the given PostgreSQL type, or ok=false when none is known.
func (g *Generator) PlainValue(column, pgType string) (any, bool) {
	t := strings.ToLower(pgType)
	c := strings.ToLower(column)
	switch {
	case strings.HasPrefix(t, "character") || t == "text" || strings.HasPrefix(t, "varchar"):
		switch {
		case strings.Contains(c, "plan") || strings.Contains(c, "tier"):
			return []string{"free", "pro", "team"}[g.r.IntN(3)], true
		case strings.Contains(c, "status"):
			return "active", true
		case strings.Contains(c, "country"):
			return "US", true
		case strings.Contains(c, "city"):
			return g.f.City(), true
		case strings.Contains(c, "name"):
			return g.f.LastName(), true
		}
		return g.f.Word(), true
	case t == "integer" || t == "bigint" || t == "smallint":
		return g.r.IntN(1000), true
	case strings.HasPrefix(t, "numeric") || t == "double precision" || t == "real":
		return float64(g.r.IntN(100000)) / 100, true
	case t == "boolean":
		return g.r.IntN(2) == 0, true
	case strings.HasPrefix(t, "timestamp"):
		return time.Now().Add(-time.Duration(g.r.IntN(365*24)) * time.Hour).UTC(), true
	case t == "date":
		return time.Now().AddDate(0, 0, -g.r.IntN(365)).UTC().Format("2006-01-02"), true
	case t == "uuid":
		return g.f.UUID(), true
	case t == "jsonb" || t == "json":
		return "{}", true
	}
	return nil, false
}
