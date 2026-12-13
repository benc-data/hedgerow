package pg

import (
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/fieldveil/fieldveil/internal/policy"
)

type colPlan struct {
	ref  *policy.FieldRef // protected column to decrypt
	drop bool             // blind-index column to hide
}

// rowPlan says how to transform the DataRows that follow a RowDescription.
type rowPlan struct {
	cols       []colPlan
	dropped    int
	active     bool
	clientDesc []byte // RowDescription body the client sees
}

// buildRowPlan marks protected and blind-index columns using the table OID
// and column number PostgreSQL sends, and strips blind-index columns.
func (s *session) buildRowPlan(rd *pgproto3.RowDescription) *rowPlan {
	return buildRowPlan(s.srv.cat, rd)
}

func buildRowPlan(cat *Catalog, rd *pgproto3.RowDescription) *rowPlan {
	p := &rowPlan{cols: make([]colPlan, len(rd.Fields))}
	kept := make([]pgproto3.FieldDescription, 0, len(rd.Fields))
	for i, f := range rd.Fields {
		if f.TableOID != 0 {
			if ci, ok := cat.Lookup(f.TableOID, f.TableAttributeNumber); ok {
				p.active = true
				if ci.bidx {
					p.cols[i].drop = true
					p.dropped++
					continue
				}
				ref := ci.ref
				p.cols[i].ref = &ref
			}
		}
		kept = append(kept, f)
	}
	out := *rd
	out.Fields = kept
	enc, err := out.Encode(nil)
	if err == nil {
		p.clientDesc = enc[5:]
	}
	return p
}
