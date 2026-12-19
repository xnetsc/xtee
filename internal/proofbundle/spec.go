package proofbundle

import (
	"crypto/sha256"
	"fmt"
)

// Spec is the universal data-handling spec, parsed from its
// machine-readable form (docs/proof-spec.json). The spec is
// obtained out of band, from the publication channel, never
// from the node being verified: a spec the node itself
// supplied would make the verification circular. The bytes a
// caller pins are the canonical bytes; their SHA-256 is the
// hash a bundle names.
type Spec struct {
	// Canonical is the pinned canonical bytes, exactly as
	// supplied.
	Canonical []byte
	// Hash is the SHA-256 of Canonical.
	Hash    [32]byte
	ID      string
	Version string
	// Clauses are the spec's universal clauses, in the
	// spec's own order, each with its plain-language
	// statement as authored in the spec itself.
	Clauses []SpecClause
	// Egress is the spec's enumeration of the ways anything
	// can leave the plugin boundary.
	Egress []SpecEgress
	// Classes is the spec's class table: every class of
	// data, with its recipient set.
	Classes []SpecClass
	// DeclassificationStatement is the spec's own plain
	// statement of what an exception entry is.
	DeclassificationStatement string
}

// SpecClause is one universal clause of the spec.
type SpecClause struct {
	ID        string
	Statement string
}

// SpecEgress is one enumerated exit of the plugin boundary.
type SpecEgress struct {
	ID         string
	Forms      []string
	Recipients string
	Statement  string
}

// SpecClass is one row of the spec's class table.
type SpecClass struct {
	ID         string
	Recipients string
	Statement  string
}

// ParseSpec parses pinned spec bytes. The bytes must be in
// canonical form: the hash is taken over the bytes as
// supplied, and a non-canonical copy is refused rather than
// silently re-spelled, so the bytes a client pins are the
// bytes every other party hashes.
func ParseSpec(canonical []byte) (*Spec, error) {
	if !IsCanonical(canonical) {
		return nil, fmt.Errorf("the spec is not in canonical form; pin the published canonical bytes")
	}
	v, err := ParseJSON(canonical)
	if err != nil {
		return nil, fmt.Errorf("parse the spec: %w", err)
	}
	s := &Spec{Canonical: canonical, Hash: sha256.Sum256(canonical)}
	s.ID = StringField(v, "specId")
	s.Version = StringField(v, "specVersion")
	if s.ID == "" || s.Version == "" {
		return nil, fmt.Errorf("the spec carries no specId or no specVersion")
	}
	clauses, err := ObjectArray(v, "clauses")
	if err != nil {
		return nil, fmt.Errorf("spec clauses: %w", err)
	}
	for _, c := range clauses {
		sc := SpecClause{ID: StringField(c, "id"), Statement: StringField(c, "statement")}
		if sc.ID == "" || sc.Statement == "" {
			return nil, fmt.Errorf("a spec clause carries no id or no statement")
		}
		s.Clauses = append(s.Clauses, sc)
	}
	if len(s.Clauses) == 0 {
		return nil, fmt.Errorf("the spec carries no clauses")
	}
	egress, err := ObjectArray(v, "egress")
	if err != nil {
		return nil, fmt.Errorf("spec egress: %w", err)
	}
	for _, e := range egress {
		forms, err := StringArray(e, "forms")
		if err != nil {
			return nil, fmt.Errorf("spec egress forms: %w", err)
		}
		se := SpecEgress{
			ID:         StringField(e, "id"),
			Forms:      forms,
			Recipients: StringField(e, "recipients"),
			Statement:  StringField(e, "statement"),
		}
		if se.ID == "" || se.Statement == "" {
			return nil, fmt.Errorf("a spec egress entry carries no id or no statement")
		}
		s.Egress = append(s.Egress, se)
	}
	classes, err := ObjectArray(v, "classes")
	if err != nil {
		return nil, fmt.Errorf("spec classes: %w", err)
	}
	for _, c := range classes {
		sc := SpecClass{
			ID:         StringField(c, "id"),
			Recipients: StringField(c, "recipients"),
			Statement:  StringField(c, "statement"),
		}
		if sc.ID == "" || sc.Statement == "" {
			return nil, fmt.Errorf("a spec class carries no id or no statement")
		}
		s.Classes = append(s.Classes, sc)
	}
	if d := ObjectField(v, "declassification"); d != nil {
		s.DeclassificationStatement = StringField(d, "statement")
	}
	return s, nil
}
