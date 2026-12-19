package proofbundle

import (
	"debug/elf"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Evidence is the capability evidence one business artifact
// carries in the bundle: what static extraction from the
// built artifact itself establishes, and nothing beyond it.
// The framework delivers its capability surface to a business
// library as a table of function pointers (first form, C
// form) or as an interface value (first form, Go form; second
// form likewise), never as linkable symbols, so which entries
// a library calls leaves no trace in the artifact's symbols:
// extraction establishes that the artifact is a business
// artifact of its form (its entry, its contract linkage), the
// complete set of symbols it leaves undefined, and whether
// any of those is a direct network-egress primitive of its
// own. It does not establish, and the bundle does not claim,
// which framework entries the artifact calls at run time.
type Evidence struct {
	// Artifact is the artifact's base file name.
	Artifact string
	// EntryExported reports whether the artifact carries
	// its form's framework entry (first form: the
	// RatlsPluginStart symbol; second form: the RatlsInit
	// symbol), as a defined dynamic symbol or, for a Go
	// plugin's package-level variable, a symbol table entry
	// of that name.
	EntryExported bool
	// ContractLinked reports whether the artifact's symbol
	// table shows it linked against the form's contract
	// package (the package-hash symbol the Go toolchain
	// leaves for the pluginapi or initapi package).
	ContractLinked bool
	// UndefinedSymbols is the artifact's complete set of
	// undefined dynamic symbols, sorted.
	UndefinedSymbols []string
	// EgressPrimitives is the subset of UndefinedSymbols
	// that are direct network-egress primitives (the
	// socket call family): an artifact importing one does
	// its own networking outside the framework's boundary.
	EgressPrimitives []string
}

// egressPrimitiveNames is the screen the finalize
// cross-check applies: the libc entry points through which
// a dynamically linked artifact opens its own network
// egress. Name resolution (getaddrinfo and friends) is not
// in the set: the Go runtime's own resolver leaves those
// undefined in every Go-built artifact, so they distinguish
// nothing.
var egressPrimitiveNames = map[string]bool{
	"socket":   true,
	"connect":  true,
	"sendto":   true,
	"sendmsg":  true,
	"sendmmsg": true,
}

// ExtractEvidence statically inspects one built artifact
// (an ELF shared object or executable) and returns what the
// inspection establishes. entrySymbol is the form's
// framework entry name (RatlsPluginStart or RatlsInit);
// contractPackage is the form's contract package path
// (pluginapi or initapi), matched against the package-hash
// symbols a Go artifact carries.
func ExtractEvidence(path, entrySymbol, contractPackage string) (Evidence, error) {
	f, err := elf.Open(path)
	if err != nil {
		return Evidence{}, fmt.Errorf("inspect the business artifact %s: %w", path, err)
	}
	defer f.Close()
	ev := Evidence{Artifact: filepath.Base(path)}

	// A statically linked artifact has no dynamic symbol
	// table at all: that is a finding (it leaves nothing
	// undefined), not an inspection failure.
	dynSymbols, err := f.DynamicSymbols()
	if err != nil {
		if f.Section(".dynsym") == nil {
			dynSymbols = nil
		} else {
			return Evidence{}, fmt.Errorf("inspect the business artifact %s: read its dynamic symbols: %w", path, err)
		}
	}
	undefined := map[string]bool{}
	for _, s := range dynSymbols {
		if s.Name == "" {
			continue
		}
		if s.Section == elf.SHN_UNDEF {
			undefined[s.Name] = true
		} else if s.Name == entrySymbol || strings.HasSuffix(s.Name, "."+entrySymbol) {
			ev.EntryExported = true
		}
	}
	for name := range undefined {
		ev.UndefinedSymbols = append(ev.UndefinedSymbols, name)
		if egressPrimitiveNames[name] {
			ev.EgressPrimitives = append(ev.EgressPrimitives, name)
		}
	}
	sort.Strings(ev.UndefinedSymbols)
	sort.Strings(ev.EgressPrimitives)

	// The full symbol table, when the artifact carries one:
	// a Go plugin's entry is a package-level variable whose
	// dynamic form is qualified by its package path, and the
	// contract linkage shows as the contract package's hash
	// symbol. A stripped artifact simply shows neither, and
	// the evidence records that.
	if symtab := f.Section(".symtab"); symtab != nil {
		symbols, err := f.Symbols()
		if err == nil {
			for _, s := range symbols {
				if s.Name == entrySymbol || strings.HasSuffix(s.Name, "."+entrySymbol) {
					ev.EntryExported = true
				}
				if strings.HasPrefix(s.Name, "go:link.pkghash.") &&
					strings.TrimPrefix(s.Name, "go:link.pkghash.") == contractPackage {
					ev.ContractLinked = true
				}
			}
		}
	}
	if ev.UndefinedSymbols == nil {
		ev.UndefinedSymbols = []string{}
	}
	if ev.EgressPrimitives == nil {
		ev.EgressPrimitives = []string{}
	}
	return ev, nil
}

// CrossCheck is the finalize cross-check of the declared
// declassification list against the extracted evidence: an
// artifact that statically shows its own direct
// network-egress primitives, with no declassification entry
// declared at all, is an understated deployment and must not
// ship. What the check covers is exactly what extraction
// establishes (see Evidence): an artifact's own direct
// egress imports. A business that egresses only through the
// framework's own channels shows nothing here, and its
// egress stands or falls by the operator's declaration,
// which the bundle carries verbatim.
func CrossCheck(evidence []Evidence, list []DeclassificationEntry) error {
	var shown []string
	for _, ev := range evidence {
		for _, p := range ev.EgressPrimitives {
			shown = append(shown, fmt.Sprintf("%s imports %s", ev.Artifact, p))
		}
	}
	if len(shown) > 0 && len(list) == 0 {
		return fmt.Errorf("the packaging declares no declassification entry, but the capability evidence shows direct network egress in the business artifact (%s): declare the egress in the packaging configuration, or remove it from the artifact", strings.Join(shown, "; "))
	}
	return nil
}
