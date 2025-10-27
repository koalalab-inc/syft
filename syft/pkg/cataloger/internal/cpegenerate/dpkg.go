package cpegenerate

import "github.com/anchore/syft/syft/pkg"

func candidateVendorsForDpkg(p pkg.Package) fieldCandidateSet {
	vendors := newFieldCandidateSet()

	switch m := p.Metadata.(type) {
	case pkg.DpkgArchiveEntry:
		if m.Vendor != "" {
			vendors.add(fieldCandidate{
				value:                 normalizeName(m.Vendor),
				disallowSubSelections: true,
			})
		}
	case pkg.DpkgDBEntry:
		if m.Vendor != "" {
			vendors.add(fieldCandidate{
				value:                 normalizeName(m.Vendor),
				disallowSubSelections: true,
			})
		}
	}

	return vendors
}
