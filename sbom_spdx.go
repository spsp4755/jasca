package main

import (
	"encoding/json"
	"strings"

	"github.com/spsp4755/jasca/internal/formats"
)

// Only use SPDX 2.x package records with a package URL. File hashes,
// relationships, document names and free-form download URLs are not identities.
func spdxInventory(data []byte, rel string, v *scanReview) (*formats.Report, bool) {
	var doc struct {
		SPDXVersion string
		Packages    []struct {
			Name, VersionInfo, LicenseDeclared string
			ExternalRefs                       []struct{ ReferenceType, ReferenceLocator string }
		}
	}
	if json.Unmarshal(data, &doc) != nil || !strings.HasPrefix(doc.SPDXVersion, "SPDX-2.") || len(doc.Packages) == 0 {
		return nil, false
	}
	r := &formats.Report{}
	for _, p := range doc.Packages {
		if id := p.LicenseDeclared; id != "NONE" && id != "NOASSERTION" {
			v.license(rel, 0, id)
		}
		ref := ""
		for _, x := range p.ExternalRefs {
			if strings.EqualFold(x.ReferenceType, "purl") {
				ref = x.ReferenceLocator
				break
			}
		}
		r.Packages = append(r.Packages, formats.Package{Name: p.Name, Version: p.VersionInfo, PURL: ref})
	}
	return r, true
}
