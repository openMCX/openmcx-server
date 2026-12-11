//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/xml"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TestMCDataPrivateRecipientInOneToOne: the <MCDataPrivateRecipient> of an emergency one-to-one communication is in the
// <EmergencyCall> of the <anyExt> of <Common>/<One-to-One-Communication> (TS 24.484 clause 10.3.2.1 item 8 j ii and
// clause 10.3.2.7; TS 24.282 clause 6.2.8.3.1.1 1)a), b)), whatever <MCData-group-call> says: "LocallyDetermined" for
// any target, "UsePreConfigured" with the single recipient, "UsePreConfigured" without a <uri-entry> when none is
// authorised; absent without <allow-emergency-private-call>. Each document is schema-valid and meets the profile
// constraints.
func TestMCDataPrivateRecipientInOneToOne(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	cfg.Users[0].MCDataID = "sip:alice.mcdata@mcx.test"
	svc := &service{cfg: cfg}
	const bob = "sip:bob.mcdata@mcx.test"
	render := func(policy *MCDataPolicy) string {
		cfg.Users[0].MCData = policy
		data, err := xml.Marshal(svc.mcdataProfileXML(cfg.Users[0]))
		if err != nil {
			test.Fatal(err)
		}
		if err := mcdataProfileSchema.validate(data); err != nil {
			test.Fatalf("MCData profile fails its schema: %v\n%s", err, data)
		}
		if err := mcdataProfileConstraints(data, cfg.Users[0].MCDataID, mcdataProfileDocumentName(cfg.Users[0].profileIndex())); err != nil {
			test.Fatalf("MCData profile fails its constraints: %v\n%s", err, data)
		}
		return strings.ReplaceAll(string(data), ` xmlns="`+mcdataProfileNS+`"`, "")
	}
	oneToOne := func(doc string) string {
		start := strings.Index(doc, "<One-to-One-Communication>")
		if start < 0 {
			return ""
		}
		return doc[start : strings.Index(doc, "</One-to-One-Communication>")+len("</One-to-One-Communication>")]
	}
	const prose = `<ProSeUserID-entry index="0"><User-Info-ID>00</User-Info-ID></ProSeUserID-entry>`
	cases := []struct {
		name   string
		policy *MCDataPolicy
		want   string
	}{
		{"any", &MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateAny: true},
			`<MCDataPrivateRecipient><entry entry-info="LocallyDetermined"><uri-entry></uri-entry></entry>` + prose},
		{"one", &MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateRecipients: []string{bob}},
			`<MCDataPrivateRecipient><entry entry-info="UsePreConfigured"><uri-entry>` + bob + `</uri-entry></entry>` + prose},
		{"none", &MCDataPolicy{EmergencyPrivate: true},
			`<MCDataPrivateRecipient><entry entry-info="UsePreConfigured"><uri-entry></uri-entry></entry>` + prose},
		{"no group call", &MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateAny: true, EmergencyGroupEntry: "none"},
			`<MCDataPrivateRecipient><entry entry-info="LocallyDetermined">`},
		{"with targets", &MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateRecipients: []string{bob}, Targets: []string{bob}},
			`<MCDataPrivateRecipient><entry entry-info="UsePreConfigured"><uri-entry>` + bob + `</uri-entry>`},
	}
	for _, c := range cases {
		doc := render(c.policy)
		one := oneToOne(doc)
		if !strings.Contains(one, "<anyExt><EmergencyCall><MCDataGroupInitiation>") || !strings.Contains(one, c.want) {
			test.Fatalf("%s: <One-to-One-Communication> lacks <anyExt><EmergencyCall> with %s:\n%s", c.name, c.want, doc)
		}
		if len(c.policy.Targets) > 0 && !strings.Contains(one, "<One-to-One-CommunicationListEntry><MCData-ID><uri-entry>"+bob) {
			test.Fatalf("%s: the one-to-one targets are lost:\n%s", c.name, doc)
		}
	}
	// No <allow-emergency-private-call>: no <EmergencyCall> in <One-to-One-Communication>.
	if doc := render(&MCDataPolicy{EmergencyPrivateAny: true, Targets: []string{bob}}); strings.Contains(oneToOne(doc), "EmergencyCall") {
		test.Fatalf("<EmergencyCall> without allow-emergency-private-call:\n%s", doc)
	}
	// The <EmergencyCall> of <MCData-group-call> (its schema type needs an <MCDataPrivateRecipient> too) says the same.
	doc := render(&MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateRecipients: []string{bob}})
	group := doc[strings.Index(doc, "<MCData-group-call>"):]
	if !strings.Contains(group, `<MCDataPrivateRecipient><entry entry-info="UsePreConfigured"><uri-entry>`+bob) {
		test.Fatalf("<MCData-group-call> recipient differs from the one-to-one one:\n%s", doc)
	}
}

// ------------------------------------------------------------------------------
// TestCheckMCDataProfileDocumentsWithPrivateRecipient: the CMS's start-up check of the documents it generates
// (schema and constraints) passes with the <EmergencyCall> of <One-to-One-Communication>.
func TestCheckMCDataProfileDocumentsWithPrivateRecipient(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	cfg.Users[0].MCDataID = "sip:alice.mcdata@mcx.test"
	cfg.Users[0].MCData = &MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateRecipients: []string{"sip:bob.mcdata@mcx.test"},
		Targets: []string{"sip:bob.mcdata@mcx.test"}, EmergencyGroupEntry: "none"}
	cfg.Users[1].MCDataID = "sip:bob.mcdata@mcx.test"
	cfg.Users[1].MCData = &MCDataPolicy{EmergencyPrivate: true, EmergencyPrivateAny: true}
	if err := (&service{cfg: cfg}).checkMCDataProfileDocuments(); err != nil {
		test.Fatal(err)
	}
}
