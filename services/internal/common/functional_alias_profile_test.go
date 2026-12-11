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
// TS 24.484 clauses 8.3.2.1 item 10 g ii, 9.3.2.1 and 10.3.2.1: each service's user profile lists in the <anyExt> of
// <OnNetwork> the functional aliases whose user list for that service names the user, valid against the profile
// schemas; a user no list names gets no <FunctionalAliasList>.
func TestFunctionalAliasListInProfiles(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	cfg.Endpoints.Content = "https://content.mcx.test"
	cfg.Endpoints.MsgStore = "https://msgstore.mcx.test"
	cfg.Users[0].MCDataID = "sip:alice.mcdata@mcx.test"
	cfg.Users[1].MCDataID = "sip:bob.mcdata@mcx.test"
	cfg.FunctionalAliases = []FunctionalAlias{
		{ID: "sip:dispatcher@mcx.test", Users: []string{cfg.Users[0].MCPTTID}, MaxSimultaneousActivations: 1},
		{ID: "sip:medic@mcx.test", Users: []string{cfg.Users[0].MCPTTID, cfg.Users[1].MCPTTID},
			MCVideoUsers: []string{"sip:alice.mcvideo@mcx.test"}, MCDataUsers: []string{"sip:alice.mcdata@mcx.test"},
			MaxSimultaneousActivations: 2},
	}
	svc := &service{cfg: cfg}
	entry := func(alias string) string { return "<entry><uri-entry>" + alias + "</uri-entry></entry>" }

	mcptt, err := xml.Marshal(svc.servedProfileXML(cfg.Users[0]))
	if err != nil {
		test.Fatal(err)
	}
	if err := userProfileSchema.validate(mcptt); err != nil {
		test.Fatalf("MCPTT profile fails its schema: %v\n%s", err, mcptt)
	}
	if want := "<FunctionalAliasList>" + entry("sip:dispatcher@mcx.test") + entry("sip:medic@mcx.test") +
		"</FunctionalAliasList>"; !strings.Contains(string(mcptt), want) {
		test.Fatalf("MCPTT profile lacks %s:\n%s", want, mcptt)
	}
	var doc profileXML
	if err := xml.Unmarshal(mcptt, &doc); err != nil || doc.OnNetwork == nil || doc.OnNetwork.AnyExt == nil ||
		doc.OnNetwork.AnyExt.FunctionalAliasList == nil || len(doc.OnNetwork.AnyExt.FunctionalAliasList.Entries) != 2 {
		test.Fatalf("MCPTT <FunctionalAliasList> does not read back: %v", err)
	}

	video, err := svc.mcvideoProfileXML(cfg.Users[0])
	if err != nil {
		test.Fatal(err)
	}
	raw, _ := xml.Marshal(video)
	if err := mcvideoProfileSchema.validate(raw); err != nil {
		test.Fatalf("MCVideo profile fails its schema: %v\n%s", err, raw)
	}
	if want := "<FunctionalAliasList>" + entry("sip:medic@mcx.test") + "</FunctionalAliasList>"; !strings.Contains(string(raw), want) {
		test.Fatalf("MCVideo profile lacks %s:\n%s", want, raw)
	}

	data, _ := xml.Marshal(svc.mcdataProfileXML(cfg.Users[0]))
	if err := mcdataProfileSchema.validate(data); err != nil {
		test.Fatalf("MCData profile fails its schema: %v\n%s", err, data)
	}
	if want := "<FunctionalAliasList>" + entry("sip:medic@mcx.test") + "</FunctionalAliasList>"; !strings.Contains(string(data), want) {
		test.Fatalf("MCData profile lacks %s:\n%s", want, data)
	}

	// bob is in medic's MCPTT user list only.
	bob, _ := xml.Marshal(svc.servedProfileXML(cfg.Users[1]))
	if !strings.Contains(string(bob), "<FunctionalAliasList>"+entry("sip:medic@mcx.test")+"</FunctionalAliasList>") {
		test.Fatalf("bob's MCPTT profile lacks medic:\n%s", bob)
	}
	bobData, _ := xml.Marshal(svc.mcdataProfileXML(cfg.Users[1]))
	if strings.Contains(string(bobData), "FunctionalAliasList") {
		test.Fatalf("bob's MCData profile lists an alias:\n%s", bobData)
	}
	bobVideo, _ := svc.mcvideoProfileXML(cfg.Users[1])
	if raw, _ := xml.Marshal(bobVideo); strings.Contains(string(raw), "FunctionalAliasList") {
		test.Fatalf("bob's MCVideo profile lists an alias:\n%s", raw)
	}
}

// ------------------------------------------------------------------------------
// TS 24.379 clauses 11.1.1.3.1.1 step 13 and 11.1.1.3.2 step 10: the functional alias call policy of an alias goes in
// its <FunctionalAliasList> entry as <ListOfAllowedFAsToCall> and <ListOfAllowedFAsToBeCalledFrom>, schema-valid; an
// alias without a policy has neither.
func TestFunctionalAliasCallPolicyInProfile(test *testing.T) {
	cfg := testConfig()
	cfg.FunctionalAliases = []FunctionalAlias{
		{ID: "sip:dispatcher@mcx.test", Users: []string{cfg.Users[0].MCPTTID}, MaxSimultaneousActivations: 1,
			AllowedToCall: []string{"sip:medic@mcx.test"}, AllowedCalledFrom: []string{"sip:chief@mcx.test"}},
		{ID: "sip:medic@mcx.test", Users: []string{cfg.Users[0].MCPTTID}, MaxSimultaneousActivations: 1},
	}
	svc := &service{cfg: cfg}
	raw, err := xml.Marshal(svc.servedProfileXML(cfg.Users[0]))
	if err != nil {
		test.Fatal(err)
	}
	if err := userProfileSchema.validate(raw); err != nil {
		test.Fatalf("MCPTT profile fails its schema: %v\n%s", err, raw)
	}
	want := "<entry><uri-entry>sip:dispatcher@mcx.test</uri-entry><anyExt><ListOfAllowedFAsToCall><entry><uri-entry>" +
		"sip:medic@mcx.test</uri-entry></entry></ListOfAllowedFAsToCall><ListOfAllowedFAsToBeCalledFrom><entry>" +
		"<uri-entry>sip:chief@mcx.test</uri-entry></entry></ListOfAllowedFAsToBeCalledFrom></anyExt></entry>"
	if !strings.Contains(string(raw), want) {
		test.Fatalf("MCPTT profile lacks %s:\n%s", want, raw)
	}
	if !strings.Contains(string(raw), "<entry><uri-entry>sip:medic@mcx.test</uri-entry></entry>") {
		test.Fatalf("an alias without a call policy got one:\n%s", raw)
	}
}

// ------------------------------------------------------------------------------
// TestMCDataGroupCallInProfile: <MCData-group-call> in the anyExt of the MCData profile's actions (TS 24.484 clause
// 10.3.2.1 item 11 b xx H)), with the <MCDataGroupInitiation> entries of TS 24.282 clause 6.2.8.1.8 and the ad hoc
// alert rights of clause 6.2.8.1.19; schema-valid; "none" leaves the element out.
func TestMCDataGroupCallInProfile(test *testing.T) {
	cfg := mcvideoConfig(testConfig())
	cfg.Users[0].MCDataID = "sip:alice.mcdata@mcx.test"
	cfg.Users[0].MCData = &MCDataPolicy{EmergencyGroup: true, EmergencyGroupEntry: "sip:ops@mcx.test", AdhocAlert: true,
		AdhocAlertCancel: true}
	svc := &service{cfg: cfg}
	data, _ := xml.Marshal(svc.mcdataProfileXML(cfg.Users[0]))
	if err := mcdataProfileSchema.validate(data); err != nil {
		test.Fatalf("MCData profile fails its schema: %v\n%s", err, data)
	}
	for _, want := range []string{`<MCData-group-call><EmergencyCall><MCDataGroupInitiation><entry entry-info="DedicatedGroup"><uri-entry>sip:ops@mcx.test</uri-entry>`,
		`<ImminentPerilCall><MCDataGroupInitiation><entry entry-info="UseCurrentlySelectedGroup">`,
		`allow-activate-adhoc-group-emergency-alert>true<`, `allow-cancel-adhoc-group-emergency-alert>true<`} {
		if !strings.Contains(strings.ReplaceAll(string(data), ` xmlns="`+mcdataProfileNS+`"`, ""), want) {
			test.Fatalf("MCData profile lacks %s:\n%s", want, data)
		}
	}
	cfg.Users[0].MCData.EmergencyGroupEntry = "none"
	if data, _ := xml.Marshal(svc.mcdataProfileXML(cfg.Users[0])); strings.Contains(string(data), "MCData-group-call") {
		test.Fatalf("MCData-group-call despite none:\n%s", data)
	}
}
