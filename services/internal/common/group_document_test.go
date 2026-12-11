//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

package common

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 and clause 7.2.4.2: a group document carries everything a server enforces (with the MCData
// and MCVideo members) and reads back into the same group; without members (TS 24.481
// clause 6.3.16.3) it has no <list>; a document without the uri attribute is refused.
func TestGroupDocumentRoundTrip(test *testing.T) {
	group := Group{ID: "sip:ops@mcx.test", Type: "chat", Members: []string{"sip:alice@mcx.test", "sip:erin@other.test"},
		UserPriorities: map[string]int{"sip:erin@other.test": 3}, ProtectMedia: false, ProtectFloor: true,
		ParticipantTypes:     map[string]string{"sip:alice@mcx.test": "dispatcher"},
		PreconfiguredUseOnly: true, AllowGettingMemberList: true, SubordinateGroups: []string{"sip:sub@mcx.test"},
		AudioCutIn:                      true,
		MultiTalker:                     &GroupMultiTalker{MaxTalkers: 3, MixingEntity: "UE", Allowed: []string{"sip:erin@other.test"}},
		CallPolicy:                      map[string]interface{}{"max_participants": float64(5), "setup_timeout_ms": float64(4000)},
		PriorityPolicy:                  map[string]interface{}{"emergency_users": []interface{}{"sip:alice@mcx.test"}},
		FloorPriorityCaps:               map[string]uint8{"sip:alice@mcx.test": 7},
		ForbiddenDeaffiliationFAs:       []string{"sip:dispatcher.fa@mcx.test"},
		ForbiddenDeaffiliationIfLastFAs: []string{"sip:commander.fa@mcx.test", "sip:medic.fa@mcx.test"},
		MCData: &GroupMCData{Members: []string{"sip:alice.data@mcx.test"}, SDSSupported: true, AllowSDS: true,
			AllowEnhancedStatus: true, EnhancedStatusValues: []EnhancedStatusValue{{ID: "1", Value: "On scene"}}},
		// The MCVideo server reads the MCVideo members with the group.
		MCVideo: &GroupMCVideo{Members: []string{"sip:alice.mcvideo@mcx.test", "sip:erin.mcvideo@other.test"},
			UserPriorities: map[string]int{"sip:erin.mcvideo@other.test": 2}}}
	raw, err := groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	back, err := parseGroupDocument(raw)
	if err != nil {
		test.Fatal(err)
	}
	if !reflect.DeepEqual(back, group) {
		test.Fatalf("round trip changed the group:\n%#v\n%#v\n%s", group, back, raw)
	}
	for _, want := range []string{`<group xmlns="urn:oma:xml:poc:list-service">`, `<list-service uri="sip:ops@mcx.test">`,
		`<entry uri="sip:erin@other.test">`, `enabler="urn:urn-7:3gpp-service.ims.icsi.mcptt"`,
		`enabler="urn:urn-7:3gpp-service.ims.icsi.mcdata"`, `enabler="urn:urn-7:3gpp-service.ims.icsi.mcvideo"`, `<on-network-max-participant-count xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">5<`,
		`<forbidden-deaffiliation-FAs xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"><entry `, `sip:dispatcher.fa@mcx.test</uri-entry>`,
		// TS 24.481 clause 7.2.4.2: the multi-talker elements of <list-service> and of the member's <entry>.
		`<multi-talker-control xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">true<`,
		`<max-number-simultaneous-talkers xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">3<`,
		`<audio-mixing-entity xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">UE<`,
		`<mcptt-on-network-audio-cut-in xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">true<`,
		`<multi-talker-allowed xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"></multi-talker-allowed>`,
		// TS 24.481 clause 7.2.8: the member's <participant-type>.
		`<participant-type xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0">dispatcher<`} {
		if !strings.Contains(string(raw), want) {
			test.Fatalf("document lacks %s: %s", want, raw)
		}
	}
	// TS 24.481 clause 6.3.16.3: without <list>.
	bare, err := groupDocument(group, false)
	if err != nil || strings.Contains(string(bare), "<list>") || strings.Contains(string(bare), "<entry uri=") {
		test.Fatalf("document excluding members still lists them: %v %s", err, bare)
	}
	if _, err := parseGroupDocument([]byte(`<group xmlns="urn:oma:xml:poc:list-service"><list-service/></group>`)); err == nil {
		test.Fatal("document without uri accepted")
	}
	// TS 24.481 clause 7.2.4.2: an <entry> of <forbidden-deaffiliation-FAs> names its alias in <uri-entry>.
	empty := `<group xmlns="urn:oma:xml:poc:list-service"><list-service uri="sip:ops@mcx.test"><forbidden-deaffiliation-FAs ` +
		`xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"><entry/></forbidden-deaffiliation-FAs></list-service></group>`
	if _, err := parseGroupDocument([]byte(empty)); err == nil {
		test.Fatal("forbidden de-affiliation entry without uri-entry accepted")
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.12.1: what each identity may read: nothing for a non-member, its own entry for a member, all
// for an authorized MCS server, and all for a member when <on-network-allow-getting-member-list> allows it.
func TestReadableGroup(test *testing.T) {
	group := Group{ID: "sip:ops@mcx.test", Members: []string{"sip:a@mcx.test", "sip:b@mcx.test"},
		UserPriorities:   map[string]int{"sip:a@mcx.test": 1, "sip:b@mcx.test": 2},
		ParticipantTypes: map[string]string{"sip:a@mcx.test": "dispatcher", "sip:b@mcx.test": "first responder"}}
	if _, ok := readableGroup(group, "sip:c@mcx.test", false); ok {
		test.Fatal("non-member reads the group")
	}
	own, ok := readableGroup(group, "sip:a@mcx.test", false)
	if !ok || !reflect.DeepEqual(own.Members, []string{"sip:a@mcx.test"}) || len(own.UserPriorities) != 1 ||
		!reflect.DeepEqual(own.ParticipantTypes, map[string]string{"sip:a@mcx.test": "dispatcher"}) {
		test.Fatalf("member view: %#v", own)
	}
	// the member's MCData rights, under its MCData ID, are its own (TS 24.282 clause 11.1 2))
	group.MCData = &GroupMCData{Members: []string{"sip:a.d@mcx.test", "sip:b.d@mcx.test"},
		TransmitMembers: []string{"sip:a.d@mcx.test", "sip:b.d@mcx.test"}}
	if own, _ := readableGroup(group, "sip:a@mcx.test", false, "sip:a.d@mcx.test"); !reflect.DeepEqual(own.MCData.TransmitMembers, []string{"sip:a.d@mcx.test"}) {
		test.Fatalf("member's own MCData right: %#v", own.MCData)
	}
	group.MCData = nil
	if all, _ := readableGroup(group, "", true); len(all.Members) != 2 {
		test.Fatal("server view reduced")
	}
	group.AllowGettingMemberList = true
	if all, _ := readableGroup(group, "sip:a@mcx.test", false); len(all.Members) != 2 {
		test.Fatal("member-list rule ignored")
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 6.3.16.3: an HTTP POST with a GMOP document requesting the group document excluding the members
// (TS 24.481 clause 7.3.4.2) returns the group without <list>; another MIME type gets 415, an empty request 400.
func TestGMSGroupDocumentExcludingMembers(test *testing.T) {
	cfg, key := testConfig(), testKey(test)
	cfg.Groups[0].AllowGettingMemberList = true
	handler := roleHandler(test, RoleGMS, cfg, key, test.TempDir())
	target := "/xcap-root/org.openmobilealliance.groups/global/byGroupID/" + url.PathEscape("sip:team@mcx.test")
	token := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
	gmop := `<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request><get-excluding-memberlist/></request></document>`
	for _, testCase := range []struct {
		contentType, body string
		status            int
	}{{gmopMIME, gmop, http.StatusOK}, {"application/xml", gmop, http.StatusUnsupportedMediaType},
		{gmopMIME, `<document xmlns="urn:3gpp:ns:mcpttGMOP:1.0"><request/></document>`, http.StatusBadRequest}} {
		rr := httptest.NewRecorder()
		req := bearerRequest(http.MethodPost, target, token, strings.NewReader(testCase.body))
		req.Header.Set("Content-Type", testCase.contentType)
		handler.ServeHTTP(rr, req)
		if rr.Code != testCase.status {
			test.Fatalf("%s: status=%d body=%s", testCase.contentType, rr.Code, rr.Body.String())
		}
		if testCase.status == http.StatusOK && (strings.Contains(rr.Body.String(), "<entry") || !strings.Contains(rr.Body.String(), "list-service")) {
			test.Fatalf("members not excluded: %s", rr.Body.String())
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2: an uploaded MCData group document without the project extension keeps its MCData elements
// and the transmit right of its <is-list-member> rule.
func TestUploadedMCDataGroup(test *testing.T) {
	raw := []byte(`<group xmlns="urn:oma:xml:poc:list-service" xmlns:gi="urn:3gpp:ns:mcpttGroupInfo:1.0" ` +
		`xmlns:cp="urn:ietf:params:xml:ns:common-policy"><list-service uri="sip:t@mcx.test">` +
		`<cp:ruleset><cp:rule id="m"><cp:conditions><is-list-member/></cp:conditions><cp:actions>` +
		`<gi:mcdata-allow-transmit-data-in-this-group>true</gi:mcdata-allow-transmit-data-in-this-group>` +
		`<gi:mcdata-allow-emergency-alert>true</gi:mcdata-allow-emergency-alert>` +
		`</cp:actions></cp:rule></cp:ruleset><gi:mcdata-protect-media>true</gi:mcdata-protect-media>` +
		`<gi:mcdata-allow-short-data-service>true</gi:mcdata-allow-short-data-service>` +
		`<gi:on-network-temporary><gi:constituent-MCPTT-group-IDs><gi:constituent-MCPTT-group-ID>sip:a@mcx.test` +
		`</gi:constituent-MCPTT-group-ID></gi:constituent-MCPTT-group-IDs></gi:on-network-temporary></list-service></group>`)
	group, err := parseGroupDocument(raw)
	if err != nil || group.MCData == nil || !group.MCData.AllowSDS || !group.MCData.TransmitAll || !group.ProtectMedia ||
		!group.MCData.AllowEmergencyAlert {
		test.Fatalf("MCData part: %v %#v", err, group.MCData)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clauses 7.2.2 c), 7.2.8: an MCData group that allows emergency alerts grants its members the
// <mcdata-allow-emergency-alert> action (TS 24.282 clause 6.2.8.1.6 b)).
func TestMCDataEmergencyAlertAction(test *testing.T) {
	rules := groupRules(Group{ID: "sip:a@mcx.test", MCData: &GroupMCData{AllowEmergencyAlert: true}})
	if rules == nil || !rules.Rules[0].Actions.DataAllowEmergencyAlert {
		test.Fatalf("no <mcdata-allow-emergency-alert> action: %#v", rules)
	}
}

// ------------------------------------------------------------------------------
// TS 24.481 clause 7.2.4.2 (TS 24.379 clause 6.3.3.3): the acknowledged group call elements of the group document:
// <on-network-required> in the <entry> of each required member, <on-network-minimum-number-to-start> (call_policy
// minimum_participants counts the originator), <on-network-timeout-for-acknowledgement-of-required-members> (TNG1) and
// the action at its expiry; read back from a document without the project extension.
func TestGroupDocumentAcknowledgedCall(test *testing.T) {
	group := Group{ID: "sip:ops@mcx.test", Members: []string{"sip:alice@mcx.test", "sip:bob@mcx.test", "sip:carol@mcx.test"},
		CallPolicy: map[string]interface{}{"required_members": []interface{}{"sip:bob@mcx.test"},
			"minimum_participants": float64(3), "acknowledgement_timeout_ms": float64(4500),
			"acknowledgement_action": "proceed"}}
	raw, err := groupDocument(group, true)
	if err != nil {
		test.Fatal(err)
	}
	gi := ` xmlns="urn:3gpp:ns:mcpttGroupInfo:1.0"`
	for _, want := range []string{
		`<entry uri="sip:bob@mcx.test"><on-network-required` + gi + `></on-network-required></entry>`,
		`<entry uri="sip:alice@mcx.test"></entry>`,
		`<on-network-minimum-number-to-start` + gi + `>2</on-network-minimum-number-to-start>`,
		`<on-network-timeout-for-acknowledgement-of-required-members` + gi + `>PT4.5S<`,
		`<on-network-action-upon-expiration-of-timeout-for-acknowledgement-of-required-members` + gi + `>proceed<`} {
		if !strings.Contains(string(raw), want) {
			test.Fatalf("group document lacks %s:\n%s", want, raw)
		}
	}
	if err := groupDocumentSchema.validate(raw); err != nil {
		test.Fatalf("the document is not schema-valid: %v\n%s", err, raw)
	}
	back, err := parseGroupDocument(raw)
	if err != nil || !reflect.DeepEqual(back.CallPolicy, group.CallPolicy) {
		test.Fatalf("round trip: %v %#v", err, back.CallPolicy)
	}
	// A group management client's document: no project extension, the elements alone.
	extension := regexp.MustCompile(`<configuration [^>]*>[^<]*</configuration>`)
	plain := extension.ReplaceAll(raw, nil)
	if bytes.Equal(plain, raw) {
		test.Fatalf("no project extension found in\n%s", raw)
	}
	back, err = parseGroupDocument(plain)
	if err != nil || !reflect.DeepEqual(back.CallPolicy, group.CallPolicy) {
		test.Fatalf("document without the extension: %v %#v", err, back.CallPolicy)
	}
	// Item u): another action is kept as written (the MCPTT server reads it as "abandon").
	other := bytes.Replace(plain, []byte(">proceed<"), []byte(">later<"), 1)
	if back, err = parseGroupDocument(other); err != nil || back.CallPolicy["acknowledgement_action"] != "later" {
		test.Fatalf("unknown action: %v %#v", err, back.CallPolicy)
	}
	for duration, want := range map[string]float64{"PT30S": 30000, "PT1M30.5S": 90500, "P1DT1H": 90000000, "PT0S": 0} {
		if got, err := acknowledgementMs(duration); err != nil || got != want {
			test.Fatalf("%s: %v %v", duration, got, err)
		}
	}
	for _, duration := range []string{"", "P", "PT", "30", "P1Y", "-PT5S", "PT5"} {
		if _, err := acknowledgementMs(duration); err == nil {
			test.Fatalf("%q accepted as a duration", duration)
		}
	}
	// A group without the keys has none of the elements.
	raw, err = groupDocument(Group{ID: "sip:ops@mcx.test", Members: []string{"sip:alice@mcx.test"}}, true)
	if err != nil || strings.Contains(string(raw), "on-network-required") ||
		strings.Contains(string(raw), "minimum-number-to-start") || strings.Contains(string(raw), "acknowledgement") {
		test.Fatalf("acknowledged call elements without a call policy: %v\n%s", err, raw)
	}
}
