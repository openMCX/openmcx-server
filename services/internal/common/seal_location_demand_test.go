//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ------------------------------------------------------------------------------
// The SEAL location management server (TS 24.545): the triggers of the configuration (clause 6.2.2.3.1), a report with
// its serving cell (clause 6.2.2.3.2), the query of the users in an area (clause 6.2.9.2), an authorised user's request
// (clause 6.2.4.2) answered from a valid stored position or after an on-demand request to the client (clause 6.2.3.2),
// and the cancellation of a client's triggers (clauses 6.2.5.2 and 6.2.5.3).
func TestSealTriggersAndDemand(test *testing.T) {
	cfg := testConfig()
	center := [2]float64{48.3, 2.3}
	cfg.SealLM = &SealLMConfig{Identity: "sip:lms@mcx.test", VALServers: []string{"sip:mcptt@mcx.test"}, PeriodicSeconds: 5,
		ReportValidity: 1, OnDemandWait: 2,
		SealTriggers: SealTriggers{TravelledDistance: 500,
			CellChange:         &SealIdentityChange{Any: true, Enter: []string{"001001" + strings.Repeat("0", 27) + "1"}},
			TrackingAreaChange: &SealIdentityChange{Exit: []string{"001001" + strings.Repeat("1", 16)}},
			AreaChange: &SealAreaChange{Any: true, Enter: &GeoArea{Polygon: [][2]float64{{48.29, 2.29}, {48.29, 2.31}, {48.31, 2.31}, {48.31, 2.29}}},
				Exit: &GeoArea{Center: &center, Radius: 800, IncludedAngle: 179}},
			Events: []string{"location-configuration-received"}}}
	// alice may ask for locations; bob shares his with alice only.
	for index := range cfg.Users {
		switch cfg.Users[index].MCPTTID {
		case "sip:alice@mcx.test":
			cfg.Users[index].Location = &LocationPolicy{Request: true}
		case "sip:bob@mcx.test":
			cfg.Users[index].Location = &LocationPolicy{ShareWith: []string{"sip:alice@mcx.test"}}
		}
	}
	if err := cfg.SealLM.validate(cfg); err != nil {
		test.Fatal(err)
	}
	key := testKey(test)
	start := time.Now()
	handler, err := NewHandlerWithKeys(RoleLMS, cfg, nil, &key.PublicKey, test.TempDir(),
		WithClock(func() time.Time { return testNow.Add(time.Since(start)) }))
	if err != nil {
		test.Fatal(err)
	}
	alice := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
	bob := tokenFor(test, cfg, key, "bob", testNow, cfg.ServerClientID)
	doc := func(inner string) string {
		return `<?xml version="1.0"?><location-info xmlns="urn:3gpp:ns:sealLocationInfo:1.0">` + inner + `</location-info>`
	}
	id := func(name, user string) string {
		return "<" + name + "><VAL-user-id><sealURI>" + user + "</sealURI></VAL-user-id></" + name + ">"
	}
	corner := func(name string, lat, lon float64) string {
		return fmt.Sprintf("<%s><longitude><threebytes>%d</threebytes></longitude><latitude><threebytes>%d</threebytes></latitude></%s>",
			name, encodeLongitude(lon), encodeLatitude(lat), name)
	}
	send := func(method, path, token, body string, internal bool) *httptest.ResponseRecorder {
		httpRequest := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			httpRequest.Header.Set("Authorization", "Bearer "+token)
		}
		if internal {
			httpRequest.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
		}
		if body != "" {
			httpRequest.Header.Set("Content-Type", sealLocationMIME)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httpRequest)
		return rr
	}
	user := func(id string) string { return sealBase + "/users/" + url.PathEscape(id) }
	report := func(attrs, triggers string, lat, lon float64, cell string) string {
		if cell != "" {
			cell = "<current-serving-NCGI><Ncgi>" + cell + "</Ncgi></current-serving-NCGI>"
		}
		return doc(id("identity", "sip:bob@mcx.test") + "<report" + attrs + ">" + triggers + "<current-location>" + cell +
			corner("current-geographical-coordinate", lat, lon) + "</current-location></report>")
	}

	// TS 24.545 clause 6.2.2.3.1 c) 2) ii) B) and c) 3): every configured trigger, each with its trigger-id, in the
	// schema's order, and the channel for the SLM-S's requests.
	rr := send("GET", user("sip:bob@mcx.test")+"/configuration", bob, "", false)
	body := rr.Body.String()
	for _, want := range []string{
		`<location-information><current-serving-NCGI></current-serving-NCGI><current-geographical-coordinate>`,
		`<cell-change><any-cell-change trigger-id="cell-any"></any-cell-change><enter-specific-cell trigger-id="cell-enter-1">001001`,
		`<exit-specific-tracking-area trigger-id="ta-exit-1">0010011111111111111111</exit-specific-tracking-area>`,
		`<periodic-report trigger-id="periodic">5</periodic-report><travelled-distance trigger-id="distance">500</travelled-distance>`,
		`<vertical-application-event><location-configuration-received trigger-id="configuration-received">`,
		`<any-area-change trigger-id="area-any">`, `<enter-specific-area trigger-id="area-enter"><geographical-area><polygon-area><Corner>`,
		`<exit-specific-area trigger-id="area-exit"><geographical-area><ellipsoid-area><Center>`, `<Radius>800</Radius>`,
		`/requests</request-uri>`} {
		if rr.Code != 200 || !strings.Contains(body, want) {
			test.Fatalf("configuration without %s: %d %s", want, rr.Code, body)
		}
	}
	var configuration sealLocationInfo
	if xml.Unmarshal(rr.Body.Bytes(), &configuration) != nil || len(configuration.Configuration.Triggering.AreaChange.Enter.Area.Polygon.Corners) != 4 {
		test.Fatalf("configuration: %s", body)
	}

	// TS 24.545 clause 6.2.2.3.2: a report with two trigger IDs and the serving cell is stored with them.
	cell := "001001" + strings.Repeat("0", 27) + "1"
	if rr := send("POST", user("sip:bob@mcx.test")+"/reports", bob,
		report("", "<trigger-id>cell-any</trigger-id><trigger-id>area-enter</trigger-id>", 48.3, 2.3, cell), false); rr.Code != 200 {
		test.Fatalf("bob's report: %d %s", rr.Code, rr.Body.String())
	}
	var status struct {
		Users map[string]sealUserState `json:"users"`
	}
	_ = json.Unmarshal(send("GET", sealBase+"/status", "", "", true).Body.Bytes(), &status)
	if latest := status.Users["sip:bob@mcx.test"].Latest; latest == nil || latest.NCGI != cell || len(latest.Triggers) != 2 {
		test.Fatalf("stored report: %+v", status.Users)
	}

	// TS 24.545 clause 6.2.9.2: the users in a polygon and in an arc; only this system's servers ask.
	polygon := "<polygon-area>" + corner("Corner", 48.29, 2.29) + corner("Corner", 48.29, 2.31) + corner("Corner", 48.31, 2.31) +
		corner("Corner", 48.31, 2.29) + "</polygon-area>"
	query := func(area string) (int, []string) {
		rr := send("POST", sealBase+"/location-queries", "", doc(id("identity", "sip:mcptt@mcx.test")+
			"<location-based-query>"+area+"</location-based-query>"), true)
		var answer sealLocationInfo
		if rr.Code != 200 || xml.Unmarshal(rr.Body.Bytes(), &answer) != nil || answer.LocationResponse == nil {
			return rr.Code, nil
		}
		return rr.Code, answer.LocationResponse.IdentitiesList.values()
	}
	if code, users := query(polygon); code != 200 || len(users) != 1 || users[0] != "sip:bob@mcx.test" {
		test.Fatalf("query of the polygon: %d %v", code, users)
	}
	arc := func(lat, lon float64, radius int) string {
		return "<ellipsoid-arc-area>" + corner("Center", lat, lon) + fmt.Sprintf("<Radius>%d</Radius>", radius) +
			"<OffsetAngle>0</OffsetAngle><IncludedAngle>179</IncludedAngle></ellipsoid-arc-area>"
	}
	if code, users := query(arc(48.3, 2.3, 200)); code != 200 || len(users) != 1 {
		test.Fatalf("query of the arc: %d %v", code, users)
	}
	if code, users := query(arc(48.0, 2.0, 200)); code != 200 || len(users) != 0 {
		test.Fatalf("query of an empty area: %d %v", code, users)
	}
	if code, _ := query("<polygon-area>" + corner("Corner", 48.29, 2.29) + corner("Corner", 48.29, 2.31) + "</polygon-area>"); code != http.StatusBadRequest {
		test.Fatalf("query of two corners: %d", code)
	}
	if rr := send("POST", sealBase+"/location-queries", alice, doc(id("identity", "sip:alice@mcx.test")+
		"<location-based-query>"+polygon+"</location-based-query>"), false); rr.Code == 200 {
		test.Fatal("a client queried an area")
	}

	// TS 24.545 clause 6.2.4.2 a) 1): bob has no right to ask for another user's location.
	ask := func(token, requester, target string) *httptest.ResponseRecorder {
		return send("POST", user(requester)+"/reports", token, doc(id("identity", requester)+id("requested-identity", target)+
			`<report-request trigger-id="request"><immediate-report-indicator>true</immediate-report-indicator></report-request>`), false)
	}
	if rr := ask(bob, "sip:bob@mcx.test", "sip:alice@mcx.test"); rr.Code != http.StatusForbidden {
		test.Fatalf("an unauthorised user's request: %d", rr.Code)
	}
	// Step b): the stored position is valid (under a second old) and is the answer.
	var answer sealLocationInfo
	rr = ask(alice, "sip:alice@mcx.test", "sip:bob@mcx.test")
	if rr.Code != 200 || xml.Unmarshal(rr.Body.Bytes(), &answer) != nil || answer.Reports == nil || len(answer.Reports.Reports) != 1 ||
		answer.Reports.Reports[0].Latest.ServingNCGI == nil || answer.Reports.Reports[0].Latest.ServingNCGI.NCGI != cell {
		test.Fatalf("alice's request: %d %s", rr.Code, rr.Body.String())
	}

	// Steps c) and d), TS 24.545 clause 6.2.3.2: the stored position is no longer valid; bob's client, polling its
	// channel, receives a <request> with a request-id and answers with a report naming it (clause 6.2.3.1 c)).
	time.Sleep(1100 * time.Millisecond)
	poll := func(wait int) []string {
		rr := send("POST", fmt.Sprintf("%s/requests?wait=%d", user("sip:bob@mcx.test"), wait), bob, "", false)
		var out struct{ Requests []string }
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return out.Requests
	}
	if rr := send("POST", user("sip:bob@mcx.test")+"/requests?wait=0", alice, "", false); rr.Code != http.StatusForbidden {
		test.Fatalf("another user's channel: %d", rr.Code)
	}
	poll(0) // the channel is open
	asked := make(chan string, 1)
	go func() {
		requests := poll(3)
		if len(requests) != 1 {
			asked <- fmt.Sprintf("%d requests on the channel", len(requests))
			return
		}
		var request sealLocationInfo
		if xml.Unmarshal([]byte(requests[0]), &request) != nil || request.Request == nil || request.Request.RequestID == "" ||
			request.RequestedIdentity == nil || request.RequestedIdentity.VALUserID.value() != "sip:bob@mcx.test" {
			asked <- "invalid request " + requests[0]
			return
		}
		send("POST", user("sip:bob@mcx.test")+"/reports", bob,
			report(` report-id="`+request.Request.RequestID+`"`, "", 48.4, 2.4, ""), false)
		asked <- ""
	}()
	began := time.Now()
	rr = ask(alice, "sip:alice@mcx.test", "sip:bob@mcx.test")
	if problem := <-asked; problem != "" {
		test.Fatal(problem)
	}
	answer = sealLocationInfo{}
	if rr.Code != 200 || xml.Unmarshal(rr.Body.Bytes(), &answer) != nil || answer.Reports == nil || len(answer.Reports.Reports) != 1 ||
		answer.Reports.Reports[0].Latest.Coordinate.Latitude.Value != encodeLatitude(48.4) {
		test.Fatalf("alice's request answered on demand: %d %s", rr.Code, rr.Body.String())
	}
	if time.Since(began) > 1900*time.Millisecond {
		test.Fatalf("the answer waited %v, not for the report", time.Since(began))
	}

	// TS 24.545 clauses 6.2.5.2 and 6.2.5.3: a server cancels bob's triggers; his client receives the empty
	// <configuration> with his identity.
	cancel := func(target string) int {
		return send("POST", sealBase+"/configurations", "", doc(id("identity", "sip:mcptt@mcx.test")+
			"<anyExt><VAL-user-id><sealURI>"+target+"</sealURI></VAL-user-id></anyExt><configuration/>"), true).Code
	}
	if code := cancel("sip:bob@mcx.test"); code != 200 {
		test.Fatalf("cancellation: %d", code)
	}
	requests := poll(1)
	var cancelled sealLocationInfo
	if len(requests) != 1 || xml.Unmarshal([]byte(requests[0]), &cancelled) != nil || cancelled.sender() != "sip:bob@mcx.test" ||
		cancelled.Configuration == nil || cancelled.Configuration.Triggering != nil || cancelled.Configuration.LocationInformation != nil {
		test.Fatalf("the cancellation on bob's channel: %v", requests)
	}
	// alice's client has no channel open: nothing to pass the cancellation to.
	if code := cancel("sip:alice@mcx.test"); code != http.StatusNotFound {
		test.Fatalf("cancellation without a channel: %d", code)
	}
	if rr := send("POST", sealBase+"/configurations", "", doc(id("identity", "sip:mcptt@mcx.test")+
		"<anyExt><VAL-user-id><sealURI>sip:bob@mcx.test</sealURI></VAL-user-id></anyExt>"+
		"<configuration><minimum-interval-length>3</minimum-interval-length></configuration>"), true); rr.Code != http.StatusBadRequest {
		test.Fatalf("a configuration with content taken as a cancellation: %d", rr.Code)
	}
}

// ------------------------------------------------------------------------------
// The checks of the configured triggers, and the areas of TS 23.032 clauses 5.4 and 5.7.
func TestSealTriggerConfiguration(test *testing.T) {
	for name, bad := range map[string]SealTriggers{
		"distance": {TravelledDistance: -1},
		"cell":     {CellChange: &SealIdentityChange{Enter: []string{"001001"}}},
		"area":     {AreaChange: &SealAreaChange{Enter: &GeoArea{Polygon: [][2]float64{{1, 1}, {2, 2}}}}},
		"event":    {Events: []string{"any-other-event"}},
	} {
		if bad.validate() == nil {
			test.Fatalf("%s accepted", name)
		}
	}
	// No periodic trigger when negative; 5 s when absent.
	if criteria := (SealTriggers{}).criteria(-1); criteria.Periodic != nil {
		test.Fatal("a periodic trigger without a period")
	}
	if criteria := (SealTriggers{}).criteria(0); criteria.Periodic == nil || criteria.Periodic.Value != 5 {
		test.Fatal("no default periodic trigger")
	}
	// An arc of 90 degrees from north (offset 0, included angle 2(44+1)): north-east is inside, south-west and beyond
	// the radius are not.
	center := [2]float64{48, 2}
	area := sealGeoAreaOf(GeoArea{Center: &center, Radius: 1000, OffsetAngle: 0, IncludedAngle: 44})
	for _, point := range []struct {
		lat, lon float64
		in       bool
	}{{48.004, 2.004, true}, {47.996, 1.996, false}, {48.02, 2.02, false}} {
		if area.contains(encodeLatitude(point.lat), encodeLongitude(point.lon)) != point.in {
			test.Fatalf("arc: %v", point)
		}
	}
	if area.check() != nil || (sealGeoArea{}).check() == nil {
		test.Fatal("area checks")
	}
}
