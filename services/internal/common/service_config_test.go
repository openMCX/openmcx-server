//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4, 9.4 and 10.4: every signed-in user reads the three service configuration documents at
// CMSXCAPROOTURI/<AUID>/global/service-config.xml, valid against their schemas, with the RFC 8101 resource priorities
// of the site (or the defaults); the servers read the same documents with their credentials (TS 24.484 clause
// 6.3.3.3).
func TestServiceConfigurationDocuments(test *testing.T) {
	key := testKey(test)
	cfg := testConfig()
	cfg.ServiceConfig = ServiceConfiguration{
		MCPTT:  &MCPTTServiceConfiguration{ResourcePriority: ResourcePriorities{Emergency: "mcpttq.14", Imminent: "mcpttq.9", Normal: "mcpttq.1"}, FloorQueue: true, FloorTimers: map[string]int{"t1": 5500}, MaxImmediateForwardings: 3},
		MCData: &MCDataServiceConfiguration{DefaultFileAvailabilityS: 600, TxRxControl: &MCDataTxRxControl{MaxPayloadSDSCplane: new(uint32)}}}
	cms := roleHandler(test, RoleCMS, cfg, key, test.TempDir())
	alice := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
	for _, tc := range []struct {
		auid, mime string
		schema     *documentSchema
		want       []string
	}{
		{"org.3gpp.mcptt.service-config", "application/vnd.3gpp.mcptt-service-config+xml", mcpttServiceConfigSchema,
			[]string{`<service-configuration-params domain="` + cfg.Domain + `">`, "<T1-end-of-rtp-media>PT5.5S</T1-end-of-rtp-media>",
				"<C7-floor-idle>10</C7-floor-idle>", "<floor-control-queue><depth>1</depth></floor-control-queue>",
				"<emergency-resource-priority><resource-priority-namespace>mcpttq</resource-priority-namespace><resource-priority-priority>14</resource-priority-priority>",
				"<normal-resource-priority><resource-priority-namespace>mcpttq</resource-priority-namespace><resource-priority-priority>1</resource-priority-priority>",
				// TS 24.484 clause 8.4.2.1 item 13 b) and c).
				"<anyExt><max-simultaneous-authorizations>1</max-simultaneous-authorizations><max-immediate-forwardings>3</max-immediate-forwardings></anyExt></on-network>"}},
		{"org.3gpp.mcvideo.service-config", "application/vnd.3gpp.mcvideo-service-config+xml", mcvideoServiceConfigSchema,
			[]string{"<imminent-peril-resource-priority><resource-priority-namespace>mcpttp</resource-priority-namespace><resource-priority-priority>10</resource-priority-priority>",
				"<anyExt><max-simultaneous-authorizations>1</max-simultaneous-authorizations></anyExt></on-network>"}},
		{"org.3gpp.mcdata.service-config", "application/vnd.3gpp.mcdata-service-config+xml", mcdataServiceConfigSchema,
			[]string{"<default-file-availability>600</default-file-availability>",
				"<on-network><tx-and-rx-control><max-payload-size-sds-cplane-bytes>0</max-payload-size-sds-cplane-bytes></tx-and-rx-control>",
				"<anyExt><emergency-resource-priority><resource-priority-namespace>mcpttp</resource-priority-namespace><resource-priority-priority>15</resource-priority-priority>",
				"</normal-resource-priority><max-simultaneous-authorizations>1</max-simultaneous-authorizations></anyExt>"}},
	} {
		rr := httptest.NewRecorder()
		cms.ServeHTTP(rr, bearerRequest("GET", "/xcap-root/"+tc.auid+"/global/service-config.xml", alice, nil))
		if rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != tc.mime+"; charset=utf-8" {
			test.Fatalf("%s: status=%d type=%q body=%s", tc.auid, rr.Code, rr.Header().Get("Content-Type"), rr.Body.String())
		}
		if err := tc.schema.validate(rr.Body.Bytes()); err != nil {
			test.Fatalf("%s fails its schema: %v\n%s", tc.auid, err, rr.Body.String())
		}
		for _, want := range tc.want {
			if !strings.Contains(rr.Body.String(), want) {
				test.Fatalf("%s lacks %s:\n%s", tc.auid, want, rr.Body.String())
			}
		}
		// Without an access token: refused.
		rr = httptest.NewRecorder()
		cms.ServeHTTP(rr, httptest.NewRequest("GET", "/xcap-root/"+tc.auid+"/global/service-config.xml", nil))
		if rr.Code != http.StatusForbidden {
			test.Fatalf("%s without a token: %d", tc.auid, rr.Code)
		}
	}
	// TS 24.484 clause 6.3.3.3: an MC service server reads the same documents with the servers' credentials, and
	// gets the organisation of its alerts from the user profile (TS 24.484 clause 8.3.2.1 item 8g).
	for _, auid := range []string{"org.3gpp.mcptt.service-config", "org.3gpp.mcvideo.service-config", "org.3gpp.mcdata.service-config"} {
		rr := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "/xcap-root/"+auid+"/global/service-config.xml", nil)
		request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
		cms.ServeHTTP(rr, request)
		user := httptest.NewRecorder()
		cms.ServeHTTP(user, bearerRequest("GET", "/xcap-root/"+auid+"/global/service-config.xml", alice, nil))
		if rr.Code != http.StatusOK || rr.Body.String() != user.Body.String() || rr.Header().Get("ETag") == "" {
			test.Fatalf("%s for a server: %d %s", auid, rr.Code, rr.Body.String())
		}
		// Other credentials are not the servers'.
		rr = httptest.NewRecorder()
		request = httptest.NewRequest("GET", "/xcap-root/"+auid+"/global/service-config.xml", nil)
		request.SetBasicAuth(cfg.ServerClientID, "wrong")
		if cms.ServeHTTP(rr, request); rr.Code == http.StatusOK {
			test.Fatalf("%s with wrong credentials: %d", auid, rr.Code)
		}
	}
	rr := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/internal/user?mcptt_id="+url.QueryEscape(cfg.Users[0].MCPTTID), nil)
	request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
	cms.ServeHTTP(rr, request)
	var user struct {
		Organization string `json:"organization"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &user) != nil || user.Organization == "" ||
		user.Organization != cfg.organization() {
		test.Fatalf("internal user %d %s", rr.Code, rr.Body.String())
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 6.3.4.3: a configuration manager replaces a service configuration document; the servers and the
// users then read it, and its new entity tag is what the SIP front of the CMS notifies (TS 24.484 clause
// 6.3.13.3.2.4); it persists over a restart. A user without the right, another document name or AUID, another media
// type, a stale If-Match and a document failing the schema are refused.
func TestServiceConfigurationReplaced(test *testing.T) {
	key := testKey(test)
	cfg := testConfig()
	cfg.Users[1].ConfigManagement = true // bob manages the configuration
	dir := test.TempDir()
	cms := roleHandler(test, RoleCMS, cfg, key, dir)
	alice := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
	bob := tokenFor(test, cfg, key, "bob", testNow, cfg.ServerClientID)
	const auid, mime = "org.3gpp.mcvideo.service-config", "application/vnd.3gpp.mcvideo-service-config+xml"
	path := "/xcap-root/" + auid + "/global/service-config.xml"
	send := func(h http.Handler, method, path, token, body, mime string, headers ...string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		request := bearerRequest(method, path, token, strings.NewReader(body))
		if mime != "" {
			request.Header.Set("Content-Type", mime)
		}
		for index := 0; index+1 < len(headers); index += 2 {
			request.Header.Set(headers[index], headers[index+1])
		}
		h.ServeHTTP(rr, request)
		return rr
	}
	etag := func(h http.Handler) string {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, internalRequest(cfg, "/internal/configuration-document?auid="+auid+"&document=service-config.xml"))
		var out struct {
			ETag string `json:"document_etag"`
		}
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil || out.ETag == "" {
			test.Fatalf("entity tag %d %s", rr.Code, rr.Body.String())
		}
		return out.ETag
	}
	original := send(cms, http.MethodGet, path, alice, "", "").Body.String()
	before := etag(cms)
	normal := "<normal-resource-priority><resource-priority-namespace>mcpttp</resource-priority-namespace><resource-priority-priority>0<"
	updated := strings.Replace(original, normal, strings.Replace(normal, ">0<", ">4<", 1), 1)
	updated = strings.Replace(updated, "<on-network>", "<on-network><signalling-protection><integrity-protection>false</integrity-protection></signalling-protection>", 1)
	if updated == original || !strings.Contains(updated, ">4<") {
		test.Fatalf("no normal resource priority to change:\n%s", original)
	}
	for _, testCase := range []struct {
		name, path, token, body, mime string
		headers                       []string
		want                          int
	}{
		{"a user without the right", path, alice, updated, mime, nil, http.StatusForbidden},
		{"another document name", "/xcap-root/" + auid + "/global/other.xml", bob, updated, mime, nil, http.StatusNotFound},
		{"another AUID", "/xcap-root/org.3gpp.mcvideo.ue-config/global/service-config.xml", bob, updated, mime, nil, http.StatusNotFound},
		{"another media type", path, bob, updated, "application/vnd.3gpp.mcptt-service-config+xml", nil, http.StatusUnsupportedMediaType},
		{"a stale If-Match", path, bob, updated, mime, []string{"If-Match", `"stale"`}, http.StatusPreconditionFailed},
		{"a document failing the schema", path, bob, strings.Replace(updated, "<on-network>", "<on-network><unknown/>", 1), mime, nil, http.StatusConflict},
	} {
		if rr := send(cms, http.MethodPut, testCase.path, testCase.token, testCase.body, testCase.mime, testCase.headers...); rr.Code != testCase.want {
			test.Fatalf("%s: %d want %d %s", testCase.name, rr.Code, testCase.want, rr.Body.String())
		}
	}
	if etag(cms) != before {
		test.Fatal("a refused document changed the entity tag")
	}
	if rr := send(cms, http.MethodPut, path, bob, updated, mime, "If-Match", before); rr.Code != http.StatusOK || rr.Header().Get("ETag") != documentETag([]byte(updated)) {
		test.Fatalf("replace: %d %s", rr.Code, rr.Body.String())
	}
	for name, h := range map[string]http.Handler{"served": cms, "after a restart": roleHandler(test, RoleCMS, cfg, key, dir)} {
		if rr := send(h, http.MethodGet, path, alice, "", ""); rr.Code != http.StatusOK || rr.Body.String() != updated {
			test.Fatalf("%s: %d\n%s", name, rr.Code, rr.Body.String())
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, internalRequest(cfg, path))
		if rr.Code != http.StatusOK || rr.Body.String() != updated {
			test.Fatalf("%s for a server: %d", name, rr.Code)
		}
		if etag(h) == before || etag(h) != documentETag([]byte(updated)) {
			test.Fatalf("%s: the entity tag did not change", name)
		}
	}
	// The other services' documents stay the site's.
	if rr := send(cms, http.MethodGet, "/xcap-root/org.3gpp.mcptt.service-config/global/service-config.xml", alice, "", ""); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "<integrity-protection>") {
		test.Fatalf("MCPTT document: %d %s", rr.Code, rr.Body.String())
	}
}

// ------------------------------------------------------------------------------
// Helper: a request of the servers (HTTP Basic with their client credentials).
func internalRequest(cfg Config, target string) *http.Request {
	request := httptest.NewRequest("GET", target, nil)
	request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
	return request
}

// ------------------------------------------------------------------------------
// RFC 8101 and TS 24.484 clause 8.4.2.7: a namespace other than mcpttp or mcpttq, a level outside 0 to 15, or an
// emergency level below the imminent peril one is refused.
func TestServiceConfigurationValidation(test *testing.T) {
	for _, rp := range []ResourcePriorities{
		{Emergency: "mcptt.15"}, {Emergency: "mcpttp.16"}, {Emergency: "mcpttp.07"},
		{Emergency: "mcpttp.5", Imminent: "mcpttp.10"}, {Normal: "mcpttp.12"}, {Imminent: "dsn.flash"},
	} {
		if err := (ServiceConfiguration{MCPTT: &MCPTTServiceConfiguration{ResourcePriority: rp}}).Validate(); err == nil {
			test.Fatalf("accepted %+v", rp)
		}
	}
	if err := (ServiceConfiguration{MCData: &MCDataServiceConfiguration{ResourcePriority: ResourcePriorities{Emergency: "mcpttq.15", Imminent: "mcpttq.10", Normal: "mcpttq.0"}}}).Validate(); err != nil {
		test.Fatal(err)
	}
	if err := (ServiceConfiguration{MCPTT: &MCPTTServiceConfiguration{FloorTimers: map[string]int{"t99": 1}}}).Validate(); err == nil {
		test.Fatal("an unknown timer was accepted")
	}
	if err := (ServiceConfiguration{MCPTT: &MCPTTServiceConfiguration{MaxImmediateForwardings: -1}}).Validate(); err == nil {
		test.Fatal("a negative <max-immediate-forwardings> was accepted")
	}
	// TS 24.484 clause 8.4.2.1 item 13 c): <max-immediate-forwardings> is a positiveInteger, 1 when not set.
	if got := (ServiceConfiguration{}).mcptt().MaxImmediateForwardings; got != 1 {
		test.Fatalf("default <max-immediate-forwardings> %d", got)
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1, 9.4.2.1 and 10.4.2.1, TS 24.379 clauses 6.6.2.3 and 6.6.3.3: the signalling protection
// elements are written only with the values the site sets, valid against the schemas; an element not written means
// enabled (the servers read it so: tests/test_service_config_client.cpp).
func TestServiceConfigurationProtection(test *testing.T) {
	key := testKey(test)
	off, on := false, true
	for _, tc := range []struct {
		name     string
		sc       ServiceConfiguration
		auid     string
		schema   *documentSchema
		want     []string
		absent   []string
	}{
		{"absent", ServiceConfiguration{}, "org.3gpp.mcptt.service-config", mcpttServiceConfigSchema, nil,
			[]string{"signalling-protection", "protection-between-mcptt-servers"}},
		{"off", ServiceConfiguration{MCPTT: &MCPTTServiceConfiguration{
			SignallingProtection:     &SignallingProtection{Confidentiality: &off, Integrity: &off},
			ProtectionBetweenServers: &MCPTTServerProtection{AllowSignalling: &off, AllowFloorControl: &on}}},
			"org.3gpp.mcptt.service-config", mcpttServiceConfigSchema,
			[]string{"</fc-timers-counters><signalling-protection><confidentiality-protection>false</confidentiality-protection><integrity-protection>false</integrity-protection></signalling-protection>" +
				"<protection-between-mcptt-servers><allow-signalling-protection>false</allow-signalling-protection><allow-floor-control-protection>true</allow-floor-control-protection></protection-between-mcptt-servers><emergency-resource-priority>"},
			nil},
		{"integrity only", ServiceConfiguration{MCVideo: &MCVideoServiceConfiguration{
			SignallingProtection:     &SignallingProtection{Confidentiality: &off},
			ProtectionBetweenServers: &MCVideoServerProtection{AllowTransmissionControl: &off}}},
			"org.3gpp.mcvideo.service-config", mcvideoServiceConfigSchema,
			[]string{"<on-network><signalling-protection><confidentiality-protection>false</confidentiality-protection></signalling-protection>" +
				"<protection-between-mcvideo-servers><allow-transmission-control-protection>false</allow-transmission-control-protection></protection-between-mcvideo-servers>"},
			[]string{"<integrity-protection>", "<allow-signalling-protection>"}},
		{"mcdata", ServiceConfiguration{MCData: &MCDataServiceConfiguration{
			SignallingProtection:     &SignallingProtection{Integrity: &on},
			ProtectionBetweenServers: &MCDataServerProtection{AllowSignalling: &off}}},
			"org.3gpp.mcdata.service-config", mcdataServiceConfigSchema,
			[]string{"<on-network><signalling-protection><integrity-protection>true</integrity-protection></signalling-protection>" +
				"<protection-between-mcdata-servers><allow-signalling-protection>false</allow-signalling-protection></protection-between-mcdata-servers><file-availability>"},
			nil},
	} {
		cfg := testConfig()
		cfg.ServiceConfig = tc.sc
		cms := roleHandler(test, RoleCMS, cfg, key, test.TempDir())
		alice := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
		rr := httptest.NewRecorder()
		cms.ServeHTTP(rr, bearerRequest("GET", "/xcap-root/"+tc.auid+"/global/service-config.xml", alice, nil))
		body := rr.Body.String()
		if rr.Code != http.StatusOK {
			test.Fatalf("%s: status %d", tc.name, rr.Code)
		}
		if err := tc.schema.validate(rr.Body.Bytes()); err != nil {
			test.Fatalf("%s fails its schema: %v\n%s", tc.name, err, body)
		}
		for _, want := range tc.want {
			if !strings.Contains(body, want) {
				test.Fatalf("%s lacks %s:\n%s", tc.name, want, body)
			}
		}
		for _, absent := range tc.absent {
			if strings.Contains(body, absent) {
				test.Fatalf("%s has %s:\n%s", tc.name, absent, body)
			}
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1 item 13 d) (MCPTT) and 9.4.2.1 item c (MCVideo), 8.4.2.6 and 9.4.2.6: the service
// configuration carries <adhoc-group-call> in the <anyExt> of <on-network>, in the namespace of the document (the
// global element of the clause 8.4.2.3 or 9.4.2.3 schema), when the site supports ad hoc group calls, valid against the
// schema; without it the element is absent (ad hoc group calls not supported: TS 24.379 clause 17.2.2.2.1, TS 24.281
// clause 22.2.2.1.1). The other service's document is unaffected.
func TestServiceConfigurationAdhocGroupCall(test *testing.T) {
	key := testKey(test)
	type document struct {
		auid   string
		ns     string
		schema *documentSchema
	}
	mcptt := document{"org.3gpp.mcptt.service-config", mcpttServiceConfigNS, mcpttServiceConfigSchema}
	mcvideo := document{"org.3gpp.mcvideo.service-config", mcvideoServiceConfigNS, mcvideoServiceConfigSchema}
	for _, service := range []string{"mcptt", "mcvideo"} {
		for _, adhoc := range []*AdhocGroupCallConfiguration{{Allow: true, MaxParticipants: 8, HangTimeS: 30},
			{Allow: false, MaxParticipants: 8}, {Allow: true, MaxParticipants: 3, MaxCallDurationS: 30}, nil} {
			cfg := testConfig()
			configured, other := mcptt, mcvideo
			if service == "mcptt" {
				cfg.ServiceConfig = ServiceConfiguration{MCPTT: &MCPTTServiceConfiguration{AdhocGroupCall: adhoc}}
			} else {
				cfg.ServiceConfig = ServiceConfiguration{MCVideo: &MCVideoServiceConfiguration{AdhocGroupCall: adhoc}}
				configured, other = mcvideo, mcptt
			}
			cms := roleHandler(test, RoleCMS, cfg, key, test.TempDir())
			alice := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
			read := func(doc document) string {
				rr := httptest.NewRecorder()
				cms.ServeHTTP(rr, bearerRequest("GET", "/xcap-root/"+doc.auid+"/global/service-config.xml", alice, nil))
				if rr.Code != http.StatusOK {
					test.Fatalf("%s: status %d", doc.auid, rr.Code)
				}
				if err := doc.schema.validate(rr.Body.Bytes()); err != nil {
					test.Fatalf("%s schema: %v\n%s", doc.auid, err, rr.Body.String())
				}
				return rr.Body.String()
			}
			body := read(configured)
			if strings.Contains(read(other), "adhoc-group-call") {
				test.Fatalf("%s: <adhoc-group-call> in the %s document", service, other.auid)
			}
			if adhoc == nil {
				if strings.Contains(body, "adhoc-group-call") {
					test.Fatalf("%s: <adhoc-group-call> written without configuration:\n%s", service, body)
				}
				continue
			}
			// The element as the client reads it: <on-network>/<anyExt>/<adhoc-group-call> in the document's namespace.
			var parsed struct {
				Params struct {
					OnNetwork struct {
						AnyExt struct {
							Adhoc []struct {
								XMLName     xml.Name
								Allow       string `xml:"allow-adhoc-group-call-support"`
								Max         int    `xml:"max-no-participants"`
								HangTime    string `xml:"hang-time"`
								MaxDuration string `xml:"max-duration-of-call"`
							} `xml:"adhoc-group-call"`
						} `xml:"anyExt"`
					} `xml:"on-network"`
				} `xml:"service-configuration-params"`
			}
			if err := xml.Unmarshal([]byte(body), &parsed); err != nil {
				test.Fatal(err)
			}
			found := parsed.Params.OnNetwork.AnyExt.Adhoc
			hang, duration := "", ""
			if adhoc.HangTimeS > 0 {
				hang = "PT30S"
			}
			if adhoc.MaxCallDurationS > 0 {
				duration = "PT30S"
			}
			if len(found) != 1 || found[0].XMLName.Space != configured.ns || found[0].Allow != strconv.FormatBool(adhoc.Allow) ||
				found[0].Max != adhoc.MaxParticipants || found[0].HangTime != hang || found[0].MaxDuration != duration {
				test.Fatalf("%s: ad hoc group call configuration %+v, document:\n%s", service, adhoc, body)
			}
		}
	}
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.4.2.1 with TS 24.282 clause 24.2.2.1.1 (first paragraph): the MCData service configuration carries
// <adhoc-group-data-comn> (<allow-adhoc-group-data-comn-support>, <max-no-participants>, the optional <hang-time> and
// <max-duration-of-data-comn>) in the <anyExt> of <on-network>, in the mcdataServiceConfig namespace, when the site
// sets it, valid against the schema; without it the element is absent (ad hoc group data communications not
// supported).
func TestServiceConfigurationAdhocGroupDataComn(test *testing.T) {
	key := testKey(test)
	for _, adhoc := range []*AdhocGroupCallConfiguration{{Allow: true, MaxParticipants: 8, HangTimeS: 30},
		{Allow: false, MaxParticipants: 4}, {Allow: true, MaxParticipants: 3, MaxCallDurationS: 60}, nil} {
		cfg := testConfig()
		cfg.ServiceConfig = ServiceConfiguration{MCData: &MCDataServiceConfiguration{AdhocGroupDataComn: adhoc}}
		cms := roleHandler(test, RoleCMS, cfg, key, test.TempDir())
		alice := tokenFor(test, cfg, key, "alice", testNow, cfg.ServerClientID)
		rr := httptest.NewRecorder()
		cms.ServeHTTP(rr, bearerRequest("GET", "/xcap-root/org.3gpp.mcdata.service-config/global/service-config.xml",
			alice, nil))
		if rr.Code != http.StatusOK {
			test.Fatalf("status %d", rr.Code)
		}
		if err := mcdataServiceConfigSchema.validate(rr.Body.Bytes()); err != nil {
			test.Fatalf("schema: %v\n%s", err, rr.Body.String())
		}
		body := rr.Body.String()
		if adhoc == nil {
			if strings.Contains(body, "adhoc-group-data-comn") {
				test.Fatalf("<adhoc-group-data-comn> written without configuration:\n%s", body)
			}
			continue
		}
		var parsed struct {
			Params struct {
				OnNetwork struct {
					AnyExt struct {
						Adhoc []struct {
							XMLName     xml.Name
							Allow       string `xml:"allow-adhoc-group-data-comn-support"`
							Max         int    `xml:"max-no-participants"`
							HangTime    string `xml:"hang-time"`
							MaxDuration string `xml:"max-duration-of-data-comn"`
						} `xml:"adhoc-group-data-comn"`
					} `xml:"anyExt"`
				} `xml:"on-network"`
			} `xml:"service-configuration-params"`
		}
		if err := xml.Unmarshal(rr.Body.Bytes(), &parsed); err != nil {
			test.Fatal(err)
		}
		got := parsed.Params.OnNetwork.AnyExt.Adhoc
		if len(got) != 1 || got[0].XMLName.Space != mcdataServiceConfigNS ||
			got[0].Allow != strconv.FormatBool(adhoc.Allow) || got[0].Max != adhoc.MaxParticipants ||
			(adhoc.HangTimeS > 0) != (got[0].HangTime != "") || (adhoc.MaxCallDurationS > 0) != (got[0].MaxDuration != "") {
			test.Fatalf("<adhoc-group-data-comn> %+v for %+v:\n%s", got, *adhoc, body)
		}
	}
}
