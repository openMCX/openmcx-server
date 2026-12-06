//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

package common

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4, 9.4 and 10.4: every signed-in user reads the three service configuration documents at
// CMSXCAPROOTURI/<AUID>/global/service-config.xml, valid against their schemas, with the RFC 8101 resource priorities
// of the site (or the defaults); the servers get the same values on the internal interface.
func TestServiceConfigurationDocuments(test *testing.T) {
	key := testKey(test)
	cfg := testConfig()
	cfg.ServiceConfig = ServiceConfiguration{
		MCPTT:  &MCPTTServiceConfiguration{ResourcePriority: ResourcePriorities{Emergency: "mcpttq.14", Imminent: "mcpttq.9", Normal: "mcpttq.1"}, FloorQueue: true, FloorTimers: map[string]int{"t1": 5500}},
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
				"<anyExt><max-simultaneous-authorizations>1</max-simultaneous-authorizations></anyExt></on-network>"}},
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
	// The servers' view.
	rr := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/internal/service-config?service=mcptt", nil)
	request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
	cms.ServeHTTP(rr, request)
	var internal struct {
		ResourcePriority map[string]string `json:"resource_priority"`
		Timers           map[string]int    `json:"fc_timers_counters"`
		QueueDepth       int               `json:"floor_queue_depth"`
		Organization     string            `json:"organization"`
	}
	// <floor-control-queue>/<depth> as published (at least 1), and the organisation (the domain when not set).
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &internal) != nil ||
		internal.ResourcePriority["emergency"] != "mcpttq.14" || internal.Timers["t1"] != 5500 || internal.Timers["t8"] != 1000 ||
		internal.QueueDepth < 1 || internal.Organization != cfg.organization() || internal.Organization == "" {
		test.Fatalf("internal service configuration %d %s", rr.Code, rr.Body.String())
	}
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
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1, 9.4.2.1 and 10.4.2.1, TS 24.379 clauses 6.6.2.3 and 6.6.3.3: the signalling protection
// elements are written only with the values the site sets, valid against the schemas; an element not written means
// enabled, which the servers' view gives as true.
func TestServiceConfigurationProtection(test *testing.T) {
	key := testKey(test)
	off, on := false, true
	for _, tc := range []struct {
		name     string
		sc       ServiceConfiguration
		auid     string
		schema   *documentSchema
		service  string
		want     []string
		absent   []string
		expected map[string]any
	}{
		{"absent", ServiceConfiguration{}, "org.3gpp.mcptt.service-config", mcpttServiceConfigSchema, "mcptt", nil,
			[]string{"signalling-protection", "protection-between-mcptt-servers"},
			map[string]any{"confidentiality": true, "integrity": true, "allow_signalling": true, "allow_floor_control": true}},
		{"off", ServiceConfiguration{MCPTT: &MCPTTServiceConfiguration{
			SignallingProtection:     &SignallingProtection{Confidentiality: &off, Integrity: &off},
			ProtectionBetweenServers: &MCPTTServerProtection{AllowSignalling: &off, AllowFloorControl: &on}}},
			"org.3gpp.mcptt.service-config", mcpttServiceConfigSchema, "mcptt",
			[]string{"</fc-timers-counters><signalling-protection><confidentiality-protection>false</confidentiality-protection><integrity-protection>false</integrity-protection></signalling-protection>" +
				"<protection-between-mcptt-servers><allow-signalling-protection>false</allow-signalling-protection><allow-floor-control-protection>true</allow-floor-control-protection></protection-between-mcptt-servers><emergency-resource-priority>"},
			nil, map[string]any{"confidentiality": false, "integrity": false, "allow_signalling": false, "allow_floor_control": true}},
		{"integrity only", ServiceConfiguration{MCVideo: &MCVideoServiceConfiguration{
			SignallingProtection:     &SignallingProtection{Confidentiality: &off},
			ProtectionBetweenServers: &MCVideoServerProtection{AllowTransmissionControl: &off}}},
			"org.3gpp.mcvideo.service-config", mcvideoServiceConfigSchema, "mcvideo",
			[]string{"<on-network><signalling-protection><confidentiality-protection>false</confidentiality-protection></signalling-protection>" +
				"<protection-between-mcvideo-servers><allow-transmission-control-protection>false</allow-transmission-control-protection></protection-between-mcvideo-servers>"},
			[]string{"<integrity-protection>", "<allow-signalling-protection>"},
			map[string]any{"confidentiality": false, "integrity": true, "allow_signalling": true, "allow_transmission_control": false}},
		{"mcdata", ServiceConfiguration{MCData: &MCDataServiceConfiguration{
			SignallingProtection:     &SignallingProtection{Integrity: &on},
			ProtectionBetweenServers: &MCDataServerProtection{AllowSignalling: &off}}},
			"org.3gpp.mcdata.service-config", mcdataServiceConfigSchema, "mcdata",
			[]string{"<on-network><signalling-protection><integrity-protection>true</integrity-protection></signalling-protection>" +
				"<protection-between-mcdata-servers><allow-signalling-protection>false</allow-signalling-protection></protection-between-mcdata-servers><file-availability>"},
			nil, map[string]any{"confidentiality": true, "integrity": true, "allow_signalling": false}},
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
		rr = httptest.NewRecorder()
		request := httptest.NewRequest("GET", "/internal/service-config?service="+tc.service, nil)
		request.SetBasicAuth(cfg.ServerClientID, cfg.ServerSecret)
		cms.ServeHTTP(rr, request)
		var view struct {
			Signalling map[string]bool `json:"signalling_protection"`
			Between    map[string]bool `json:"protection_between_servers"`
		}
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &view) != nil {
			test.Fatalf("%s: internal view %d %s", tc.name, rr.Code, rr.Body.String())
		}
		got := map[string]any{}
		for name, value := range view.Signalling {
			got[name] = value
		}
		for name, value := range view.Between {
			got[name] = value
		}
		if len(got) != len(tc.expected) {
			test.Fatalf("%s: internal view %v, want %v", tc.name, got, tc.expected)
		}
		for name, value := range tc.expected {
			if got[name] != value {
				test.Fatalf("%s: internal view %v, want %v", tc.name, got, tc.expected)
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
