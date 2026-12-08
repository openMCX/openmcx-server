//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// The service configuration documents the CMS serves: MCPTT (TS 24.484 clause 8.4), MCVideo (clause 9.4) and MCData
// (clause 10.4), one per mission critical organisation, from the site's service_config or as an authorised CMC last
// replaced them; readable by the MC service users and by the MC service servers, which subscribe to them (TS 24.484
// clause 6.3.13.3.2.4, the SIP front of the CMS in the MCPTT server) and retrieve them (clause 6.3.3.3).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19),
// TS 24.281 V19.6.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), RFC 8101, RFC 4412.
package common

import (
	"encoding/xml"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------------------
// The three service configuration documents: namespace, AUID and MIME type (TS 24.484 clauses 8.4.2.2 to 8.4.2.5,
// 9.4.2.2 to 9.4.2.5, 10.4.2.2 to 10.4.2.5). The document is global: CMSXCAPROOTURI/<AUID>/global/service-config.xml
// for the one mission critical organisation of this system (clause 8.4.2.8).
const (
	mcpttServiceConfigNS     = "urn:3gpp:ns:mcpttServiceConfig:1.0"
	mcvideoServiceConfigNS   = "urn:3gpp:ns:mcvideoServiceConfig:1.0"
	mcdataServiceConfigNS    = "urn:3gpp:ns:mcdataServiceConfig:1.0"
	serviceConfigDocument    = "service-config.xml"
	defaultFileAvailabilityS = 120
	maxFileAvailabilityS     = 600
	// <max-simultaneous-authorizations> (TS 24.484 clauses 8.4.2.1, 9.4.2.1 and 10.4.2.1): the MC service servers
	// keep one binding per MC service ID (TS 24.379, TS 24.281 and TS 24.282 clause 7.3.3 steps 3a and 3b; a second
	// binding, step 5b, is not in the present edition).
	maxSimultaneousAuthorizations = 1
)

// ------------------------------------------------------------------------------
// ServiceConfiguration is the site's service_config: what the three service configuration documents carry, per
// service. What is not set takes the defaults of TS 24.380 (floor control) and resourcePriorityDefaults.
type ServiceConfiguration struct {
	MCPTT   *MCPTTServiceConfiguration   `json:"mcptt,omitempty"`
	MCVideo *MCVideoServiceConfiguration `json:"mcvideo,omitempty"`
	MCData  *MCDataServiceConfiguration  `json:"mcdata,omitempty"`
}

// ------------------------------------------------------------------------------
// ResourcePriorities are <emergency-resource-priority>, <imminent-peril-resource-priority> and
// <normal-resource-priority>, each "<namespace>.<priority>" as the Resource-Priority header field carries it (RFC
// 4412): an RFC 8101 namespace (mcpttp, preemption; mcpttq, queuing) and a level 0 to 15.
type ResourcePriorities struct {
	Emergency string `json:"emergency,omitempty"`
	Imminent  string `json:"imminent,omitempty"`
	Normal    string `json:"normal,omitempty"`
}

// ------------------------------------------------------------------------------
// SignallingProtection is <signalling-protection> (TS 24.484 clauses 8.4.2.1 item 8, 9.4.2.1 item 1, 10.4.2.1 item
// 2): whether confidentiality and integrity protection of the service's signalling between the clients and the
// server are enabled. What is not set is not written; an absent element means enabled (TS 24.379 clauses 6.6.2.3.1
// and 6.6.3.3.1: "is set to "true" or no <confidentiality-protection> element is present"; TS 24.484 clause 8.4.2.7
// NOTE 4: the default values are "true"), so a deployment that turns protection off sets false.
type SignallingProtection struct {
	Confidentiality *bool `json:"confidentiality,omitempty"`
	Integrity       *bool `json:"integrity,omitempty"`
}

// ------------------------------------------------------------------------------
// MCPTTServerProtection is <protection-between-mcptt-servers> (TS 24.484 clause 8.4.2.1 item 12): whether protection
// of the signalling and of the floor control signalling between MCPTT servers is enabled; absent means enabled (TS
// 24.379 clause 6.6.2.3.2, TS 24.484 clause 8.4.2.7 NOTE 4).
type MCPTTServerProtection struct {
	AllowSignalling   *bool `json:"allow_signalling,omitempty"`
	AllowFloorControl *bool `json:"allow_floor_control,omitempty"`
}

// ------------------------------------------------------------------------------
// MCVideoServerProtection is <protection-between-mcvideo-servers> (TS 24.484 clause 9.4.2.1 item 2): signalling and
// transmission control signalling between MCVideo servers; absent means enabled (TS 24.484 clause 9.4.2.7 NOTE 1).
type MCVideoServerProtection struct {
	AllowSignalling          *bool `json:"allow_signalling,omitempty"`
	AllowTransmissionControl *bool `json:"allow_transmission_control,omitempty"`
}

// ------------------------------------------------------------------------------
// MCDataServerProtection is <protection-between-mcdata-servers> (TS 24.484 clause 10.4.2.1 item 3): signalling
// between MCData servers; absent means enabled (TS 24.484 clause 10.4.2.7 NOTE 1).
type MCDataServerProtection struct {
	AllowSignalling *bool `json:"allow_signalling,omitempty"`
}

// ------------------------------------------------------------------------------
// MCPTTServiceConfiguration: the resource priorities and the floor control timers and counters of <on-network>
// (TS 24.484 clause 8.4.2.1), in milliseconds and counts, and the signalling protection.
type MCPTTServiceConfiguration struct {
	ResourcePriority         ResourcePriorities     `json:"resource_priority"`
	SignallingProtection     *SignallingProtection  `json:"signalling_protection,omitempty"`
	ProtectionBetweenServers *MCPTTServerProtection `json:"protection_between_servers,omitempty"`
	// <transmit-time>/<time-limit>: T2, the longest a user may hold the floor.
	TransmitTimeLimitMs int `json:"transmit_time_limit_ms,omitempty"`
	// <floor-control-queue>: queueing of floor requests, and its <depth>.
	FloorQueue      bool `json:"floor_queue,omitempty"`
	FloorQueueDepth int  `json:"floor_queue_depth,omitempty"`
	// <fc-timers-counters>, by the timer and counter names of TS 24.380 (t1, t3, ..., c56).
	FloorTimers map[string]int `json:"fc_timers_counters,omitempty"`
	// <adhoc-group-call> of the <anyExt> of <on-network> (TS 24.484 clause 8.4.2.1 item 13 d), global element of the
	// clause 8.4.2.3 schema in the mcpttServiceConfig namespace; semantics clause 8.4.2.7 items 47-50): absent, the
	// MCPTT client does not set up an ad hoc group call within a pre-established session (TS 24.379 clause
	// 17.2.2.2.1, first paragraph: "does not exist, or is set to a value of "false"").
	AdhocGroupCall *AdhocGroupCallConfiguration `json:"adhoc_group_call,omitempty"`
	// <max-immediate-forwardings> of the <anyExt> of <on-network> (TS 24.484 clause 8.4.2.1 item 13 c), clause 8.4.2.7
	// item 46): the most immediate forwardings of a private call (TS 24.379 clause 11.1.1.3.2 step 4 a), warning 174).
	// Written always, as an xs:positiveInteger; 1 when not set (this implementation's default, one immediate
	// forwarding per call).
	MaxImmediateForwardings int `json:"max_immediate_forwardings,omitempty"`
}

// ------------------------------------------------------------------------------
// MCVideoServiceConfiguration: the resource priorities and the signalling protection of <on-network> (TS 24.484
// clause 9.4.2.1).
type MCVideoServiceConfiguration struct {
	ResourcePriority         ResourcePriorities       `json:"resource_priority"`
	SignallingProtection     *SignallingProtection    `json:"signalling_protection,omitempty"`
	ProtectionBetweenServers *MCVideoServerProtection `json:"protection_between_servers,omitempty"`
	// <adhoc-group-call> of the <anyExt> of <on-network> (TS 24.484 clause 9.4.2.1 item c): absent, the MCVideo
	// system does not support ad hoc group calls (clause 9.4.2.6).
	AdhocGroupCall *AdhocGroupCallConfiguration `json:"adhoc_group_call,omitempty"`
}

// ------------------------------------------------------------------------------
// AdhocGroupCallConfiguration: <allow-adhoc-group-call-support>, <max-no-participants> and the optional <hang-time>
// and <max-duration-of-call> (in seconds) of <adhoc-group-call> (TS 24.484 clauses 8.4.2.3 MCPTT, 9.4.2.3 MCVideo).
type AdhocGroupCallConfiguration struct {
	Allow            bool `json:"allow"`
	MaxParticipants  int  `json:"max_participants"`
	HangTimeS        int  `json:"hang_time,omitempty"`
	MaxCallDurationS int  `json:"max_duration,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.3 and 9.4.2.3: the adhoc-group-callType (the same sequence in both namespaces; the element
// takes the namespace of the document it is in).
type adhocGroupCallXML struct {
	Allow           bool   `xml:"allow-adhoc-group-call-support"`
	MaxParticipants int    `xml:"max-no-participants"`
	HangTime        string `xml:"hang-time,omitempty"`
	MaxDuration     string `xml:"max-duration-of-call,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: the <adhoc-group-call> element of the site's values, nil (not written) when none is set;
// <max-no-participants> is an xs:positiveInteger.
func adhocGroupCallElement(adhoc *AdhocGroupCallConfiguration) *adhocGroupCallXML {
	if adhoc == nil {
		return nil
	}
	out := &adhocGroupCallXML{Allow: adhoc.Allow, MaxParticipants: max(adhoc.MaxParticipants, 1)}
	if adhoc.HangTimeS > 0 {
		out.HangTime = durationOf(adhoc.HangTimeS * 1000)
	}
	if adhoc.MaxCallDurationS > 0 {
		out.MaxDuration = durationOf(adhoc.MaxCallDurationS * 1000)
	}
	return out
}

// ------------------------------------------------------------------------------
// MCDataServiceConfiguration: the resource priorities of the <anyExt> of <on-network> and its <file-availability>
// (TS 24.484 clause 10.4.2.1), and the signalling protection.
type MCDataServiceConfiguration struct {
	ResourcePriority         ResourcePriorities      `json:"resource_priority"`
	SignallingProtection     *SignallingProtection   `json:"signalling_protection,omitempty"`
	ProtectionBetweenServers *MCDataServerProtection `json:"protection_between_servers,omitempty"`
	// <default-file-availability> and <max-file-availability> (TS 24.282 clause 10.2.4.4.2 step 9), in seconds.
	DefaultFileAvailabilityS int `json:"default_file_availability_s,omitempty"`
	MaxFileAvailabilityS     int `json:"max_file_availability_s,omitempty"`
	// <tx-and-rx-control> of <on-network> (TS 24.484 clause 10.4.2.1 item 2): the SDS and FD size limits; an absent
	// value is an absent element (no limit, TS 24.282 clause 9.2.1.1: with no <max-payload-size-sds-cplane-bytes> the
	// client uses the signalling plane).
	TxRxControl *MCDataTxRxControl `json:"tx_and_rx_control,omitempty"`
	// <adhoc-group-data-comn> of the <anyExt> of <on-network> (TS 24.484 clause 10.4.2.1, global element of the
	// clause 10.4.2.3 schema): absent, the MCData client does not set up an ad hoc group data communication (TS 24.282
	// clause 24.2.2.1.1, first paragraph: "does not exist, or is set to a value of "false""). max_duration is
	// <max-duration-of-data-comn>.
	AdhocGroupDataComn *AdhocGroupCallConfiguration `json:"adhoc_group_data_comn,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.4.2.3: the adhoc-group-comnType of the MCData service configuration.
type adhocGroupDataComnXML struct {
	Allow           bool   `xml:"allow-adhoc-group-data-comn-support"`
	MaxParticipants int    `xml:"max-no-participants"`
	HangTime        string `xml:"hang-time,omitempty"`
	MaxDuration     string `xml:"max-duration-of-data-comn,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: the <adhoc-group-data-comn> element of the site's values, nil (not written) when none is set.
func adhocGroupDataComnElement(adhoc *AdhocGroupCallConfiguration) *adhocGroupDataComnXML {
	call := adhocGroupCallElement(adhoc)
	if call == nil {
		return nil
	}
	return &adhocGroupDataComnXML{Allow: call.Allow, MaxParticipants: call.MaxParticipants, HangTime: call.HangTime,
		MaxDuration: call.MaxDuration}
}

// MCDataTxRxControl: <max-data-size-sds-bytes>, <max-payload-size-sds-cplane-bytes>, <max-data-size-fd-bytes> and
// <max-data-size-auto-recv-bytes> (TS 24.484 clause 10.4.2.1 2a)-2d)).
type MCDataTxRxControl struct {
	MaxDataSizeSDS      *uint32 `json:"max_data_size_sds_bytes,omitempty"`
	MaxPayloadSDSCplane *uint32 `json:"max_payload_size_sds_cplane_bytes,omitempty"`
	MaxDataSizeFD       *uint32 `json:"max_data_size_fd_bytes,omitempty"`
	MaxDataSizeAutoRecv *uint32 `json:"max_data_size_auto_recv_bytes,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.380 tables 11.1.3-1, 11.1.4-1 and 11.2.1-1: the default timers (milliseconds) and counters of
// <fc-timers-counters>. T7 (Floor Idle) has no default: the floor control server repeats Floor Idle once a second.
var floorTimerDefaults = map[string]int{
	"t1": 4000, "t3": 3000, "t7": 1000, "t8": 1000, "t11": 4000, "t12": 30000, "t15": 30000, "t16": 500,
	"t17": 200, "t20": 1000, "t55": 2000, "t56": 2000, "c7": 10, "c17": 3, "c20": 3, "c55": 3, "c56": 3,
}

// ------------------------------------------------------------------------------
// The resource priorities when the site sets none: RFC 8101 preemption, emergency above imminent peril above normal.
var resourcePriorityDefaults = ResourcePriorities{Emergency: "mcpttp.15", Imminent: "mcpttp.10", Normal: "mcpttp.0"}

// ------------------------------------------------------------------------------
// Helper: the resource priorities with the defaults for those not set.
func (rp ResourcePriorities) withDefaults() ResourcePriorities {
	if rp.Emergency == "" {
		rp.Emergency = resourcePriorityDefaults.Emergency
	}
	if rp.Imminent == "" {
		rp.Imminent = resourcePriorityDefaults.Imminent
	}
	if rp.Normal == "" {
		rp.Normal = resourcePriorityDefaults.Normal
	}
	return rp
}

// ------------------------------------------------------------------------------
// RFC 8101 section 3.2: splitResourcePriority gives the namespace (mcpttp or mcpttq) and the level 0 to 15 of a
// "<namespace>.<priority>" value.
func splitResourcePriority(value string) (string, int, error) {
	namespace, level, found := strings.Cut(value, ".")
	priority, err := strconv.Atoi(level)
	if !found || (namespace != "mcpttp" && namespace != "mcpttq") || err != nil || priority < 0 || priority > 15 ||
		strconv.Itoa(priority) != level {
		return "", 0, fmt.Errorf("resource priority %q: not an RFC 8101 value (mcpttp.0 to mcpttp.15, mcpttq.0 to mcpttq.15)", value)
	}
	return namespace, priority, nil
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.7: each value is an RFC 8101 namespace and level, and the emergency level is at least the
// imminent peril level, which is at least the normal level.
func (rp ResourcePriorities) validate(service string) error {
	rp = rp.withDefaults()
	var levels [3]int
	for index, value := range []string{rp.Emergency, rp.Imminent, rp.Normal} {
		_, level, err := splitResourcePriority(value)
		if err != nil {
			return fmt.Errorf("service_config.%s: %w", service, err)
		}
		levels[index] = level
	}
	if levels[0] < levels[1] || levels[1] < levels[2] {
		return fmt.Errorf("service_config.%s: the emergency resource priority must be at least the imminent peril one, "+
			"which must be at least the normal one", service)
	}
	return nil
}

// ------------------------------------------------------------------------------
// Validate checks the service configuration: the resource priorities of each service and the floor timer names.
func (sc ServiceConfiguration) Validate() error {
	if sc.MCPTT != nil {
		if err := sc.MCPTT.ResourcePriority.validate("mcptt"); err != nil {
			return err
		}
		if sc.MCPTT.MaxImmediateForwardings < 0 {
			return fmt.Errorf("service_config.mcptt.max_immediate_forwardings: %d is not a positive integer", sc.MCPTT.MaxImmediateForwardings)
		}
		for name, value := range sc.MCPTT.FloorTimers {
			if _, known := floorTimerDefaults[name]; !known || value < 0 {
				return fmt.Errorf("service_config.mcptt.fc_timers_counters: %s=%d is not a timer or counter of <fc-timers-counters>", name, value)
			}
		}
	}
	if sc.MCVideo != nil {
		if err := sc.MCVideo.ResourcePriority.validate("mcvideo"); err != nil {
			return err
		}
	}
	if sc.MCData != nil {
		if err := sc.MCData.ResourcePriority.validate("mcdata"); err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// The service configuration of each service, with the defaults filled in.
func (sc ServiceConfiguration) mcptt() MCPTTServiceConfiguration {
	out := MCPTTServiceConfiguration{}
	if sc.MCPTT != nil {
		out = *sc.MCPTT
	}
	out.ResourcePriority = out.ResourcePriority.withDefaults()
	timers := map[string]int{}
	for name, value := range floorTimerDefaults {
		timers[name] = value
	}
	for name, value := range out.FloorTimers {
		timers[name] = value
	}
	out.FloorTimers = timers
	if out.TransmitTimeLimitMs == 0 {
		out.TransmitTimeLimitMs = 30000
	}
	if out.MaxImmediateForwardings == 0 {
		out.MaxImmediateForwardings = 1
	}
	return out
}

func (sc ServiceConfiguration) mcvideo() MCVideoServiceConfiguration {
	out := MCVideoServiceConfiguration{}
	if sc.MCVideo != nil {
		out = *sc.MCVideo
	}
	out.ResourcePriority = out.ResourcePriority.withDefaults()
	return out
}

func (sc ServiceConfiguration) mcdata() MCDataServiceConfiguration {
	out := MCDataServiceConfiguration{}
	if sc.MCData != nil {
		out = *sc.MCData
	}
	out.ResourcePriority = out.ResourcePriority.withDefaults()
	if out.DefaultFileAvailabilityS == 0 {
		out.DefaultFileAvailabilityS = defaultFileAvailabilityS
	}
	if out.MaxFileAvailabilityS == 0 {
		out.MaxFileAvailabilityS = maxFileAvailabilityS
	}
	return out
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.3: resource-priorityType.
type resourcePriorityXML struct {
	Namespace string `xml:"resource-priority-namespace"`
	Priority  string `xml:"resource-priority-priority"`
}

// ------------------------------------------------------------------------------
// Helper: the element of a "<namespace>.<priority>" value (validated with the configuration).
func resourcePriorityElement(value string) resourcePriorityXML {
	namespace, level, _ := splitResourcePriority(value)
	return resourcePriorityXML{Namespace: namespace, Priority: strconv.Itoa(level)}
}

// ------------------------------------------------------------------------------
// Helper: an xs:duration of milliseconds (PT<seconds>S, with a fraction when needed).
func durationOf(ms int) string {
	if ms%1000 == 0 {
		return "PT" + strconv.Itoa(ms/1000) + "S"
	}
	return "PT" + strconv.FormatFloat(float64(ms)/1000, 'f', -1, 64) + "S"
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.3: signalling-protectionType, and server-protectionType of the three services (MCPTT:
// allow-floor-control-protection; MCVideo: allow-transmission-control-protection). An element not set is not written.
type signallingProtectionXML struct {
	Confidentiality *bool `xml:"confidentiality-protection,omitempty"`
	Integrity       *bool `xml:"integrity-protection,omitempty"`
}

type serverProtectionXML struct {
	AllowSignalling          *bool `xml:"allow-signalling-protection,omitempty"`
	AllowFloorControl        *bool `xml:"allow-floor-control-protection,omitempty"`
	AllowTransmissionControl *bool `xml:"allow-transmission-control-protection,omitempty"`
}

// ------------------------------------------------------------------------------
// Helper: the <signalling-protection> element of the site's values, nil (not written) when none is set.
func signallingProtectionElement(sp *SignallingProtection) *signallingProtectionXML {
	if sp == nil || (sp.Confidentiality == nil && sp.Integrity == nil) {
		return nil
	}
	return &signallingProtectionXML{Confidentiality: sp.Confidentiality, Integrity: sp.Integrity}
}

// ------------------------------------------------------------------------------
// Helper: the <protection-between-*-servers> element, nil (not written) when no value is set.
func serverProtectionElement(element serverProtectionXML) *serverProtectionXML {
	if element == (serverProtectionXML{}) {
		return nil
	}
	return &element
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.1: the MCPTT service configuration document.
type mcpttServiceConfigXML struct {
	XMLName xml.Name `xml:"urn:3gpp:ns:mcpttServiceConfig:1.0 service-configuration-info"`
	Params  struct {
		Domain    string `xml:"domain,attr"`
		OnNetwork struct {
			TransmitTime struct {
				TimeLimit string `xml:"time-limit"`
			} `xml:"transmit-time"`
			Queue *struct {
				Depth int `xml:"depth"`
			} `xml:"floor-control-queue,omitempty"`
			Timers struct {
				T1  string `xml:"T1-end-of-rtp-media"`
				T3  string `xml:"T3-stop-talking-grace"`
				T7  string `xml:"T7-floor-idle"`
				T8  string `xml:"T8-floor-revoke"`
				T11 string `xml:"T11-end-of-RTP-dual"`
				T12 string `xml:"T12-stop-talking-dual"`
				T15 string `xml:"T15-conversation"`
				T16 string `xml:"T16-map-group-to-bearer"`
				T17 string `xml:"T17-unmap-group-to-bearer"`
				T20 string `xml:"T20-floor-granted"`
				T55 string `xml:"T55-connect"`
				T56 string `xml:"T56-disconnect"`
				C7  int    `xml:"C7-floor-idle"`
				C17 int    `xml:"C17-unmap-group-to-bearer"`
				C20 int    `xml:"C20-floor-granted"`
				C55 int    `xml:"C55-connect"`
				C56 int    `xml:"C56-disconnect"`
			} `xml:"fc-timers-counters"`
			SignallingProtection *signallingProtectionXML `xml:"signalling-protection,omitempty"`
			BetweenServers       *serverProtectionXML     `xml:"protection-between-mcptt-servers,omitempty"`
			Emergency            resourcePriorityXML      `xml:"emergency-resource-priority"`
			Imminent             resourcePriorityXML      `xml:"imminent-peril-resource-priority"`
			Normal               resourcePriorityXML      `xml:"normal-resource-priority"`
			// <anyExt> (item 13): b) <max-simultaneous-authorizations>, c) <max-immediate-forwardings>, d)
			// <adhoc-group-call>.
			AnyExt struct {
				MaxAuthorizations       int                `xml:"max-simultaneous-authorizations"`
				MaxImmediateForwardings int                `xml:"max-immediate-forwardings"`
				AdhocGroupCall          *adhocGroupCallXML `xml:"adhoc-group-call,omitempty"`
			} `xml:"anyExt"`
		} `xml:"on-network"`
	} `xml:"service-configuration-params"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 9.4.2.1: the MCVideo service configuration document.
type mcvideoServiceConfigXML struct {
	XMLName xml.Name `xml:"urn:3gpp:ns:mcvideoServiceConfig:1.0 service-configuration-info"`
	Params  struct {
		Domain    string `xml:"domain,attr"`
		OnNetwork struct {
			SignallingProtection *signallingProtectionXML `xml:"signalling-protection,omitempty"`
			BetweenServers       *serverProtectionXML     `xml:"protection-between-mcvideo-servers,omitempty"`
			Emergency            resourcePriorityXML      `xml:"emergency-resource-priority"`
			Imminent             resourcePriorityXML      `xml:"imminent-peril-resource-priority"`
			Normal               resourcePriorityXML      `xml:"normal-resource-priority"`
			AnyExt               struct {
				MaxAuthorizations int                `xml:"max-simultaneous-authorizations"`
				AdhocGroupCall    *adhocGroupCallXML `xml:"adhoc-group-call,omitempty"`
			} `xml:"anyExt"`
		} `xml:"on-network"`
	} `xml:"service-configuration-params"`
}

// ------------------------------------------------------------------------------
// TS 24.484 clause 10.4.2.1: the MCData service configuration document; the resource priorities are in the <anyExt>
// of <on-network> (item 4).
type mcdataServiceConfigXML struct {
	XMLName xml.Name `xml:"urn:3gpp:ns:mcdataServiceConfig:1.0 service-configuration-info"`
	Params  struct {
		Domain    string `xml:"domain,attr"`
		OnNetwork struct {
			TxRxControl          *mcdataTxRxXML           `xml:"tx-and-rx-control,omitempty"`
			SignallingProtection *signallingProtectionXML `xml:"signalling-protection,omitempty"`
			BetweenServers       *serverProtectionXML     `xml:"protection-between-mcdata-servers,omitempty"`
			FileAvailability     struct {
				Default int `xml:"default-file-availability"`
				Max     int `xml:"max-file-availability"`
			} `xml:"file-availability"`
			AnyExt struct {
				Emergency resourcePriorityXML `xml:"emergency-resource-priority"`
				Imminent  resourcePriorityXML `xml:"imminent-peril-resource-priority"`
				Normal    resourcePriorityXML `xml:"normal-resource-priority"`
				// <max-simultaneous-authorizations> (item d).
				MaxAuthorizations  int                    `xml:"max-simultaneous-authorizations"`
				AdhocGroupDataComn *adhocGroupDataComnXML `xml:"adhoc-group-data-comn,omitempty"`
			} `xml:"anyExt"`
		} `xml:"on-network"`
	} `xml:"service-configuration-params"`
}

// mcdataTxRxXML is <tx-and-rx-control> of <on-network> (on-network-tx-and-rx-controlType).
type mcdataTxRxXML struct {
	MaxDataSizeSDS      *uint32 `xml:"max-data-size-sds-bytes,omitempty"`
	MaxPayloadSDSCplane *uint32 `xml:"max-payload-size-sds-cplane-bytes,omitempty"`
	MaxDataSizeFD       *uint32 `xml:"max-data-size-fd-bytes,omitempty"`
	MaxDataSizeAutoRecv *uint32 `xml:"max-data-size-auto-recv-bytes,omitempty"`
}

// ------------------------------------------------------------------------------
// The service configuration documents by AUID: the document, its MIME type and its schema.
func (svc *service) serviceConfigDocument(auid string) ([]byte, string, *documentSchema, bool) {
	var doc any
	var mime string
	var schema *documentSchema
	sc := svc.cfg.ServiceConfig
	switch auid {
	case "org.3gpp.mcptt.service-config":
		conf := sc.mcptt()
		var out mcpttServiceConfigXML
		out.Params.Domain = svc.cfg.Domain
		on := &out.Params.OnNetwork
		on.TransmitTime.TimeLimit = durationOf(conf.TransmitTimeLimitMs)
		if conf.FloorQueue {
			on.Queue = &struct {
				Depth int `xml:"depth"`
			}{Depth: max(conf.FloorQueueDepth, 1)}
		}
		t := conf.FloorTimers
		timers := &on.Timers
		timers.T1, timers.T3, timers.T7, timers.T8 = durationOf(t["t1"]), durationOf(t["t3"]), durationOf(t["t7"]), durationOf(t["t8"])
		timers.T11, timers.T12, timers.T15, timers.T16 = durationOf(t["t11"]), durationOf(t["t12"]), durationOf(t["t15"]), durationOf(t["t16"])
		timers.T17, timers.T20, timers.T55, timers.T56 = durationOf(t["t17"]), durationOf(t["t20"]), durationOf(t["t55"]), durationOf(t["t56"])
		timers.C7, timers.C17, timers.C20, timers.C55, timers.C56 = t["c7"], t["c17"], t["c20"], t["c55"], t["c56"]
		rp := conf.ResourcePriority
		on.Emergency, on.Imminent, on.Normal = resourcePriorityElement(rp.Emergency), resourcePriorityElement(rp.Imminent), resourcePriorityElement(rp.Normal)
		on.AnyExt.MaxAuthorizations = maxSimultaneousAuthorizations
		on.AnyExt.MaxImmediateForwardings = conf.MaxImmediateForwardings
		on.AnyExt.AdhocGroupCall = adhocGroupCallElement(conf.AdhocGroupCall)
		on.SignallingProtection = signallingProtectionElement(conf.SignallingProtection)
		if between := conf.ProtectionBetweenServers; between != nil {
			on.BetweenServers = serverProtectionElement(serverProtectionXML{AllowSignalling: between.AllowSignalling,
				AllowFloorControl: between.AllowFloorControl})
		}
		doc, mime, schema = out, "application/vnd.3gpp.mcptt-service-config+xml", mcpttServiceConfigSchema
	case "org.3gpp.mcvideo.service-config":
		conf := sc.mcvideo()
		rp := conf.ResourcePriority
		var out mcvideoServiceConfigXML
		out.Params.Domain = svc.cfg.Domain
		on := &out.Params.OnNetwork
		on.Emergency, on.Imminent, on.Normal = resourcePriorityElement(rp.Emergency), resourcePriorityElement(rp.Imminent), resourcePriorityElement(rp.Normal)
		on.AnyExt.MaxAuthorizations = maxSimultaneousAuthorizations
		on.AnyExt.AdhocGroupCall = adhocGroupCallElement(conf.AdhocGroupCall)
		on.SignallingProtection = signallingProtectionElement(conf.SignallingProtection)
		if between := conf.ProtectionBetweenServers; between != nil {
			on.BetweenServers = serverProtectionElement(serverProtectionXML{AllowSignalling: between.AllowSignalling,
				AllowTransmissionControl: between.AllowTransmissionControl})
		}
		doc, mime, schema = out, "application/vnd.3gpp.mcvideo-service-config+xml", mcvideoServiceConfigSchema
	case "org.3gpp.mcdata.service-config":
		conf := sc.mcdata()
		var out mcdataServiceConfigXML
		out.Params.Domain = svc.cfg.Domain
		on := &out.Params.OnNetwork
		on.FileAvailability.Default, on.FileAvailability.Max = conf.DefaultFileAvailabilityS, conf.MaxFileAvailabilityS
		if t := conf.TxRxControl; t != nil {
			on.TxRxControl = &mcdataTxRxXML{MaxDataSizeSDS: t.MaxDataSizeSDS, MaxPayloadSDSCplane: t.MaxPayloadSDSCplane,
				MaxDataSizeFD: t.MaxDataSizeFD, MaxDataSizeAutoRecv: t.MaxDataSizeAutoRecv}
		}
		rp := conf.ResourcePriority
		on.AnyExt.Emergency, on.AnyExt.Imminent, on.AnyExt.Normal = resourcePriorityElement(rp.Emergency), resourcePriorityElement(rp.Imminent), resourcePriorityElement(rp.Normal)
		on.AnyExt.MaxAuthorizations = maxSimultaneousAuthorizations
		on.AnyExt.AdhocGroupDataComn = adhocGroupDataComnElement(conf.AdhocGroupDataComn)
		on.SignallingProtection = signallingProtectionElement(conf.SignallingProtection)
		if between := conf.ProtectionBetweenServers; between != nil {
			on.BetweenServers = serverProtectionElement(serverProtectionXML{AllowSignalling: between.AllowSignalling})
		}
		doc, mime, schema = out, "application/vnd.3gpp.mcdata-service-config+xml", mcdataServiceConfigSchema
	default:
		return nil, "", nil, false
	}
	// TS 24.484 clause 6.3.4.3: the document an authorised CMC last replaced (putServiceConfig).
	svc.serviceConfigMu.RLock()
	uploaded, replaced := svc.serviceConfigDocs[auid]
	svc.serviceConfigMu.RUnlock()
	if replaced {
		return uploaded, mime, schema, true
	}
	raw, err := xml.Marshal(doc)
	if err != nil {
		return nil, "", nil, false
	}
	return append([]byte(xml.Header), raw...), mime, schema, true
}

// ------------------------------------------------------------------------------
// TS 33.180 table B.4.2.2-1: the configuration management scope of each service configuration document's MC
// service.
var serviceConfigScopes = map[string]string{"org.3gpp.mcptt.service-config": scopePTTConfig,
	"org.3gpp.mcvideo.service-config": scopeVideoConfig, "org.3gpp.mcdata.service-config": scopeDataConfig}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.8, 8.4.2.9 and 6.3.3.3: getServiceConfig: every authenticated MC service user reads the
// service configuration document at CMSXCAPROOTURI/<AUID>/global/service-config.xml, under the configuration
// management scope of the document's MC service (TS 33.180 clause 5.1.3.1); so does an MC service server (clause
// 6.3.3.2.3, "an MCS Server"), authenticated by the servers' client credentials (clause 6.2.4.1: the CMS's authorized
// MCS servers, HTTP Basic as on the internal interface).
func (svc *service) getServiceConfig(writer http.ResponseWriter, request *http.Request) {
	if svc.internalAuthorized(request) {
		raw, mime, _, ok := svc.serviceConfigDocument(request.PathValue("auid"))
		if !ok || request.PathValue("document") != serviceConfigDocument {
			writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
			return
		}
		writeDocument(writer, request, raw, mime)
		return
	}
	claims, ok := svc.authenticateBearer(writer, request)
	if !ok {
		return
	}
	if scope, known := serviceConfigScopes[request.PathValue("auid")]; known && !requireScope(writer, claims, scope) {
		return
	}
	raw, mime, _, ok := svc.serviceConfigDocument(request.PathValue("auid"))
	if !ok || request.PathValue("document") != serviceConfigDocument {
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
		return
	}
	writeDocument(writer, request, raw, mime)
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.3, 9.4.2.3 and 10.4.2.3: checkServiceConfigDocuments validates the service configuration
// documents the CMS generates against their schemas.
func (svc *service) checkServiceConfigDocuments() error {
	if err := svc.cfg.ServiceConfig.Validate(); err != nil {
		return err
	}
	for _, auid := range []string{"org.3gpp.mcptt.service-config", "org.3gpp.mcvideo.service-config", "org.3gpp.mcdata.service-config"} {
		raw, _, schema, _ := svc.serviceConfigDocument(auid)
		if err := schemaError(schema.validate(raw)); err != nil {
			return fmt.Errorf("%s service configuration document: %w", auid, err)
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// TS 24.484 clauses 6.3.4.3 and 8.4.2.9 (9.4.2.9, 10.4.2.9) with RFC 4825 section 8.2: putServiceConfig: an
// authorised CMC (an MC service user whose site entry grants configuration management, as for the user profiles)
// replaces a service configuration document, under the configuration management scope of its MC service. The body is
// the document of the AUID's MIME type and schema (RFC 4825 section 8.2.5); the replaced document is kept in the
// CMS's data directory and served in place of the one of the site's service_config, and the MC servers that
// subscribe to it are notified (the SIP front of the CMS follows its entity tag).
func (svc *service) putServiceConfig(writer http.ResponseWriter, request *http.Request) {
	claims, ok := svc.authenticateBearer(writer, request)
	if !ok {
		return
	}
	auid := request.PathValue("auid")
	scope, known := serviceConfigScopes[auid]
	if !known || request.PathValue("document") != serviceConfigDocument {
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": http.StatusText(http.StatusNotFound)})
		return
	}
	if !requireScope(writer, claims, scope) {
		return
	}
	if !svc.configManager(claims.MCPTTID) {
		writeJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	current, mime, schema, _ := svc.serviceConfigDocument(auid)
	if match := request.Header.Get("If-Match"); match != "" && match != "*" && match != documentETag(current) {
		writeJSON(writer, http.StatusPreconditionFailed, map[string]string{"error": "precondition_failed"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, 64<<10))
	if err != nil {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "too_large"})
		return
	}
	if mediaType(request.Header.Get("Content-Type")) != mime {
		writeJSON(writer, http.StatusUnsupportedMediaType, map[string]string{"error": "unsupported_media_type"})
		return
	}
	if err := schemaError(schema.validate(raw)); err != nil {
		svc.logEvent("service_config_refused", map[string]any{"auid": auid, "by": claims.MCPTTID, "error": err.Error()})
		writeXCAPError(writer, err)
		return
	}
	svc.serviceConfigMu.Lock()
	previous, had := svc.serviceConfigDocs[auid]
	if svc.serviceConfigDocs == nil {
		svc.serviceConfigDocs = map[string][]byte{}
	}
	svc.serviceConfigDocs[auid] = raw
	if err := svc.saveServiceConfigDocumentsLocked(); err != nil {
		// Not stored: the document served stays the previous one.
		if had {
			svc.serviceConfigDocs[auid] = previous
		} else {
			delete(svc.serviceConfigDocs, auid)
		}
		svc.serviceConfigMu.Unlock()
		svc.logEvent("service_config_save_failed", map[string]any{"auid": auid, "error": err.Error()})
		writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "storage_unavailable"})
		return
	}
	svc.serviceConfigMu.Unlock()
	svc.logEvent("service_config_updated", map[string]any{"auid": auid, "by": claims.MCPTTID, "etag": documentETag(raw)})
	writer.Header().Set("ETag", documentETag(raw))
	writer.WriteHeader(http.StatusOK)
}

// ------------------------------------------------------------------------------
// Helper: the replaced service configuration documents persist in the CMS's data directory (atomically); the caller
// holds svc.serviceConfigMu.
func (svc *service) saveServiceConfigDocumentsLocked() error {
	if svc.dataDir == "" {
		return nil
	}
	raw, err := json.Marshal(svc.serviceConfigDocs)
	if err != nil {
		return fmt.Errorf("service configuration documents: %w", err)
	}
	return writeFileAtomic(filepath.Join(svc.dataDir, "service-config-documents.json"), raw)
}

// ------------------------------------------------------------------------------
// Helper: loads the replaced service configuration documents from the CMS's data directory; none stored is not an
// error, a file that cannot be read or decoded is, and so is a document no longer valid against its schema.
func (svc *service) loadServiceConfigDocuments() error {
	if svc.dataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(svc.dataDir, "service-config-documents.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("service configuration documents: %w", err)
	}
	docs := map[string][]byte{}
	if err := json.Unmarshal(raw, &docs); err != nil {
		return fmt.Errorf("service configuration documents: %w", err)
	}
	for auid, doc := range docs {
		_, _, schema, known := svc.serviceConfigDocument(auid)
		if !known {
			return fmt.Errorf("service configuration documents: unknown AUID %s", auid)
		}
		if err := schemaError(schema.validate(doc)); err != nil {
			return fmt.Errorf("service configuration documents: %s: %w", auid, err)
		}
	}
	svc.serviceConfigMu.Lock()
	svc.serviceConfigDocs = docs
	svc.serviceConfigMu.Unlock()
	return nil
}
