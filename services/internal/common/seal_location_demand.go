//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The SEAL location management server (SLM-S) on demand: an authorised user's request for another user's location,
// the on-demand reports the SLM-S asks of a client, the cancellation of a client's triggers and the query of the
// users in an area.
//
// Specifications: TS 24.545 V19.4.0 (Rel-19) clauses 6.2.3, 6.2.4, 6.2.5 and 6.2.9; TS 23.280 V19.10.1 clause 10.9.
package common

import (
	"net/http"
	"slices"
	"strconv"
	"time"
)

// A client of this system has no HTTP listener either: the requests of TS 24.545 clauses 6.2.3.2 (<request>) and
// 6.2.5.2 (an empty <configuration>) reach its location management client on a long-poll channel it opens at the
// request URI the configuration gives it (POST .../users/{user}/requests?wait=N, with its access token), as the
// notifications reach the MC service servers.

// TS 24.545 clause 6.2.3.2 d) 2): <request> with its request-id and the location reporting elements requested.
type sealRequest struct {
	RequestID           string                 `xml:"request-id,attr"`
	LocationInformation *sealRequestedLocation `xml:"location-information"`
}

// TS 24.545 clause 6.2.4.1 c) 3), tReportRequestType. The schema makes <current-location> and <triggering-criteria>
// mandatory where the procedure needs "at least one of"; they are optional here.
type sealReportRequest struct {
	TriggerID       string          `xml:"trigger-id,attr,omitempty"`
	Immediate       *bool           `xml:"immediate-report-indicator"`
	Triggering      *sealTriggering `xml:"triggering-criteria"`
	MinimumInterval int             `xml:"minimum-interval-length,omitempty"`
}

// TS 24.545 clause 6.2.9.1 c) 2), tLocationBasedQueryType.
type sealAreaQuery struct {
	Polygon *sealPolygon `xml:"polygon-area"`
	Arc     *sealArc     `xml:"ellipsoid-arc-area"`
}

// TS 24.545 clause 6.2.9.2 c) 1) ii), tLocationBasedResponseType.
type sealAreaResponse struct {
	IdentitiesList *sealIDList `xml:"identities-list"`
}

// sealWaiter: an on-demand request waiting for its report.
type sealWaiter struct {
	user string
	done chan struct{}
}

// ------------------------------------------------------------------------------
// Helper: the key of a client's channel among the channels (VAL servers are keyed by their identity).
func sealClientKey(user string) string { return "client " + user }

// ------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.3.2 and 6.2.5.2: a client polls for the requests of the SLM-S, for its own user only (TS
// 24.545 clause 6.2.1.1).
func (svc *service) sealClientChannel(writer http.ResponseWriter, request *http.Request) {
	user, ok := svc.sealOwnUser(writer, request)
	if !ok {
		return
	}
	svc.sealDrain(writer, request, sealClientKey(user), "requests")
}

// ------------------------------------------------------------------------------
// Helper: whether the user's client polled its channel in the last 15 s (it polls again within 10 s).
func (st *sealState) channelLive(user string, now time.Time) bool {
	polled, ok := st.polled[sealClientKey(user)]
	return ok && now.Sub(polled) < 15*time.Second
}

// ------------------------------------------------------------------------------
// Helper: whether the user's latest position is still valid (seal_lm.report_validity). Caller holds st.mu.
func (svc *service) sealValidLocked(st *sealState, user string, now time.Time) bool {
	state := st.users[user]
	if state == nil || state.Latest == nil {
		return false
	}
	validity := svc.cfg.SealLM.ReportValidity
	if validity <= 0 {
		return true
	}
	received, err := time.Parse(time.RFC3339, state.Latest.Received)
	return err == nil && now.Sub(received) < time.Duration(validity)*time.Second
}

// ------------------------------------------------------------------------------
// TS 24.545 clause 6.2.3.2: asks the clients of the users of this system without a valid stored position to report
// (a <request> with a request-id, on their channel), and waits for their reports, at most seal_lm.on_demand_wait
// seconds. Returns the users asked.
func (svc *service) sealOnDemand(users []string) []string {
	st := svc.seal()
	now := svc.now()
	var asked []string
	var waiting []*sealWaiter
	for _, user := range users {
		if _, known := svc.siteUser("mcptt_id", user); !known {
			continue
		}
		st.mu.Lock()
		if svc.sealValidLocked(st, user, now) || !st.channelLive(user, now) {
			st.mu.Unlock()
			continue
		}
		st.next++
		id := "r" + strconv.Itoa(st.next)
		waiter := &sealWaiter{user: user, done: make(chan struct{})}
		st.waiters[id] = waiter
		st.mu.Unlock()
		raw, err := marshalSeal(sealLocationInfo{RequestedIdentity: &sealIdentity{VALUserID: sealURI(user)},
			Request: &sealRequest{RequestID: id, LocationInformation: &sealRequestedLocation{Coordinate: &struct{}{}}}})
		if err != nil {
			continue
		}
		svc.sealQueue(sealClientKey(user), raw)
		svc.logEvent("seal_on_demand_request", map[string]any{"user": user, "request_id": id})
		asked, waiting = append(asked, user), append(waiting, waiter)
		defer func(id string) {
			st.mu.Lock()
			delete(st.waiters, id)
			st.mu.Unlock()
		}(id)
	}
	wait := svc.cfg.SealLM.OnDemandWait
	if wait <= 0 {
		wait = 5
	}
	timeout := time.After(time.Duration(wait) * time.Second)
	for _, waiter := range waiting {
		select {
		case <-waiter.done:
		case <-timeout:
			svc.logEvent("seal_on_demand_timeout", map[string]any{"user": waiter.user})
			return asked
		}
	}
	return asked
}

// ------------------------------------------------------------------------------
// TS 24.545 clause 6.2.3.1 c): a report naming a request in its report-id answers that request of the same user.
func (svc *service) sealAnswered(user, reportID string) {
	if reportID == "" {
		return
	}
	st := svc.seal()
	st.mu.Lock()
	defer st.mu.Unlock()
	if waiter := st.waiters[reportID]; waiter != nil && waiter.user == user {
		delete(st.waiters, reportID)
		close(waiter.done)
	}
}

// ------------------------------------------------------------------------------
// TS 24.545 clause 6.2.4.2: an authorised user asks for another user's location. The requester needs the right to
// request location (location.request, TS 24.379 clause 13.2.3.2 step 5) and the target to share it with the
// requester (location.share_with, step 7A b i); otherwise 403 (step a) 1)). The answer is the stored position if it
// is valid (step b)), else the one the target's client reports on demand (steps c) and d), TS 24.545 clause 6.2.3.2).
func (svc *service) sealUserRequest(writer http.ResponseWriter, requester string, document sealLocationInfo) {
	target := ""
	if document.RequestedIdentity != nil {
		target = document.RequestedIdentity.VALUserID.value()
	}
	if target == "" {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "no_requested_identity"})
		return
	}
	asker, _ := svc.siteUser("mcptt_id", requester)
	user, known := svc.siteUser("mcptt_id", target)
	shared := known && (user.Location == nil || len(user.Location.ShareWith) == 0 ||
		slices.Contains(user.Location.ShareWith, "*") || slices.Contains(user.Location.ShareWith, requester))
	if asker.Location == nil || !asker.Location.Request || !shared {
		svc.logEvent("seal_user_request_refused", map[string]any{"requester": requester, "user": target})
		writeJSON(writer, http.StatusForbidden, map[string]string{"error": "not_authorised"})
		return
	}
	asked := svc.sealOnDemand([]string{target})
	reports := svc.sealReportsFor([]string{target}, false)
	svc.logEvent("seal_user_request", map[string]any{"requester": requester, "user": target, "reports": len(reports),
		"asked": len(asked) > 0})
	writeSeal(writer, http.StatusOK, sealLocationInfo{Identity: &sealIdentity{VALUserID: sealURI(requester)},
		IdentitiesList: sealIDs([]string{target}), Reports: &sealReports{Reports: reports}})
}

// ------------------------------------------------------------------------------
// TS 24.545 clause 6.2.9.2: a server of this system asks for the users in an area: those whose latest valid position
// is inside it.
func (svc *service) sealAreaQuery(writer http.ResponseWriter, request *http.Request) {
	document, ok := readSeal(writer, request)
	if !ok {
		return
	}
	val, ok := svc.sealVAL(writer, request, document.sender())
	if !ok {
		return
	}
	query := document.LocationQuery
	if query == nil {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "no_location_based_query"})
		return
	}
	area := sealGeoArea{Polygon: query.Polygon, Arc: query.Arc}
	if err := area.check(); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	st := svc.seal()
	now := svc.now()
	var users []string
	st.mu.Lock()
	for user, state := range st.users {
		if state.Latest != nil && svc.sealValidLocked(st, user, now) && area.contains(state.Latest.Latitude, state.Latest.Longitude) {
			users = append(users, user)
		}
	}
	st.mu.Unlock()
	slices.Sort(users)
	svc.logEvent("seal_location_query", map[string]any{"requester": val, "users": users})
	writeSeal(writer, http.StatusOK, sealLocationInfo{Identity: &sealIdentity{VALUserID: sealURI(val)},
		LocationResponse: &sealAreaResponse{IdentitiesList: sealIDs(users)}})
}

// ------------------------------------------------------------------------------
// Helper: the user of a cancellation (TS 24.545 clause 6.2.5.3 c) 1)): a <VAL-user-id> of <location-info> or of its
// <anyExt>, else the <requested-identity>.
func sealCancelTarget(document sealLocationInfo) string {
	switch {
	case document.VALUserID.value() != "":
		return document.VALUserID.value()
	case document.AnyExt != nil && document.AnyExt.VALUserID.value() != "":
		return document.AnyExt.VALUserID.value()
	case document.RequestedIdentity != nil:
		return document.RequestedIdentity.VALUserID.value()
	}
	return ""
}

// ------------------------------------------------------------------------------
// TS 24.545 clauses 6.2.5.2 and 6.2.5.3: a server of this system cancels a user's location reporting triggers; the
// SLM-S passes the empty <configuration> to the user's client on its channel. The client's own answer is not
// carried back on the channel: 200 means passed on, 404 that the client has no channel open.
func (svc *service) sealCancel(writer http.ResponseWriter, request *http.Request) {
	document, ok := readSeal(writer, request)
	if !ok {
		return
	}
	val, ok := svc.sealVAL(writer, request, document.sender())
	if !ok {
		return
	}
	target := sealCancelTarget(document)
	config := document.Configuration
	if target == "" || config == nil || config.LocationInformation != nil || config.Triggering != nil || config.MinimumInterval != 0 {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "not_a_cancellation"})
		return
	}
	st := svc.seal()
	st.mu.Lock()
	live := st.channelLive(target, svc.now())
	st.mu.Unlock()
	if _, known := svc.siteUser("mcptt_id", target); !known || !live {
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": "no_client_channel"})
		return
	}
	raw, err := marshalSeal(sealLocationInfo{Identity: &sealIdentity{VALUserID: sealURI(target)}, Configuration: &sealConfiguration{}})
	if err != nil {
		writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	svc.sealQueue(sealClientKey(target), raw)
	svc.logEvent("seal_triggers_cancelled", map[string]any{"requester": val, "user": target})
	writer.WriteHeader(http.StatusOK)
}
