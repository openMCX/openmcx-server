//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The location reporting triggers of the SEAL location management server (SLM-S): the <triggering-criteria> of the
// clients' location reporting configuration, and the geographical areas of the triggers and of the location-based
// query.
//
// Specifications: TS 24.545 V19.4.0 (Rel-19) clauses 6.2.2.3.1, 7.4 and 7.5; TS 23.032 clauses 5.4, 5.7 and 6.1.
package common

import (
	"errors"
	"fmt"
	"math"
	"regexp"
)

// SealTriggers: the triggers of the <triggering-criteria> (TriggeringCriteriaType, TS 24.545 clause 7.4) besides
// <periodic-report>, which the SLM-S gives every client in its location reporting configuration (TS 24.545 clause
// 6.2.2.3.1 c) 2) ii) B)).
type SealTriggers struct {
	// <travelled-distance>, metres from the last reported position.
	TravelledDistance int `json:"travelled_distance,omitempty"`
	// <cell-change>: any change of the serving NR cell, entry into or exit from the cells given by NCGI.
	CellChange *SealIdentityChange `json:"cell_change,omitempty"`
	// <tracking-area-change>: the same for tracking areas, given by TAI.
	TrackingAreaChange *SealIdentityChange `json:"tracking_area_change,omitempty"`
	// <geographical-area-change>: any area change, entry into or exit from one area each (the schema allows one).
	AreaChange *SealAreaChange `json:"area_change,omitempty"`
	// <vertical-application-event>: "location-configuration-received" (the client reports when it reads its
	// configuration).
	Events []string `json:"events,omitempty"`
}

// SealIdentityChange: the any-change, enter-specific and exit-specific triggers of a radio identity.
type SealIdentityChange struct {
	Any   bool     `json:"any,omitempty"`
	Enter []string `json:"enter,omitempty"`
	Exit  []string `json:"exit,omitempty"`
}

// SealAreaChange: <any-area-change>, <enter-specific-area> and <exit-specific-area>.
type SealAreaChange struct {
	Any   bool     `json:"any,omitempty"`
	Enter *GeoArea `json:"enter,omitempty"`
	Exit  *GeoArea `json:"exit,omitempty"`
}

var (
	// tNcgi (TS 24.545 clause 7.4) is MCC and MNC and 28 bits; an NR cell identity has 36 (TS 23.003 clause 19.6A),
	// so both are accepted. tTrackingAreaIdentityFormat has 16 bits of TAC; a 5GS TAC has 24 (TS 23.003 clause 19.4.2.3).
	sealNCGIPattern = regexp.MustCompile(`^\d{6}([01]{28}|[01]{36})$`)
	sealTAIPattern  = regexp.MustCompile(`^\d{6}([01]{16}|[01]{24})$`)
	sealEvents      = map[string]bool{"initial-log-on": true, "location-configuration-received": true}
)

// ------------------------------------------------------------------------------
// Helper: checks the configured triggers: identities in the schema's format, areas of checkGeoArea, a positive
// distance and known events.
func (triggers SealTriggers) validate() error {
	if triggers.TravelledDistance < 0 {
		return errors.New("seal_lm travelled_distance must be positive")
	}
	for _, change := range []struct {
		name    string
		value   *SealIdentityChange
		pattern *regexp.Regexp
	}{{"cell_change", triggers.CellChange, sealNCGIPattern}, {"tracking_area_change", triggers.TrackingAreaChange, sealTAIPattern}} {
		if change.value == nil {
			continue
		}
		for _, id := range append(append([]string{}, change.value.Enter...), change.value.Exit...) {
			if !change.pattern.MatchString(id) {
				return fmt.Errorf("seal_lm %s: %q is not an identity of the schema's format", change.name, id)
			}
		}
	}
	if area := triggers.AreaChange; area != nil {
		for _, geo := range []*GeoArea{area.Enter, area.Exit} {
			if geo == nil {
				continue
			}
			if err := checkGeoArea(*geo); err != nil {
				return fmt.Errorf("seal_lm area_change: %w", err)
			}
		}
	}
	for _, event := range triggers.Events {
		if !sealEvents[event] {
			return fmt.Errorf("seal_lm event %q is not a vertical-application-event", event)
		}
	}
	return nil
}

// ---- TriggeringCriteriaType (TS 24.545 clause 7.4) ----

// tEmptyTypeAttribute: an empty element with its trigger-id.
type sealEmptyTrigger struct {
	TriggerID string `xml:"trigger-id,attr"`
}

// tSpecificCellType, tTrackingAreaIdentity: an identity with its trigger-id.
type sealValueTrigger struct {
	TriggerID string `xml:"trigger-id,attr"`
	Value     string `xml:",chardata"`
}

// tCellChange.
type sealCellChange struct {
	Any   *sealEmptyTrigger  `xml:"any-cell-change"`
	Enter []sealValueTrigger `xml:"enter-specific-cell"`
	Exit  []sealValueTrigger `xml:"exit-specific-cell"`
}

// tTrackingAreaChangeType.
type sealTrackingAreaChange struct {
	Any   *sealEmptyTrigger  `xml:"any-tracking-area-change"`
	Enter []sealValueTrigger `xml:"enter-specific-tracking-area"`
	Exit  []sealValueTrigger `xml:"exit-specific-tracking-area"`
}

// tVerticalAppEventType.
type sealAppEvents struct {
	InitialLogOn   *sealEmptyTrigger `xml:"initial-log-on"`
	ConfigReceived *sealEmptyTrigger `xml:"location-configuration-received"`
}

// tPolygonAreaType: 3 to 15 corners.
type sealPolygon struct {
	Corners []sealPoint `xml:"Corner"`
}

// tEllipsoidArcType.
type sealArc struct {
	Center        sealPoint `xml:"Center"`
	Radius        uint32    `xml:"Radius"`
	OffsetAngle   uint8     `xml:"OffsetAngle"`
	IncludedAngle uint8     `xml:"IncludedAngle"`
}

// tGeographicalAreaDef.
type sealGeoArea struct {
	Polygon *sealPolygon `xml:"polygon-area"`
	Arc     *sealArc     `xml:"ellipsoid-area"`
}

// tSpecificAreaType.
type sealSpecificArea struct {
	TriggerID string      `xml:"trigger-id,attr"`
	Area      sealGeoArea `xml:"geographical-area"`
}

// tGeographicalAreaChange.
type sealAreaChange struct {
	Any   *sealEmptyTrigger `xml:"any-area-change"`
	Enter *sealSpecificArea `xml:"enter-specific-area"`
	Exit  *sealSpecificArea `xml:"exit-specific-area"`
}

// TriggeringCriteriaType, in the schema's order.
type sealTriggering struct {
	CellChange         *sealCellChange         `xml:"cell-change"`
	TrackingAreaChange *sealTrackingAreaChange `xml:"tracking-area-change"`
	Periodic           *sealTrigger            `xml:"periodic-report"`
	Distance           *sealTrigger            `xml:"travelled-distance"`
	Events             *sealAppEvents          `xml:"vertical-application-event"`
	AreaChange         *sealAreaChange         `xml:"geographical-area-change"`
}

// ------------------------------------------------------------------------------
// Helper: the enter and exit triggers of identities, with trigger IDs prefix-enter-N and prefix-exit-N.
func sealValueTriggers(prefix, side string, values []string) []sealValueTrigger {
	var out []sealValueTrigger
	for index, value := range values {
		out = append(out, sealValueTrigger{TriggerID: fmt.Sprintf("%s-%s-%d", prefix, side, index+1), Value: value})
	}
	return out
}

// ------------------------------------------------------------------------------
// TS 24.545 clause 6.2.2.3.1 c) 2) ii) B) and c) 3): the <triggering-criteria> of the configuration, each trigger
// with its trigger-id: the periodic one (5 s when not configured, none when negative) and the configured others.
func (triggers SealTriggers) criteria(periodic int) *sealTriggering {
	out := &sealTriggering{}
	if periodic == 0 {
		periodic = 5
	}
	if periodic > 0 {
		out.Periodic = &sealTrigger{TriggerID: "periodic", Value: periodic}
	}
	if triggers.TravelledDistance > 0 {
		out.Distance = &sealTrigger{TriggerID: "distance", Value: triggers.TravelledDistance}
	}
	if change := triggers.CellChange; change != nil {
		out.CellChange = &sealCellChange{Enter: sealValueTriggers("cell", "enter", change.Enter),
			Exit: sealValueTriggers("cell", "exit", change.Exit)}
		if change.Any {
			out.CellChange.Any = &sealEmptyTrigger{TriggerID: "cell-any"}
		}
	}
	if change := triggers.TrackingAreaChange; change != nil {
		out.TrackingAreaChange = &sealTrackingAreaChange{Enter: sealValueTriggers("ta", "enter", change.Enter),
			Exit: sealValueTriggers("ta", "exit", change.Exit)}
		if change.Any {
			out.TrackingAreaChange.Any = &sealEmptyTrigger{TriggerID: "ta-any"}
		}
	}
	if change := triggers.AreaChange; change != nil {
		out.AreaChange = &sealAreaChange{}
		if change.Any {
			out.AreaChange.Any = &sealEmptyTrigger{TriggerID: "area-any"}
		}
		if change.Enter != nil {
			out.AreaChange.Enter = &sealSpecificArea{TriggerID: "area-enter", Area: sealGeoAreaOf(*change.Enter)}
		}
		if change.Exit != nil {
			out.AreaChange.Exit = &sealSpecificArea{TriggerID: "area-exit", Area: sealGeoAreaOf(*change.Exit)}
		}
	}
	for _, event := range triggers.Events {
		if out.Events == nil {
			out.Events = &sealAppEvents{}
		}
		switch event {
		case "initial-log-on":
			out.Events.InitialLogOn = &sealEmptyTrigger{TriggerID: "log-on"}
		case "location-configuration-received":
			out.Events.ConfigReceived = &sealEmptyTrigger{TriggerID: "configuration-received"}
		}
	}
	return out
}

// ---- geographical areas (TS 23.032) ----

// ------------------------------------------------------------------------------
// Helper: a configured area as a tGeographicalAreaDef, its points coded as in TS 23.032 clause 6.1.
func sealGeoAreaOf(area GeoArea) sealGeoArea {
	point := func(at [2]float64) sealPoint {
		return sealPoint{Longitude: sealThreeBytes{encodeLongitude(at[1])}, Latitude: sealThreeBytes{encodeLatitude(at[0])}}
	}
	if area.Center != nil {
		return sealGeoArea{Arc: &sealArc{Center: point(*area.Center), Radius: area.Radius, OffsetAngle: area.OffsetAngle,
			IncludedAngle: area.IncludedAngle}}
	}
	polygon := &sealPolygon{}
	for _, corner := range area.Polygon {
		polygon.Corners = append(polygon.Corners, point(corner))
	}
	return sealGeoArea{Polygon: polygon}
}

// ------------------------------------------------------------------------------
// Helper: the great-circle distance in metres and the initial bearing in degrees clockwise from north.
func sealDistanceBearing(lat1, lon1, lat2, lon2 float64) (float64, float64) {
	const earth = 6371008.8
	rad := math.Pi / 180
	phi1, phi2, dphi, dlambda := lat1*rad, lat2*rad, (lat2-lat1)*rad, (lon2-lon1)*rad
	haversine := math.Pow(math.Sin(dphi/2), 2) + math.Cos(phi1)*math.Cos(phi2)*math.Pow(math.Sin(dlambda/2), 2)
	distance := 2 * earth * math.Asin(math.Min(1, math.Sqrt(haversine)))
	bearing := math.Atan2(math.Sin(dlambda)*math.Cos(phi2), math.Cos(phi1)*math.Sin(phi2)-math.Sin(phi1)*math.Cos(phi2)*math.Cos(dlambda))
	return distance, math.Mod(bearing/rad+360, 360)
}

// ------------------------------------------------------------------------------
// Helper: whether a coded position is inside a polygon (TS 23.032 clause 5.4, crossing count on the coordinates,
// fit for areas of a few kilometres) or an ellipsoid arc (TS 23.032 clause 5.7: within Radius of the centre, between
// the offset angle 2N degrees clockwise from north and the offset plus the included angle 2(N+1) degrees). Neither
// is false.
func (area sealGeoArea) contains(latitude, longitude uint32) bool {
	lat, lon := decodeLatitude(latitude), decodeLongitude(longitude)
	if area.Polygon != nil {
		corners := area.Polygon.Corners
		in := false
		for index, previous := 0, len(corners)-1; index < len(corners); previous, index = index, index+1 {
			yi, xi := decodeLatitude(corners[index].Latitude.Value), decodeLongitude(corners[index].Longitude.Value)
			yp, xp := decodeLatitude(corners[previous].Latitude.Value), decodeLongitude(corners[previous].Longitude.Value)
			if (yi > lat) != (yp > lat) && lon < (xp-xi)*(lat-yi)/(yp-yi)+xi {
				in = !in
			}
		}
		return in
	}
	if area.Arc == nil {
		return false
	}
	arc := area.Arc
	reach, heading := sealDistanceBearing(decodeLatitude(arc.Center.Latitude.Value), decodeLongitude(arc.Center.Longitude.Value), lat, lon)
	if reach > float64(arc.Radius) {
		return false
	}
	start, span := 2*float64(arc.OffsetAngle), 2*(float64(arc.IncludedAngle)+1)
	return span >= 360 || math.Mod(heading-start+360, 360) <= span
}

// ------------------------------------------------------------------------------
// Helper: checks a received area: a polygon of 3 to 15 corners or an arc, coordinates in range.
func (area sealGeoArea) check() error {
	switch {
	case area.Polygon != nil && area.Arc != nil:
		return errors.New("an area is a polygon or an arc")
	case area.Polygon != nil && (len(area.Polygon.Corners) < 3 || len(area.Polygon.Corners) > 15):
		return errors.New("a polygon has 3 to 15 corners")
	case area.Polygon == nil && area.Arc == nil:
		return errors.New("an area needs a polygon or an arc")
	}
	points := []sealPoint{}
	if area.Polygon != nil {
		points = area.Polygon.Corners
	} else {
		points = append(points, area.Arc.Center)
	}
	for _, point := range points {
		if point.Latitude.Value > 0xffffff || point.Longitude.Value > 0xffffff {
			return errors.New("a coordinate out of range")
		}
	}
	return nil
}
