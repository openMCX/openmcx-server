//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// MCData message store: searching objects (TS 24.282 clauses 21.2.2 and 21.2.17; OMA NMS clause 6.8) and the
// content of a folder (TS 24.282 clause 21.2.18; OMA NMS clause 6.14.3, listFilter).
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), OMA RESTful Network API for Network Message Storage
// (OMA-TS-REST_NetAPI_NMS-V1_0-20190528-C).

package common

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ---- search (OMA NMS clause 6.8, TS 24.282 clauses 21.2.2 and 21.2.17) ----

// ------------------------------------------------------------------------------
// TS 24.282 clause 21.2.2.2: one search criterion of the OMA NMS SelectionCriteria (OMA NMS clause 5.3.2.13).
type nmsCriterion struct {
	Type  string `json:"type"`
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
}

// ------------------------------------------------------------------------------
// OMA NMS clause 5.3.2.15: one sort criterion (SortTypeEnum Date or Attribute, SortOrderEnum, Descending by default).
type nmsSortCriterion struct {
	Type  string `json:"type"`
	Name  string `json:"name,omitempty"`
	Order string `json:"order,omitempty"`
}

// ------------------------------------------------------------------------------
// TS 24.282 clause 21.2.2.2 (OMA NMS clauses 5.3.2.12 and 6.8.5): the SelectionCriteria of an object search.
type nmsSelection struct {
	MaxEntries     int `json:"maxEntries,omitempty"`
	SearchCriteria *struct {
		Criterion []nmsCriterion `json:"criterion"`
		Operator  string         `json:"operator,omitempty"`
	} `json:"searchCriteria,omitempty"`
	SearchScope *struct {
		ResourceURL string `json:"resourceURL"`
	} `json:"searchScope,omitempty"`
	FromCursor        string `json:"fromCursor,omitempty"`
	NonRecursiveScope *bool  `json:"nonRecursiveScope,omitempty"`
	SortCriteria      *struct {
		Criterion []nmsSortCriterion `json:"criterion"`
	} `json:"sortCriteria,omitempty"`
}

// The largest batch of a search or folder listing; a client asking for more gets this many and a cursor.
const maxSearchEntries = 500

// The largest textual payload part a WholeWord search reads.
const maxSearchedPayload = 1 << 20

// ------------------------------------------------------------------------------
// Helper: the values of the named attribute of an object (case-insensitive name), or nil.
func attributeValues(attributes []nmsAttribute, name string) []string {
	for _, attribute := range attributes {
		if strings.EqualFold(attribute.Name, name) {
			return attribute.Value
		}
	}
	return nil
}

// ------------------------------------------------------------------------------
// Helper: whether a folder lies in the search scope folder: the folder itself or, when recursive, a descendant
// (OMA NMS nonRecursiveScope). An empty scope is the whole box.
func inScope(box *storeBox, folder, scope string, recursive bool) bool {
	if scope == "" {
		return true
	}
	for current := box.Folders[folder]; current != nil; current = box.Folders[current.Parent] {
		if current.ID == scope {
			return true
		}
		if !recursive {
			return false
		}
	}
	return false
}

// ------------------------------------------------------------------------------
// Helper: the current time as the internal date of a stored object (xsd:dateTimeStamp, UTC).
func (svc *service) storedNow() string {
	return svc.now().UTC().Format(time.RFC3339)
}

// ------------------------------------------------------------------------------
// Helper: the internal date of an object (OMA NMS clause 6.8, Date: "the date recorded internally by the NMS"); an
// object stored before this was recorded falls back to its Date attribute. The zero time when neither parses.
func internalDate(object *storedObject) time.Time {
	values := []string{object.Stored}
	values = append(values, attributeValues(object.Attributes, "Date")...)
	for _, value := range values {
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

// ------------------------------------------------------------------------------
// One parsed criterion: its date range (Date), number (CreatedObjects, VanishedObjects, ModifiedSince) and wanted
// flag state (Flag).
type parsedCriterion struct {
	nmsCriterion
	minDate, maxDate time.Time
	legacyDate       bool // a Date value that is not a minDate/maxDate query: a prefix of the Date attribute
	number           int64
	flag             string
	present          bool
}

// ------------------------------------------------------------------------------
// OMA NMS clause 6.8, the SearchCriterion table: check a criterion and parse its value. A message part that cannot
// be used is named in the error (SVC0002). For compatibility with the earlier form of this store, a Flag criterion
// without a name names its flag in its value, and TextContent stands for AllTextAttributes.
func parseCriterion(criterion nmsCriterion) (parsedCriterion, string) {
	parsed := parsedCriterion{nmsCriterion: criterion}
	switch criterion.Type {
	case "Date":
		if !strings.Contains(criterion.Value, "=") {
			parsed.legacyDate = true
			return parsed, ""
		}
		query, err := url.ParseQuery(criterion.Value)
		if err != nil {
			return parsed, "criterion"
		}
		for key, values := range query {
			if (key != "minDate" && key != "maxDate") || len(values) != 1 {
				return parsed, "criterion"
			}
			// xsd:dateTimeStamp: a "+" of a zone offset arrives as a space in a query string.
			at, err := time.Parse(time.RFC3339, strings.ReplaceAll(values[0], " ", "+"))
			if err != nil {
				return parsed, "criterion"
			}
			if key == "minDate" {
				parsed.minDate = at
			} else {
				parsed.maxDate = at
			}
		}
	case "Attribute":
		if criterion.Name == "" {
			return parsed, "criterion"
		}
	case "Flag":
		parsed.flag, parsed.present = criterion.Name, true
		if criterion.Name == "" {
			parsed.flag = criterion.Value
		} else if criterion.Value != "" {
			present, err := strconv.ParseBool(criterion.Value)
			if err != nil {
				return parsed, "criterion"
			}
			parsed.present = present
		}
		if parsed.flag == "" {
			return parsed, "criterion"
		}
	case "PresentFlag", "NotPresentFlag":
		parsed.flag, parsed.present = criterion.Value, criterion.Type == "PresentFlag"
	case "VanishedObjects", "CreatedObjects", "ModifiedSince":
		// OMA NMS clause 5.1.5.2: "" asks for every object (CreatedObjects); a value is a cursor or a mod-seq.
		if criterion.Value != "" {
			number, err := strconv.ParseInt(criterion.Value, 10, 64)
			if err != nil {
				return parsed, "criterion"
			}
			parsed.number = number
		}
	case "AllTextAttributes", "TextContent", "WholeWord", "FileName":
	default:
		return parsed, "criterion"
	}
	return parsed, ""
}

// ------------------------------------------------------------------------------
// Helper: whether text holds word as a whole word, case-insensitively (OMA NMS clause 6.8, WholeWord).
func hasWholeWord(text, word string) bool {
	text, word = strings.ToLower(text), strings.ToLower(word)
	if word == "" {
		return false
	}
	isWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	for start := 0; ; {
		index := strings.Index(text[start:], word)
		if index < 0 {
			return false
		}
		index += start
		end := index + len(word)
		before, _ := utf8.DecodeLastRuneInString(text[:index])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (index == 0 || !isWord(before)) && (end == len(text) || !isWord(after)) {
			return true
		}
		_, size := utf8.DecodeRuneInString(text[index:])
		start = index + size
	}
}

// ------------------------------------------------------------------------------
// OMA NMS clause 6.8: whether an object meets one criterion. The textual payload parts kept here are read for a
// WholeWord search.
func (svc *service) meets(object *storedObject, criterion parsedCriterion) bool {
	switch criterion.Type {
	case "Date":
		if criterion.legacyDate {
			for _, value := range attributeValues(object.Attributes, "Date") {
				if strings.HasPrefix(value, criterion.Value) {
					return true
				}
			}
			return false
		}
		// OMA NMS clause 6.8: from minDate inclusive, up to maxDate exclusive.
		at := internalDate(object)
		if at.IsZero() {
			return false
		}
		return (criterion.minDate.IsZero() || !at.Before(criterion.minDate)) &&
			(criterion.maxDate.IsZero() || at.Before(criterion.maxDate))
	case "Attribute":
		// OMA NMS clause 5.3.2.13: an exact match; the MCData IDs and identifiers stored are compared as such.
		for _, value := range attributeValues(object.Attributes, criterion.Name) {
			if value == criterion.Value {
				return true
			}
		}
		return false
	case "Flag", "PresentFlag", "NotPresentFlag":
		for _, flag := range object.Flags {
			if flag == criterion.flag {
				return criterion.present
			}
		}
		return !criterion.present
	case "CreatedObjects":
		return object.Created > criterion.number
	case "ModifiedSince":
		return object.ModSeq > criterion.number
	case "AllTextAttributes", "TextContent":
		needle := strings.ToLower(criterion.Value)
		for _, attribute := range object.Attributes {
			for _, value := range attribute.Value {
				if strings.Contains(strings.ToLower(value), needle) {
					return true
				}
			}
		}
		return false
	case "WholeWord":
		for _, attribute := range object.Attributes {
			for _, value := range attribute.Value {
				if hasWholeWord(value, criterion.Value) {
					return true
				}
			}
		}
		for _, part := range object.Parts {
			if part.File == "" || part.Size > maxSearchedPayload || !strings.HasPrefix(strings.ToLower(part.ContentType), "text/") {
				continue
			}
			if content, err := os.ReadFile(filepath.Join(svc.store.dir, "payload", part.File)); err == nil && hasWholeWord(string(content), criterion.Value) {
				return true
			}
		}
		return false
	case "FileName":
		// The content headers of the payload parts kept: Content-Disposition and Content-Type (a name parameter).
		needle := strings.ToLower(criterion.Value)
		for _, part := range object.Parts {
			if strings.Contains(strings.ToLower(part.Disposition), needle) || strings.Contains(strings.ToLower(part.ContentType), needle) {
				return true
			}
		}
		return false
	}
	return false
}

// ------------------------------------------------------------------------------
// OMA NMS clause 5.3.2.14 (LogicalOperatorEnum): whether an object meets the criteria: all of them (And, the default),
// any (Or), or not all (Not: NOT (c1 AND ... AND cN)).
func (svc *service) meetsAll(object *storedObject, criteria []parsedCriterion, operator string) bool {
	if len(criteria) == 0 {
		return true
	}
	if strings.EqualFold(operator, "Or") {
		for _, criterion := range criteria {
			if svc.meets(object, criterion) {
				return true
			}
		}
		return false
	}
	all := true
	for _, criterion := range criteria {
		all = all && svc.meets(object, criterion)
	}
	if strings.EqualFold(operator, "Not") {
		return !all
	}
	return all
}

// ------------------------------------------------------------------------------
// OMA NMS clause 5.3.2.15: order the objects by the sort criteria, the first the most significant; Date sorts by the
// internal date, Attribute by the first value of the named attribute (objects without it last). Ties keep creation
// order.
func sortObjects(objects []*storedObject, criteria []nmsSortCriterion) {
	sort.SliceStable(objects, func(first, second int) bool {
		for _, criterion := range criteria {
			var compare int
			switch criterion.Type {
			case "Date":
				compare = internalDate(objects[first]).Compare(internalDate(objects[second]))
			case "Attribute":
				one, other := attributeValues(objects[first].Attributes, criterion.Name), attributeValues(objects[second].Attributes, criterion.Name)
				switch {
				case len(one) == 0 && len(other) == 0:
				case len(one) == 0:
					return false
				case len(other) == 0:
					return true
				default:
					compare = strings.Compare(one[0], other[0])
				}
			}
			if compare == 0 {
				continue
			}
			if strings.EqualFold(criterion.Order, "Ascending") {
				return compare < 0
			}
			return compare > 0
		}
		return false
	})
}

// ------------------------------------------------------------------------------
// Helper: the start of a batch from a fromCursor value (OMA NMS clause 5.1.11): a creation cursor for a search in
// creation order, "s<n>" (the entries already returned) for a sorted one; false for a value not given by this store.
func parseCursor(value string, sorted bool) (int64, bool) {
	if value == "" {
		return 0, true
	}
	if sorted != strings.HasPrefix(value, "s") {
		return 0, false
	}
	number, err := strconv.ParseInt(strings.TrimPrefix(value, "s"), 10, 64)
	return number, err == nil && number >= 0
}

// ------------------------------------------------------------------------------
// TS 24.282 clause 21.2.2.2 (OMA NMS clause 6.8.5) and clause 21.2.17.2 (search-based synchronization): answer the
// objects of the box matching the SelectionCriteria, in creation order or by the sort criteria, paged by cursor; with
// a VanishedObjects criterion, the references of the objects deleted since a mod-seq instead.
func (svc *service) nmsSearchObjects(writer http.ResponseWriter, request *http.Request, box *storeBox) {
	var sel nmsSelection
	if !readJSON(writer, request, "selectionCriteria", &sel) {
		return
	}
	svc.store.mu.Lock()
	defer svc.store.mu.Unlock()
	scope := ""
	if sel.SearchScope != nil && sel.SearchScope.ResourceURL != "" {
		scope = lastSegment(sel.SearchScope.ResourceURL, "folders")
		if box.Folders[scope] == nil {
			nmsError(writer, http.StatusNotFound, "SVC0004", "No valid addresses provided in message part %1", "searchScope")
			return
		}
	}
	recursive := sel.NonRecursiveScope == nil || !*sel.NonRecursiveScope
	var criteria []parsedCriterion
	operator := "And"
	if sel.SearchCriteria != nil {
		if sel.SearchCriteria.Operator != "" {
			operator = sel.SearchCriteria.Operator
		}
		for _, criterion := range sel.SearchCriteria.Criterion {
			parsed, invalid := parseCriterion(criterion)
			if invalid != "" {
				nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", invalid)
				return
			}
			criteria = append(criteria, parsed)
		}
	}
	if !strings.EqualFold(operator, "And") && !strings.EqualFold(operator, "Or") && !strings.EqualFold(operator, "Not") {
		nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "operator")
		return
	}
	var sorting []nmsSortCriterion
	if sel.SortCriteria != nil {
		for _, criterion := range sel.SortCriteria.Criterion {
			if (criterion.Type != "Date" && criterion.Type != "Attribute") || (criterion.Type == "Attribute" && criterion.Name == "") ||
				(criterion.Order != "" && !strings.EqualFold(criterion.Order, "Ascending") && !strings.EqualFold(criterion.Order, "Descending")) {
				nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "sortCriteria")
				return
			}
			sorting = append(sorting, criterion)
		}
	}
	start, valid := parseCursor(sel.FromCursor, len(sorting) > 0)
	if !valid {
		nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "fromCursor")
		return
	}
	base := svc.boxURL(request, box)
	// VanishedObjects: the objects deleted after the given mod-seq (OMA NMS clause 5.1.5.2); it is neither negated nor
	// combined with another criterion (OMA NMS clause 6.8).
	for _, criterion := range criteria {
		if criterion.Type != "VanishedObjects" {
			continue
		}
		if len(criteria) > 1 || strings.EqualFold(operator, "Not") {
			nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "criterion")
			return
		}
		var refs []nmsReference
		var ids []string
		for id, seq := range box.Vanished {
			if seq > criterion.number {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			refs = append(refs, nmsReference{ResourceURL: base + "/objects/" + id})
		}
		writeJSON(writer, http.StatusOK, map[string]any{"objectReferenceList": map[string]any{"objectReference": refs,
			"lastModSeq": box.ModSeq}})
		return
	}
	var matched []*storedObject
	for _, object := range sortedObjects(box) {
		if inScope(box, object.Folder, scope, recursive) && svc.meetsAll(object, criteria, operator) {
			matched = append(matched, object)
		}
	}
	limit := sel.MaxEntries
	if limit <= 0 || limit > maxSearchEntries {
		limit = maxSearchEntries
	}
	list := map[string]any{"object": []nmsObject{}}
	var objects []nmsObject
	if len(sorting) > 0 {
		sortObjects(matched, sorting)
		for index := start; index < int64(len(matched)); index++ {
			if len(objects) == limit {
				list["cursor"] = "s" + strconv.FormatInt(index, 10)
				break
			}
			objects = append(objects, svc.objectView(request, box, matched[index]))
		}
	} else {
		for _, object := range matched {
			if object.Created <= start {
				continue
			}
			if len(objects) == limit {
				list["cursor"] = strconv.FormatInt(object.Created-1, 10)
				break
			}
			objects = append(objects, svc.objectView(request, box, object))
		}
	}
	if objects != nil {
		list["object"] = objects
	}
	for _, criterion := range criteria {
		if criterion.Type == "CreatedObjects" {
			list["creationCursor"] = strconv.FormatInt(box.Creation, 10) // TS 24.282 clause 21.2.17.2 step 1
		}
	}
	list["lastModSeq"] = box.ModSeq
	writeJSON(writer, http.StatusOK, map[string]any{"objectList": list})
}

// ---- the content of a folder (OMA NMS clause 6.14.3, TS 24.282 clause 21.2.18) ----

// ------------------------------------------------------------------------------
// OMA NMS Appendix J (Table 6): the folder attributes computed on request (attrFilter): the message objects of the
// folder, those without \Seen, its size, and the same over the subtree rooted at it. Sizes are those of the payload
// parts kept.
func folderCounts(box *storeBox, folder *storedFolder) map[string]int64 {
	counts := map[string]int64{}
	for _, object := range box.Objects {
		direct := object.Folder == folder.ID
		if !direct && !inScope(box, object.Folder, folder.ID, true) {
			continue
		}
		var size int64
		for _, part := range object.Parts {
			size += part.Size
		}
		unread := int64(1)
		for _, flag := range object.Flags {
			if flag == `\Seen` {
				unread = 0
			}
		}
		if direct {
			counts["MsgCount"]++
			counts["UnreadMsgCount"] += unread
			counts["Size"] += size
		}
		counts["SubtreeMsgCount"]++
		counts["SubtreeUnreadMsgCount"] += unread
		counts["SubtreeSize"] += size
	}
	return counts
}

// ------------------------------------------------------------------------------
// TS 24.282 clause 21.2.18.2 (OMA NMS clause 6.14.3): a folder with what the query asks for: its subfolders and/or
// objects (listFilter Subfolders, Objects or All; none without it), at most maxEntries of them from fromCursor with a
// cursor when more remain, its path (path=Yes) and the computed attributes named by attrFilter. The subfolders come
// before the objects, each in creation order.
func (svc *service) folderContent(writer http.ResponseWriter, request *http.Request, box *storeBox, folder *storedFolder) {
	query := request.URL.Query()
	listFilter := query.Get("listFilter")
	subfolders := strings.EqualFold(listFilter, "Subfolders") || strings.EqualFold(listFilter, "All")
	objects := strings.EqualFold(listFilter, "Objects") || strings.EqualFold(listFilter, "All")
	if listFilter != "" && !subfolders && !objects {
		nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "listFilter")
		return
	}
	limit := maxSearchEntries
	if value := query.Get("maxEntries"); value != "" && listFilter != "" {
		number, err := strconv.Atoi(value)
		if err != nil || number < 0 {
			nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "maxEntries")
			return
		}
		if number > 0 && number < limit {
			limit = number
		}
	}
	start, valid := parseCursor(query.Get("fromCursor"), false)
	if !valid {
		nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "fromCursor")
		return
	}
	computed := map[string]bool{"MsgCount": true, "UnreadMsgCount": true, "Size": true, "SubtreeMsgCount": true,
		"SubtreeUnreadMsgCount": true, "SubtreeSize": true}
	for _, name := range query["attrFilter"] {
		if !computed[name] {
			nmsError(writer, http.StatusBadRequest, "SVC0002", "Invalid input value for message part %1", "attrFilter")
			return
		}
	}
	view := svc.folderView(request, box, folder)
	if !strings.EqualFold(query.Get("path"), "Yes") {
		view.Path = ""
	}
	var attributes []nmsAttribute
	if view.Attributes != nil {
		attributes = append(attributes, view.Attributes.Attribute...)
	}
	if len(query["attrFilter"]) > 0 {
		counts := folderCounts(box, folder)
		for _, name := range query["attrFilter"] {
			if attributeValues(attributes, name) == nil {
				attributes = append(attributes, nmsAttribute{Name: name, Value: []string{strconv.FormatInt(counts[name], 10)}})
			}
		}
	}
	if len(attributes) > 0 {
		view.Attributes = &nmsAttributes{Attribute: attributes}
	}
	// The entries listed, subfolders then objects; the cursor counts the entries already returned.
	base := svc.boxURL(request, box)
	var entries []nmsReference
	var kinds []bool // true for a folder
	if subfolders {
		for _, child := range sortedFolders(box) {
			if child.Parent == folder.ID {
				entries = append(entries, nmsReference{ResourceURL: base + "/folders/" + child.ID, Path: folderPath(box, child.ID), Name: child.Name})
				kinds = append(kinds, true)
			}
		}
	}
	if objects {
		for _, object := range sortedObjects(box) {
			if object.Folder == folder.ID {
				entries = append(entries, nmsReference{ResourceURL: base + "/objects/" + object.ID})
				kinds = append(kinds, false)
			}
		}
	}
	if subfolders {
		view.SubFolders = &struct {
			FolderReference []nmsReference `json:"folderReference"`
		}{FolderReference: []nmsReference{}}
	}
	if objects {
		view.Objects = &struct {
			ObjectReference []nmsReference `json:"objectReference"`
		}{ObjectReference: []nmsReference{}}
	}
	answer := folderWithCursor{}
	listed := 0
	for index := start; index < int64(len(entries)); index++ {
		if listed == limit {
			answer.Cursor = strconv.FormatInt(index, 10)
			break
		}
		if kinds[index] {
			view.SubFolders.FolderReference = append(view.SubFolders.FolderReference, entries[index])
		} else {
			view.Objects.ObjectReference = append(view.Objects.ObjectReference, entries[index])
		}
		listed++
	}
	answer.nmsFolder = view
	writeJSON(writer, http.StatusOK, map[string]any{"folder": answer})
}

// The Folder of OMA NMS clause 5.3.2.3 with its cursor (a large folder listed in batches, clause 6.14.3.3).
type folderWithCursor struct {
	nmsFolder
	Cursor string `json:"cursor,omitempty"`
}
