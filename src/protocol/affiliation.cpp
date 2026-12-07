//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Affiliation documents (application/pidf+xml with the MC service affiliation extension) and the PoC settings document.
//
// Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.282 V19.7.0 (Rel-19), TS 24.281 V19.6.0 (Rel-19), RFC 3863,
// RFC 3856, OMA PoC settings (application/poc-settings+xml).

#include "protocol_internal.hpp"

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (TS 24.282 clause 8.4.1, TS 24.281 clause 8.3.1): writes the affiliation PIDF of one
// client, as a request (TS 24.379 clause 9.2.1.2) or, with notification set, with the "status" of each group as
// in a notification (TS 24.379 clause 9.2.2.2.5).
std::string affiliation_xml(const Affiliation &affiliation, bool notification) {
  const char *ns = affiliation_namespace(affiliation.mcdata, affiliation.mcvideo);
  std::string out = "<?xml version=\"1.0\"?><presence xmlns=\"" + std::string(pidf_ns) + "\" xmlns:mc=\"" + ns +
                    "\" entity=\"" + xml_escape(affiliation.user_id) + "\"><tuple id=\"" +
                    xml_escape(affiliation.client_id) + "\"><status>";
  for (std::size_t index = 0; index < affiliation.groups.size(); ++index) {
    out += "<mc:affiliation group=\"" + xml_escape(affiliation.groups[index]) + "\"";
    if (notification)
      out += " status=\"" +
             xml_escape(index < affiliation.statuses.size() ? affiliation.statuses[index] : "affiliated") + "\"";
    out += "/>";
  }
  out += "</status></tuple>";
  if (!affiliation.publication_id.empty()) out += "<mc:p-id>" + xml_escape(affiliation.publication_id) + "</mc:p-id>";
  out += "</presence>";
  bounded(out);
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (TS 24.282 clause 8.4.1, TS 24.281 clause 8.3.1): reads an affiliation PIDF (a request
// of TS 24.379 clause 9.2.2.2.3 or a notification): the client, its groups with their status and the service by
// namespace. A request has the one <tuple> of its client. A notification has one <tuple> "per each MCPTT client" of
// the user (clause 9.3.1.2), so with `client` set the tuple of that client is read, and none means no group.
Affiliation parse_affiliation(std::string_view xml, std::string_view client) {
  auto doc = document(xml);
  auto root = xmlDocGetRootElement(doc.get());
  if (!is(root, "presence", pidf_ns)) invalid("wrong PIDF namespace");
  Affiliation affiliation;
  affiliation.user_id = attr(root, "entity");
  std::vector<xmlNode *> tuples;
  for (auto child = root->children; child; child = child->next)
    if (is(child, "tuple", pidf_ns)) tuples.push_back(child);
  if (client.empty() && tuples.size() != 1) invalid("an affiliation request has one tuple");

  // TS 24.282 clause 8.4.1 and TS 24.281 clause 8.3.1: MCData and MCVideo use the same
  // structure in their own namespaces.
  bool mcptt = false;
  xmlNode *tuple = client.empty() ? tuples.front() : nullptr;
  for (auto *each : tuples) {
    auto status = unique_child(each, "status", pidf_ns);
    for (auto node = status->children; node; node = node->next) {
      if (is(node, "affiliation", affiliation_ns)) mcptt = true;
      if (is(node, "affiliation", mcdata_affiliation_ns)) affiliation.mcdata = true;
      if (is(node, "affiliation", mcvideo_affiliation_ns)) affiliation.mcvideo = true;
    }
    if (!client.empty() && attr(each, "id") == client) {
      if (tuple) invalid("duplicate tuple of the client");
      tuple = each;
    }
  }
  if (int(mcptt) + int(affiliation.mcdata) + int(affiliation.mcvideo) > 1) invalid("mixed MC service affiliation");

  // A PIDF with no affiliation (a de-affiliation from every group, or a peer
  // registration without groups) names its service by the namespace of its p-id.
  if (!mcptt && !affiliation.mcdata && !affiliation.mcvideo) {
    const bool data = unique_child(root, "p-id", mcdata_affiliation_ns, false) != nullptr;
    const bool video = unique_child(root, "p-id", mcvideo_affiliation_ns, false) != nullptr;
    if (data && video) invalid("mixed MC service affiliation");
    affiliation.mcdata = data;
    affiliation.mcvideo = video;
  }
  const char *ns = affiliation_namespace(affiliation.mcdata, affiliation.mcvideo);
  auto id = unique_child(root, "p-id", ns, false);
  if (id) affiliation.publication_id = text(id);
  affiliation.client_id = tuple ? attr(tuple, "id") : std::string(client);
  std::set<std::string> seen;
  if (tuple)
    for (auto node = unique_child(tuple, "status", pidf_ns)->children; node; node = node->next)
      if (is(node, "affiliation", ns)) {
        auto group = attr(node, "group");
        if (group.empty() || !seen.insert(group).second) invalid("invalid affiliation groups");
        affiliation.groups.push_back(group);
        affiliation.statuses.push_back(attr(node, "status"));
      }
  if (affiliation.user_id.empty() || affiliation.client_id.empty()) invalid("missing PIDF identity");

  return affiliation;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.2.2.2.6 step 10 with clause 9.3.1.2 (per-group affiliation information, TS 24.281 clauses
// 8.2.2.2.6 and 8.3.1.2 and TS 24.282 clauses 8.3.2.6 step 10 and 8.4.1 likewise): items 1 and 2 the <presence> with the group in "entity", items 3 and 5 one <tuple>
// with the user in "id", items 6 to 8 one <affiliation> per client with its "client", item 4 the <p-id>; no
// "expires" (clause 9.2.2.2.6 step 10). RFC 3863 section 4.1.2: the <tuple> comes before the extension.
std::string group_affiliation_xml(const GroupAffiliation &affiliation) {
  if (affiliation.mcdata && affiliation.mcvideo) throw std::invalid_argument("mixed MC service affiliation");
  const char *ns = affiliation_namespace(affiliation.mcdata, affiliation.mcvideo);
  std::string out = "<?xml version=\"1.0\"?><presence xmlns=\"" + std::string(pidf_ns) + "\" xmlns:mc=\"" + ns +
                    "\" entity=\"" + xml_escape(affiliation.group_id) + "\"><tuple id=\"" +
                    xml_escape(affiliation.user_id) + "\"><status>";
  for (const auto &client : affiliation.clients) out += "<mc:affiliation client=\"" + xml_escape(client) + "\"/>";
  out += "</status></tuple>";
  if (!affiliation.publication_id.empty()) out += "<mc:p-id>" + xml_escape(affiliation.publication_id) + "</mc:p-id>";
  out += "</presence>";
  bounded(out);
  return out;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 9.3.1.2 (per-group affiliation information; TS 24.281 clause 8.3.1.2, TS 24.282 clause 8.4.1):
// reads the document of
// clause 9.2.2.2.6 as clause 9.2.2.3.3 does: the "entity" (step 7), the one <tuple> and its "id" (step 8), the "client"
// of each <affiliation> (step 11 c) i)) and the <p-id> (step 12). The service is named by the namespace of the
// <affiliation> elements, or of the <p-id> when there is none (a de-affiliation).
GroupAffiliation parse_group_affiliation(std::string_view xml) {
  auto doc = document(xml);
  auto root = xmlDocGetRootElement(doc.get());
  if (!is(root, "presence", pidf_ns)) invalid("wrong PIDF namespace");
  GroupAffiliation affiliation;
  affiliation.group_id = attr(root, "entity");
  auto tuple = unique_child(root, "tuple", pidf_ns);
  affiliation.user_id = attr(tuple, "id");
  if (affiliation.group_id.empty() || affiliation.user_id.empty()) invalid("missing PIDF identity");
  bool mcptt = false;
  for (auto node = unique_child(tuple, "status", pidf_ns)->children; node; node = node->next) {
    const bool video = is(node, "affiliation", mcvideo_affiliation_ns);
    const bool data = is(node, "affiliation", mcdata_affiliation_ns);
    if (!video && !data && !is(node, "affiliation", affiliation_ns)) continue;
    (video ? affiliation.mcvideo : data ? affiliation.mcdata : mcptt) = true;
    const auto client = attr(node, "client");
    if (client.empty()) invalid("an affiliation without a client is no per-group affiliation");
    if (std::find(affiliation.clients.begin(), affiliation.clients.end(), client) != affiliation.clients.end())
      invalid("duplicate affiliation client");
    affiliation.clients.push_back(client);
  }
  if (int(mcptt) + int(affiliation.mcvideo) + int(affiliation.mcdata) > 1) invalid("mixed MC service affiliation");
  // A de-affiliation (no <affiliation>) names its service by the namespace of its p-id.
  if (!mcptt && !affiliation.mcvideo && !affiliation.mcdata) {
    affiliation.mcvideo = unique_child(root, "p-id", mcvideo_affiliation_ns, false) != nullptr;
    affiliation.mcdata = unique_child(root, "p-id", mcdata_affiliation_ns, false) != nullptr;
    if (affiliation.mcvideo && affiliation.mcdata) invalid("mixed MC service affiliation");
  }
  if (auto id = unique_child(root, "p-id", affiliation_namespace(affiliation.mcdata, affiliation.mcvideo), false))
    affiliation.publication_id = text(id);
  return affiliation;
}

//------------------------------------------------------------------------------
// TS 24.379 clause 7.2.3 with clause 7.4.1.2.2: writes the application/poc-settings+xml of a client: automatic
// answer mode, the selected user profile index and multiplex support "false" (the default of the overload below).
std::string poc_settings_xml(std::string_view client_id, unsigned profile_index) {
  return poc_settings_xml(client_id, profile_index, false);
}

//------------------------------------------------------------------------------
// TS 24.281 clauses 7.2.2 6) and 7.2.3 4) with clause 7.4.1.2.2: a) the current answer mode (RFC 4354 <answer-mode>
// "automatic" or "manual"), b) the selected user profile index, c) <multiplex-support>: whether the client supports
// multiplexing (TS 24.379 clause 6.2.10, clause 7.2.2 6) c)), as it offers "mc_floor_ssrc" (TS 24.380 clause 14.2.7).
std::string poc_settings_xml(std::string_view client_id, unsigned profile_index, bool manual_answer,
                             bool multiplex_support) {
  if (client_id.empty()) throw std::invalid_argument("PoC client identity required");
  return "<?xml version=\"1.0\"?><poc-settings "
         "xmlns=\"urn:oma:params:xml:ns:poc:poc-settings\" "
         "xmlns:mc=\"urn:3gpp:mcsSettings:1.0\"><entity id=\"" +
         xml_escape(client_id) + "\"><am-settings><answer-mode>" + (manual_answer ? "manual" : "automatic") +
         "</answer-mode></"
         "am-settings><mc:selected-user-profile-index><mc:user-profile-index>" +
         std::to_string(profile_index) +
         "</mc:user-profile-index></"
         "mc:selected-user-profile-index><mc:multiplex-support>" +
         (multiplex_support ? "true" : "false") + "</mc:multiplex-support></entity></poc-settings>";
}

//------------------------------------------------------------------------------
// RFC 4354 section 5.1 with TS 24.379 clause 7.4.1.2.2 (table 7.4.1.2.2-2: <selected-user-profile-index> and
// <multiplex-support> in the mcsSettings namespace) and clause 7.3.6.2 step 1: a) <am-settings> with the client's
// current <answer-mode>, b) <selected-user-profile-index> with the active user profile; every element of an entity
// is optional (RFC 4354 section 5.1), so a client whose settings are not known is an <entity> with its "id" only.
std::string poc_settings_xml(const std::vector<PocSettingsEntity> &entities) {
  std::string out = "<?xml version=\"1.0\"?><poc-settings xmlns=\"urn:oma:params:xml:ns:poc:poc-settings\" "
                    "xmlns:mc=\"urn:3gpp:mcsSettings:1.0\">";
  for (const auto &entity : entities) {
    if (entity.id.empty()) throw std::invalid_argument("PoC client identity required");
    if (!entity.answer_mode.empty() && entity.answer_mode != "automatic" && entity.answer_mode != "manual")
      throw std::invalid_argument("answer mode neither automatic nor manual");
    out += "<entity id=\"" + xml_escape(entity.id) + "\">";
    if (!entity.answer_mode.empty())
      out += "<am-settings><answer-mode>" + entity.answer_mode + "</answer-mode></am-settings>";
    if (entity.profile_index)
      out += "<mc:selected-user-profile-index><mc:user-profile-index>" + std::to_string(*entity.profile_index) +
             "</mc:user-profile-index></mc:selected-user-profile-index>";
    if (entity.multiplex_support)
      out += std::string("<mc:multiplex-support>") + (*entity.multiplex_support ? "true" : "false") +
             "</mc:multiplex-support>";
    out += "</entity>";
  }
  out += "</poc-settings>";
  bounded(out);
  return out;
}

//------------------------------------------------------------------------------
// RFC 4354 with TS 24.281 clause 7.4.1.2.2: reads a poc-settings document: the <poc-settings> root and its <entity>
// elements (RFC 4354 namespace). <selected-user-profile-index> and <multiplex-support> are in the mcsSettings
// namespace (table 7.4.1.2.2-2); the example of table 7.4.1.2.2-3 writes them unprefixed, so they are read in either.
std::vector<PocSettingsEntity> parse_poc_settings(std::string_view xml) {
  constexpr const char *poc_ns = "urn:oma:params:xml:ns:poc:poc-settings";
  constexpr const char *mcs_ns = "urn:3gpp:mcsSettings:1.0";
  bounded(xml);
  auto doc = document(xml);
  auto root = xmlDocGetRootElement(doc.get());
  if (!is(root, "poc-settings", poc_ns)) invalid("not a poc-settings document");
  const auto either = [&](xmlNode *node, const char *name) { return is(node, name, mcs_ns) || is(node, name, poc_ns); };
  std::vector<PocSettingsEntity> out;
  for (auto entity = root->children; entity; entity = entity->next) {
    if (!is(entity, "entity", poc_ns)) continue;
    PocSettingsEntity settings;
    settings.id = attr(entity, "id");
    if (settings.id.empty()) invalid("poc-settings entity without id");
    for (auto node = entity->children; node; node = node->next) {
      if (is(node, "am-settings", poc_ns)) {
        if (auto mode = unique_child(node, "answer-mode", poc_ns, false)) settings.answer_mode = trim(text(mode));
      } else if (either(node, "selected-user-profile-index")) {
        for (auto index = node->children; index; index = index->next)
          if (either(index, "user-profile-index")) settings.profile_index = number(trim(text(index)), 0xffffffffu);
      } else if (either(node, "multiplex-support")) {
        const auto value = trim(text(node));
        if (value != "true" && value != "false" && value != "1" && value != "0") invalid("invalid multiplex-support");
        settings.multiplex_support = value == "true" || value == "1";
      }
    }
    out.push_back(std::move(settings));
  }
  return out;
}

} // namespace mcx
