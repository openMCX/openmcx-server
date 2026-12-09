//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

#pragma once
// Lab-only reactions of the MCData server, header only so that they are unit tested without the server.
//
// A conformant MCData server may refuse a priority request, an extension, an authorised user's release or an ad hoc
// rejoin, find an emergency alert unauthorised, answer RELEASE FAILED, hold a communication over a pre-established
// session, choose a session interval, build its MSRP SEND in another conformant form, push a new CSK, tell a group's
// members of an in-progress state, cancel an invitation, or report a stored file expired or deleted: each on a
// condition of its own (its policy, a user profile, its storage, the operator) that a conformance lab cannot bring
// about on cue. These commands of the control FIFO ("lab <verb> [arguments]") make it do so, for the TS 37.579-7 and
// suite test cases of the MCData client (conformance tests, BENCH_GAPS package C).
//
// They are off unless commanded, and only in a lab: the configuration must set mcdata.lab_hooks to true, otherwise
// every "lab" command is refused and nothing changes. A reaction verb arms one reaction, used by the next request it
// applies to and then gone (take); an action verb is done at once by the server (Parsed::Kind::action). Nothing on the
// conformant path reads them except through take(), so without a command the server behaves as without this file.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), TS 33.180 V19.4.0 (Rel-19), RFC 4028,
// RFC 4975.
#include <algorithm>
#include <cstdlib>
#include <deque>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {

class LabHooks {
public:
  struct Parsed {
    enum class Kind { armed, action, refused } kind = Kind::refused;
    std::string verb;
    std::vector<std::string> args;
    std::string reason; // why a command was refused
  };

  explicit LabHooks(bool enabled = false) : enabled_(enabled) {}

  bool enabled() const { return enabled_; }

  // Reactions, armed for the next request they apply to:
  //   refuse-priority [status] [emergency-ind=true|false]  the next emergency / imminent peril request, upgrade or
  //       cancellation (on demand, in a session or over a pre-established session) is refused (default 403), its
  //       MCData-Info naming the refused indication (TS 24.282 clause 6.3.7.2.7), or with <emergency-ind> as given;
  //       it also refuses the next ad hoc group emergency alert cancellation (TS 24.282 clause 16.2A.3.2 step 3,
  //       <adhoc-alert-ind> true: the alert goes on);
  //   refuse-alert        the emergency alert of the next emergency group request is unauthorised (6.3.7.1.10);
  //   refuse-extension    the next request for extension the server answers itself is rejected (13.2.4.4.4);
  //   refuse-release [status]  the next authorised user's release request is refused (13.2.5.2.4.1; default 403);
  //   refuse-adhoc [status] [warning...]  the next ad hoc group communication request, or re-INVITE modifying one
  //                       (24.4.5.1.1 3)), is refused (24.2.x; 403);
  //   release-failed      the next FD HTTP TERMINATION request is answered RELEASE FAILED (10.2.4.4.2 step 17b);
  //   pre-hold            the communication of the next REFER over a pre-established session stays being
  //                       established: no "establish-success" / "establish-fail" re-INVITE (9.2.5.1.1);
  //   pre-fail [status]   the communication of the next REFER over a pre-established session fails as on an error
  //                       response of the controlling function (default 480): the re-INVITE "establish-fail"
  //                       (9.2.5.1.2 2)b));
  //   group-cancel        the next out-of-dialog cancellation of a group's in-progress emergency state (TS 24.282
  //                       clause 6.2.7.5, for which TS 24.282 gives the server no procedure) is acted on and receipted;
  //   tdc3 <seconds>      the next release process over the media plane runs TDC3 for that long (13.2.4.4.1);
  //   session-expires <seconds>  the next INVITE to a client carries Session-Expires <seconds> (RFC 4028, >= 90);
  //   invite-hold <MCData ID>  the user's next media plane INVITE is held with a 180 (Ringing);
  //   msrp-active <MCData ID>  the user's next media plane INVITE is answered "a=setup:active", this server connecting
  //       (with TLS for an msrps offer) to the client (TS 24.582 clauses 6.1.1.2.1 2)b), 6.1.2.2.1 2)b), 7.1.2.1 2)b));
  //   msrp-active-pre <MCData ID>  the same for the user's next pre-established session (TS 24.582 clause 12): this
  //       server connects to the client's session MSRP URI for each communication over the session;
  //   msrp-send <MCData ID> <success-report|payload-first|quoted-boundary>...  the next SDS SEND to that user over
  //       the media plane asks for a success report (RFC 4975 7.1.2), puts the DATA PAYLOAD body first, quotes the
  //       multipart boundary (TS 24.582 clause 6.4.1).
  // Actions, done at once:
  //   release-bye <leg dialog|communication key> [reason...]  the communication is released by BYE, with the Reason
  //       given or none (13.2.3.2.4);
  //   group-state <group> <originator> <emergency|imminent|none> [alert] [quiet]  the group's in-progress state is set
  //       as if the originator's communication had set or cancelled it, and the affiliated members are told
  //       (6.3.7.1.2), or (quiet) only the controlling function knows it;
  //   cancel-leg <MCData ID>  the server's unanswered invitation of that user is cancelled (CANCEL);
  //   file-unavailable <message ID|latest> <expired|deleted>  the stored file is gone: FD NETWORK NOTIFICATION (12.4.4);
  //   csk-download <MCData ID>  a new CSK to that user (TS 24.282 clause 7.2.5, TS 33.180 clause 5.8);
  //   disarm              every armed reaction is dropped.
  Parsed command(std::string_view text) {
    Parsed parsed;
    std::istringstream words{std::string(text)};
    words >> parsed.verb;
    for (std::string word; words >> word;) parsed.args.push_back(word);
    const auto refuse = [&](std::string reason) {
      parsed.kind = Parsed::Kind::refused;
      parsed.reason = std::move(reason);
      return parsed;
    };
    if (!enabled_) return refuse("lab hooks are off (mcdata.lab_hooks)");
    const auto &args = parsed.args;
    const auto status_ok = [&](std::size_t at) { return args.size() <= at || error_status(args[at]) != 0; };
    if (parsed.verb == "refuse-priority") {
      if (!status_ok(0)) return refuse("status must be 400-699");
      if (args.size() > 1 && args[1] != "emergency-ind=true" && args[1] != "emergency-ind=false")
        return refuse("emergency-ind=true|false");
    } else if (parsed.verb == "refuse-release" || parsed.verb == "refuse-adhoc" || parsed.verb == "pre-fail") {
      if (!status_ok(0)) return refuse("status must be 400-699");
    } else if (parsed.verb == "tdc3") {
      if (args.size() != 1 || seconds(args[0]) == 0) return refuse("tdc3 <seconds>");
    } else if (parsed.verb == "session-expires") {
      if (args.size() != 1 || seconds(args[0]) < 90) return refuse("seconds must be 90 or more (RFC 4028 Min-SE)");
    } else if (parsed.verb == "msrp-send") {
      if (args.size() < 2) return refuse("msrp-send <MCData ID> <success-report|payload-first|quoted-boundary>...");
      for (std::size_t at = 1; at < args.size(); ++at)
        if (args[at] != "success-report" && args[at] != "payload-first" && args[at] != "quoted-boundary")
          return refuse("unknown SEND form " + args[at]);
    } else if (parsed.verb == "refuse-alert" || parsed.verb == "refuse-extension" || parsed.verb == "release-failed" ||
               parsed.verb == "pre-hold" || parsed.verb == "group-cancel") {
      if (!args.empty()) return refuse(parsed.verb + " takes no argument");
    } else if (parsed.verb == "invite-hold" || parsed.verb == "msrp-active" || parsed.verb == "msrp-active-pre") {
      // invite-hold <MCData ID>: the user's next media plane INVITE is held with a 180 (Ringing), never answered, until
      // the client cancels it (TS 24.282 clause 24.2.3.1.1 1): an ad hoc group session still being established).
      // msrp-active <MCData ID>: the user's next media plane INVITE is answered "a=setup:active" and this server
      // connects to the client's MSRP URI and binds the connection (TS 24.582 clauses 6.1.1.2.1 2)b), 6.1.2.2.1 2)b),
      // 7.1.2.1 2)b): the client as the passive endpoint, RFC 6135), over TLS when the client's offer is msrps.
      // msrp-active-pre <MCData ID>: the user's next pre-established session INVITE (TS 24.282 clause 18.3.2.2) is
      // answered "a=setup:active", and this server connects to the client's MSRP URI of the session for each MCData
      // communication over it, that communication's data on the connection (TS 24.582 clauses 12.2 and 6.2).
      if (args.size() != 1) return refuse(parsed.verb + " <MCData ID>");
    } else if (parsed.verb == "release-bye") {
      if (args.empty()) return refuse("release-bye <leg dialog|communication key> [reason...]");
      parsed.kind = Parsed::Kind::action;
      return parsed;
    } else if (parsed.verb == "group-state") {
      if (args.size() < 3 || (args[2] != "emergency" && args[2] != "imminent" && args[2] != "none"))
        return refuse("group-state <group> <originator> <emergency|imminent|none> [alert] [quiet]");
      for (std::size_t at = 3; at < args.size(); ++at)
        if (args[at] != "alert" && args[at] != "quiet") return refuse("unknown group-state option " + args[at]);
      parsed.kind = Parsed::Kind::action;
      return parsed;
    } else if (parsed.verb == "cancel-leg" || parsed.verb == "csk-download") {
      if (args.size() != 1) return refuse(parsed.verb + " <MCData ID>");
      parsed.kind = Parsed::Kind::action;
      return parsed;
    } else if (parsed.verb == "file-unavailable") {
      if (args.size() != 2 || (args[1] != "expired" && args[1] != "deleted"))
        return refuse("file-unavailable <message ID|latest> <expired|deleted>");
      parsed.kind = Parsed::Kind::action;
      return parsed;
    } else if (parsed.verb == "disarm") {
      armed_.clear();
      parsed.kind = Parsed::Kind::action;
      return parsed;
    } else {
      return refuse("unknown lab command " + parsed.verb);
    }
    parsed.kind = Parsed::Kind::armed;
    armed_.push_back(parsed);
    return parsed;
  }

  // The arguments of the oldest armed reaction of this verb, which is used up; with a subject, only a reaction whose
  // first argument names it (msrp-send <MCData ID>). None: nothing armed, the server behaves as it would anyway.
  std::optional<std::vector<std::string>> take(std::string_view verb, std::string_view subject = {}) {
    const auto found = std::find_if(armed_.begin(), armed_.end(), [&](const Parsed &arm) {
      return arm.verb == verb && (subject.empty() || (!arm.args.empty() && arm.args.front() == subject));
    });
    if (found == armed_.end()) return std::nullopt;
    auto args = found->args;
    armed_.erase(found);
    return args;
  }

  bool armed(std::string_view verb) const {
    return std::any_of(armed_.begin(), armed_.end(), [&](const Parsed &arm) { return arm.verb == verb; });
  }

  std::size_t armed_count() const { return armed_.size(); }

  // The SIP status of a refusal: the first argument if it is a 4xx-6xx status, else the fallback.
  static unsigned status_of(const std::vector<std::string> &args, unsigned fallback = 403) {
    return !args.empty() && error_status(args.front()) ? error_status(args.front()) : fallback;
  }

  // The arguments from `from` on, joined by spaces (a reason or warning text).
  static std::string rest_of(const std::vector<std::string> &args, std::size_t from) {
    std::string text;
    for (std::size_t at = from; at < args.size(); ++at) text += (text.empty() ? "" : " ") + args[at];
    return text;
  }

  static bool has(const std::vector<std::string> &args, std::string_view word) {
    return std::find(args.begin(), args.end(), word) != args.end();
  }

  static unsigned seconds(const std::string &word) {
    if (word.empty() || word.size() > 6 || !std::all_of(word.begin(), word.end(), ::isdigit)) return 0;
    return static_cast<unsigned>(std::strtoul(word.c_str(), nullptr, 10));
  }

private:
  static unsigned error_status(const std::string &word) {
    const auto value = seconds(word);
    return value >= 400 && value <= 699 && word.size() == 3 ? value : 0;
  }

  bool enabled_ = false;
  std::deque<Parsed> armed_;
};

} // namespace mcx
