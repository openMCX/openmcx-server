//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The lab-only reactions of the MCData server (src/mcdata/lab_hooks.hpp): off unless the configuration enables them,
// refused when malformed, a reaction used by one request only (and only by a request of the user it names), the
// actions handed to the server, and the refusal status and texts.
//
// Specifications: TS 24.282 V19.7.0 (Rel-19), TS 24.582 V19.0.0 (Rel-19), RFC 4028, RFC 4975.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "lab_hooks.hpp"

#include <cassert>
#include <iostream>
using namespace mcx;
using Kind = LabHooks::Parsed::Kind;

//------------------------------------------------------------------------------
// Without mcdata.lab_hooks every lab command is refused and nothing is armed: the conformant path is untouched.
static void OffUnlessEnabled() {
  LabHooks off;
  assert(!off.enabled());
  for (const char *text : {"refuse-priority 403", "release-bye abc", "group-state g u emergency", "disarm"})
    assert(off.command(text).kind == Kind::refused);
  assert(off.armed_count() == 0);
  assert(!off.take("refuse-priority"));
}

//------------------------------------------------------------------------------
// A reaction is armed once and used by one request: the next take() finds nothing, and the server behaves as without
// the command (TS 24.282 clause 6.3.7.2.7: a refusal of one priority request only).
static void ReactionUsedOnce() {
  LabHooks hooks(true);
  const auto parsed = hooks.command("refuse-priority 403 emergency-ind=true");
  assert(parsed.kind == Kind::armed);
  assert(hooks.armed("refuse-priority"));
  const auto args = hooks.take("refuse-priority");
  assert(args && args->size() == 2 && (*args)[1] == "emergency-ind=true");
  assert(LabHooks::status_of(*args) == 403);
  assert(!hooks.take("refuse-priority"));
  assert(hooks.command("refuse-extension").kind == Kind::armed);
  assert(hooks.command("refuse-extension").kind == Kind::armed);
  assert(hooks.take("refuse-extension") && hooks.take("refuse-extension") && !hooks.take("refuse-extension"));
  assert(hooks.command("refuse-release").kind == Kind::armed);
  assert(LabHooks::status_of(*hooks.take("refuse-release")) == 403);
}

//------------------------------------------------------------------------------
// TS 24.582 clause 6.4.1 / RFC 4975 7.1.2: a SEND form is armed for the user it names only.
static void SubjectFiltered() {
  LabHooks hooks(true);
  assert(hooks.command("msrp-send sip:alice@mcx.test success-report payload-first").kind == Kind::armed);
  assert(!hooks.take("msrp-send", "sip:bob@mcx.test"));
  const auto args = hooks.take("msrp-send", "sip:alice@mcx.test");
  assert(args && LabHooks::has(*args, "success-report") && LabHooks::has(*args, "payload-first") &&
         !LabHooks::has(*args, "quoted-boundary"));
  assert(!hooks.take("msrp-send", "sip:alice@mcx.test"));
}

//------------------------------------------------------------------------------
// Malformed commands are refused and arm nothing: RFC 4028 section 5 (Min-SE 90), a refusal status that is not an
// error status, unknown verbs and forms, arguments to a verb that takes none.
static void MalformedRefused() {
  LabHooks hooks(true);
  for (const char *text : {"session-expires 30", "session-expires", "session-expires x90", "refuse-priority 200",
                           "refuse-priority 403 emergency-ind=maybe", "refuse-release 99", "refuse-adhoc 1000", "pre-fail 200",
                           "msrp-send sip:alice@mcx.test", "msrp-send sip:alice@mcx.test chunked", "pre-hold now",
                           "group-state g u", "group-state g u panic", "group-state g u emergency loud", "cancel-leg",
                           "file-unavailable latest gone", "release-bye", "csk-download a b", "reboot"})
    assert(hooks.command(text).kind == Kind::refused);
  assert(hooks.armed_count() == 0);
  assert(hooks.command("tdc3 0").kind == Kind::refused && hooks.command("tdc3").kind == Kind::refused);
  assert(hooks.command("tdc3 5").kind == Kind::armed);
  assert(LabHooks::seconds((*hooks.take("tdc3"))[0]) == 5);
  assert(hooks.command("session-expires 90").kind == Kind::armed);
  assert(LabHooks::seconds((*hooks.take("session-expires"))[0]) == 90);
  // pre-fail [status]: the "establish-fail" of the next communication over a pre-established session (480 by default)
  assert(hooks.command("pre-fail").kind == Kind::armed && hooks.command("pre-fail 486").kind == Kind::armed);
  assert(LabHooks::status_of(*hooks.take("pre-fail"), 480) == 480);
  assert(LabHooks::status_of(*hooks.take("pre-fail"), 480) == 486);
}

//------------------------------------------------------------------------------
// Actions are handed to the server at once and arm nothing; disarm drops every armed reaction.
static void ActionsAndDisarm() {
  LabHooks hooks(true);
  auto parsed = hooks.command("release-bye abc the ad hoc group communication is over");
  assert(parsed.kind == Kind::action && parsed.args.front() == "abc");
  assert(LabHooks::rest_of(parsed.args, 1) == "the ad hoc group communication is over");
  assert(LabHooks::rest_of(hooks.command("release-bye abc").args, 1).empty());
  parsed = hooks.command("group-state sip:operations@mcx.test sip:bob@mcx.test emergency alert quiet");
  assert(parsed.kind == Kind::action && LabHooks::has(parsed.args, "alert") && LabHooks::has(parsed.args, "quiet"));
  assert(hooks.command("file-unavailable latest deleted").kind == Kind::action);
  assert(hooks.command("cancel-leg sip:alice@mcx.test").kind == Kind::action);
  assert(hooks.command("csk-download sip:alice@mcx.test").kind == Kind::action);
  assert(hooks.armed_count() == 0);
  assert(hooks.command("refuse-adhoc 403 188 user is not allowed").kind == Kind::armed);
  // invite-hold / msrp-active <MCData ID>: one user's next media plane INVITE (step 6 package N5b)
  // msrp-active-pre <MCData ID>: one user's next pre-established session INVITE (TS 24.582 clause 12)
  for (const char *verb : {"invite-hold", "msrp-active", "msrp-active-pre"}) {
    assert(hooks.command(verb).kind == Kind::refused);
    assert(hooks.command(std::string(verb) + " sip:a@x sip:b@x").kind == Kind::refused);
    assert(hooks.command(std::string(verb) + " sip:alice@mcx.test").kind == Kind::armed);
    assert(!hooks.take(verb, "sip:bob@mcx.test"));
    assert(hooks.take(verb, "sip:alice@mcx.test"));
    assert(!hooks.take(verb, "sip:alice@mcx.test"));
  }
  // the pre-established form is a reaction of its own: arming it leaves the on-demand one unarmed, and the other way
  assert(hooks.command("msrp-active-pre sip:alice@mcx.test").kind == Kind::armed);
  assert(!hooks.take("msrp-active", "sip:alice@mcx.test"));
  assert(hooks.take("msrp-active-pre", "sip:alice@mcx.test"));
  assert(hooks.command("msrp-active sip:alice@mcx.test").kind == Kind::armed);
  assert(!hooks.take("msrp-active-pre", "sip:alice@mcx.test"));
  assert(hooks.take("msrp-active", "sip:alice@mcx.test"));
  assert(hooks.command("pre-hold").kind == Kind::armed);
  assert(hooks.command("disarm").kind == Kind::action);
  assert(hooks.armed_count() == 0 && !hooks.take("pre-hold"));
}

int main() {
  OffUnlessEnabled();
  ReactionUsedOnce();
  SubjectFiltered();
  MalformedRefused();
  ActionsAndDisarm();
  std::cout << "lab hooks: all tests passed\n";
  return 0;
}
