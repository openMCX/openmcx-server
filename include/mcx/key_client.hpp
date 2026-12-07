//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Key management client: provisioning from the Home KMS over HTTPS, and the CSK, PCK and GMK MIKEY-SAKKE exchanges.
//
// Specifications: TS 33.180 V19.4.0 (Rel-19), TS 24.379 V19.7.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
#pragma once
#include "mcx/http.hpp"
#include "mcx/keying.hpp"

#include <functional>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace mcx {
//------------------------------------------------------------------------------
// TS 33.180 clause 5.3.3 and annex D: the key management client, with verified direct-HTTPS provisioning. All
// failures throw; no clear fallback. HttpClient must outlive this object. Public operations are serialized
// internally.
class KeyClient {
public:
  // account_uri is the identity the access token was issued to (the MCPTT ID) when user_uri is another of the user's
  // MC service IDs, such as the MCData ID. security.migration_kms (optional) lists the Migration KMSs (TS 33.180
  // clause 5.3.1.3) that also provision this identity, each a KMS URI or {kms_uri, kms_id}: they are provisioned with
  // the Home KMS (a failure is reported to the warning handler, not thrown), and a CSK or PCK whose IDRkmsr names one
  // is opened with its key material (clause 5.2.8.2.2 2)).
  KeyClient(const HttpClient &http, const nlohmann::json &security, std::string user_uri, std::string account_uri = {});
  ~KeyClient();
  KeyClient(const KeyClient &) = delete;
  KeyClient &operator=(const KeyClient &) = delete;
  // Where the warnings about accepted but unusual received keys go (e.g. a MIKEY RAND shorter than RFC 3830 section
  // 6.11 recommends); none are reported without a handler.
  void set_warning_handler(std::function<void(std::string_view)> handler);
  // TS 33.180 annex F.2.1.1 (the UID form is not stated, spec defect): whether provision() also accepts a key set for
  // the UID's 32 octets (the ETSI test suite's reading), tried before the base64 text; the form found serves every
  // ECCSI and SAKKE operation under that KMS. Off by default (the MC servers, the GMS); the Linux client turns it on.
  void set_uid_form_detection(bool enabled);
  // The UID form the provisioned identity keys are for ("text" or "raw").
  std::string_view uid_form() const;
  // TS 33.180 clause 5.3.3: provisions the identity keys with the user's access token.
  void provision(const std::string &token);
  // TS 33.180 clauses 5.3.2 and 5.3.3: provisions the identity keys of an MC server or the GMS, as a confidential
  // OAuth client of the IdMS (issuer) with its own access token from the client credentials grant (RFC 6749 section
  // 4.4), renewed before it expires; scope is its key management scope.
  void provision_client(const std::string &issuer, const std::string &client_id, const std::string &secret,
                        const std::string &scope);
  // The KMS URI whose key material serves an identity: this user's KMS.
  std::string kms_uri_of(std::string_view identity) const;
  // TS 33.180 clause 5.2.7.3: whether this client holds the certificate of a KMS (its own or an External KMS's).
  bool knows_kms(std::string_view kms_uri) const;
  // TS 33.180 clause 5.2.8.2.5: the KMS URIs whose certificates this client holds: the Home KMS first, then the
  // provisioned Migration KMSs, then the External KMSs of the Home KMS's KmsCertCache (annex D.2.5).
  std::vector<std::string> known_kms() const;
  // TS 33.180 clause 5.4 and annex E.4: creates a CSK and the MIKEY-SAKKE I_MESSAGE to the recipient, base64 encoded.
  // Its Expiry time (annex E.6.10) is the end of the identity key period; for a renewal (clause 9.2.1.4) that must
  // outlive a key, given by its Expiry time (outlive_unix), the end of the key period that contains that time.
  std::pair<keying::KeyMessage, std::string> make_csk(std::string_view recipient, std::uint64_t outlive_unix = 0);
  // TS 33.180 clause 5.3.1.2 and annex F.2.1.1: the length of the Home KMS's key period, in seconds.
  std::uint64_t key_period_seconds() const;
  // TS 33.180 clause 5.4 and annex E.4: opens a CSK upload I_MESSAGE from the sender.
  keying::KeyMessage accept_csk(std::string_view sender, std::string_view encoded);
  // TS 33.180 clause 9.2.2 and annex H.3: a new MuSiK (purpose tag 6, for the given groups or, none given, for every
  // group) or MSCCK (5) of this MCX server, with its key parameters (valid to the end of the identity key period).
  keying::KeyMessage make_signalling_key(std::uint8_t purpose, const std::vector<std::string> &groups = {});
  // TS 33.180 clause 5.8 (key download): a key of this identity in a signed MIKEY-SAKKE I_MESSAGE to the recipient,
  // base64.
  std::string wrap_key(std::string_view recipient, const keying::KeyMessage &key);
  // TS 33.180 clause 5.8 and TS 24.379 clauses 14.3.2 step 1 f and 14.3.4: opens a key download from the expected
  // initiator (the participating function's PSI); its purpose tag must be the given one, its key parameters agree.
  keying::KeyMessage accept_signalling_key(std::string_view expected, std::string_view encoded, std::uint8_t purpose);
  // TS 33.180 clause 5.6 and annex E.3: a PCK with a PCK-ID whose purpose tag is 1, encapsulated to the recipient's
  // UID and signed by this user, without key parameters.
  std::pair<keying::KeyMessage, std::string> make_pck(std::string_view recipient, std::string_view recipient_kms = {});
  // TS 33.180 clause 7.2.2 and annex E.3: authenticates an I_MESSAGE carrying a PCK from its initiator (IDRi). When
  // expected is empty the initiator is taken from the message and returned.
  std::pair<keying::KeyMessage, std::string> accept_pck(std::string_view expected, std::string_view encoded);
  // TS 33.180 clause 8.5.5: signs a payload as this user.
  keying::Bytes authenticate(std::uint8_t type, std::span<const std::uint8_t> original);
  // TS 33.180 clause 8.5.5: verifies a payload signed by sender.
  keying::AuthenticatedPayload open_authenticated(std::string_view sender, std::span<const std::uint8_t> message);
  // TS 33.180 clause 5.2.2: the CSB-ID (PCK-ID) of a base64 I_MESSAGE, not authenticated.
  static std::uint32_t key_id(std::string_view encoded);
  // TS 33.180 annex E.1.2: the initiator (IDRi) of a base64 I_MESSAGE, not authenticated.
  static std::string initiator(std::string_view encoded);
  // TS 33.180 annex E.1.2: the initiator KMS (IDRkmsi), and the receiver (IDRr) and receiver KMS (IDRkmsr), of a
  // base64 I_MESSAGE, not authenticated.
  static std::string initiator_kms(std::string_view encoded);
  static std::pair<std::string, std::string> receiver(std::string_view encoded);
  // TS 33.180 clauses 5.7.2 and 7.4.2 and annex E.2, TS 24.481 clause 7.7: verifies group binding and the lifetime of
  // the key parameters (TS 33.180 annex E.6), then converts the received recipient GUK-ID to the GMK-ID. Thus the
  // returned csb_id is the GMK-ID, not the wire GUK-ID.
  keying::KeyMessage open_group(std::string_view gms, std::string_view group, std::string_view xml);

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

//------------------------------------------------------------------------------
// TS 33.180 clause 5.3.3: provisions an MC server's identity keys with its key management client (the configuration's
// security.key_client: client_id, secret, scope) at the IdMS of its common section (issuer, else idms).
void provision_server_keys(KeyClient &keys, const nlohmann::json &cfg);
} // namespace mcx
