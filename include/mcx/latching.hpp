//
// OpenMCX Licence Information : AGPL-3.0-or-later
//

// Symmetric RTP (RFC 4961) and the latching of a client's media and media plane control addresses at the media
// distribution function: with the server option media.latching, a server learns where a client's packets come from
// and sends to that address and port, so that a client behind a NAT is reached at its translated address instead of
// the one its SDP gives. TS 24.380 and TS 24.581 send to the SDP address; latching is an OpenMCX option (off by
// default), with RFC 6263 keepalives from the client to open the binding before the client sends media.
//
// A stream latches once per negotiated SDP, on its first packet that passes the checks the stream applies anyway:
// SRTCP authentication on a protected media plane control channel (TS 33.180 clause 7.5), the SSRC and payload type
// granted for clear media; protected media (SRTP under a key the server does not hold) and keepalives latch only from
// the address the control channel latched to. Until a stream latches, packets from its SDP address are accepted as
// before; packets from elsewhere are only candidates.
//
// Specifications: RFC 4961, RFC 6263, RFC 3550, TS 24.380 V19.2.0 (Rel-19), TS 24.581 V19.2.0 (Rel-19).
#pragma once

#include <arpa/inet.h>
#include <array>
#include <cstdint>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <utility>

namespace mcx {

//------------------------------------------------------------------------------
// The streams of a leg that latch: RTP media (audio), the media plane control channel (floor or transmission control)
// and MCVideo video.
enum class LatchStream { media = 0, control = 1, video = 2 };

//------------------------------------------------------------------------------
// The outcome of a packet's source check: from the stream's peer (its latched address, or its SDP address while not
// latched), a candidate to latch to once the packet passes the stream's checks, or refused.
enum class LatchVerdict { peer, candidate, refused };

//------------------------------------------------------------------------------
// One latched address: network byte order for the per-packet comparison, text for sending.
struct LatchedAddress {
  bool latched = false;
  in_addr_t ip = 0;
  in_port_t port = 0;
  std::string address;
  std::uint16_t host_port = 0;
};

//------------------------------------------------------------------------------
// Helper: whether a source is the IPv4 address (numeric text) and port.
[[nodiscard]] inline bool latch_source_is(const sockaddr_in &source, const std::string &address, std::uint16_t port) {
  in_addr parsed{};
  return source.sin_port == htons(port) && inet_pton(AF_INET, address.c_str(), &parsed) == 1 &&
         source.sin_addr.s_addr == parsed.s_addr;
}

//------------------------------------------------------------------------------
// The latching state of one client's leg (RFC 4961): set from each negotiated SDP (reset), checked per packet
// (check), latched once a packet passed the stream's checks (latch), and the address each stream is sent to
// (destination).
struct MediaLatch {
  // media.latching is on and the leg is a client's (not a link between two servers).
  bool enabled = false;
  // The SDP address is the client's authenticated address (the configured device host, or checked by the SIP core):
  // packets go there until a stream latches. Otherwise nothing is sent on a stream before it latches.
  bool sdp_trusted = true;
  // The client's host address from the configuration, when it names one: a stream latches only to that address.
  std::optional<in_addr_t> required_ip;
  std::array<LatchedAddress, 3> streams{};

  [[nodiscard]] const LatchedAddress &at(LatchStream stream) const { return streams[static_cast<int>(stream)]; }

  [[nodiscard]] LatchedAddress &at(LatchStream stream) { return streams[static_cast<int>(stream)]; }

  //------------------------------------------------------------------------------
  // A new SDP: the latching options; a stream whose SDP address or port changed latches again (keep lists the streams
  // whose SDP address stayed the same).
  void reset(bool on, bool trusted, std::optional<in_addr_t> required, std::array<bool, 3> keep = {}) {
    enabled = on;
    sdp_trusted = trusted;
    required_ip = required;
    for (int index = 0; index < 3; ++index)
      if (!on || !keep[index]) streams[index] = LatchedAddress{};
  }

  //------------------------------------------------------------------------------
  // The source check of a packet on a stream whose SDP address and port are given. needs_control: a media or video
  // packet the server cannot authenticate (protected media) is a candidate only once the control channel latched,
  // from its address. Media and video candidates always come from the control channel's latched address when there
  // is one; and from the configured client address when the configuration names it.
  [[nodiscard]] LatchVerdict check(LatchStream stream, const sockaddr_in &source, const std::string &sdp_address,
                                   std::uint16_t sdp_port, bool needs_control = false) const {
    const auto &latched = at(stream);
    if (latched.latched)
      return source.sin_addr.s_addr == latched.ip && source.sin_port == latched.port ? LatchVerdict::peer
                                                                                     : LatchVerdict::refused;
    if (latch_source_is(source, sdp_address, sdp_port) && (!enabled || sdp_trusted)) return LatchVerdict::peer;
    if (!enabled) return LatchVerdict::refused;
    if (required_ip && source.sin_addr.s_addr != *required_ip) return LatchVerdict::refused;
    if (stream != LatchStream::control) {
      const auto &control = at(LatchStream::control);
      if (control.latched ? source.sin_addr.s_addr != control.ip : needs_control) return LatchVerdict::refused;
    }
    return LatchVerdict::candidate;
  }

  //------------------------------------------------------------------------------
  // Latches the stream to a source that passed its checks; true when it was not latched before.
  bool latch(LatchStream stream, const sockaddr_in &source) {
    auto &latched = at(stream);
    if (!enabled || latched.latched) return false;
    char text[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &source.sin_addr, text, sizeof text)) return false;
    latched = LatchedAddress{true, source.sin_addr.s_addr, source.sin_port, text, ntohs(source.sin_port)};
    return true;
  }

  //------------------------------------------------------------------------------
  // Where the stream's packets go: its latched address; before it latches, the SDP address when trusted (or latching
  // is off), else, for media and video, the control channel's latched address with the SDP port (a NAT that keeps
  // the client's ports, until the client's own media or keepalive latches the stream); otherwise nowhere yet.
  [[nodiscard]] std::optional<std::pair<std::string, std::uint16_t>>
  destination(LatchStream stream, const std::string &sdp_address, std::uint16_t sdp_port) const {
    const auto &latched = at(stream);
    if (latched.latched) return std::pair{latched.address, latched.host_port};
    if (!enabled) return std::pair{sdp_address, sdp_port};
    const auto &control = at(LatchStream::control);
    if (stream != LatchStream::control && control.latched) return std::pair{control.address, sdp_port};
    if (sdp_trusted) return std::pair{sdp_address, sdp_port};
    return std::nullopt;
  }
};

//------------------------------------------------------------------------------
// RFC 6263 section 4.6: an RTP keepalive, a packet of the fixed header only with a payload type the SDP did not
// negotiate; no payload.
[[nodiscard]] inline bool is_rtp_keepalive(const std::uint8_t *bytes, std::size_t size, std::uint8_t negotiated) {
  return size == 12 && (bytes[0] >> 6) == 2 && (bytes[0] & 0x3f) == 0 && (bytes[1] & 0x7f) != negotiated;
}

//------------------------------------------------------------------------------
// RFC 3550 section 6.4.2 (RFC 6263 section 4.3, its recommended keepalive): an RTCP receiver report without report
// blocks, a client's keepalive on the media plane control channel (in the clear or, decrypted, from SRTCP).
[[nodiscard]] inline bool is_rtcp_keepalive(const std::uint8_t *bytes, std::size_t size) {
  return size == 8 && (bytes[0] >> 6) == 2 && (bytes[0] & 0x3f) == 0 && bytes[1] == 201 && bytes[2] == 0 &&
         bytes[3] == 1;
}

} // namespace mcx
