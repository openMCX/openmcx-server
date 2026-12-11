//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The latching of a client's media addresses (include/mcx/latching.hpp, RFC 4961): the source check before and after
// latching, the configured client address and the control channel's address a candidate must come from, the
// destinations before and after latching, a new SDP, and the RFC 6263 keepalives.
//
// Specifications: RFC 4961, RFC 6263, RFC 3550.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/latching.hpp"

#include <cassert>
#include <iostream>
using namespace mcx;

//------------------------------------------------------------------------------
// Helper: an IPv4 source address and port.
static sockaddr_in source(const char *address, std::uint16_t port) {
  sockaddr_in result{};
  result.sin_family = AF_INET;
  result.sin_port = htons(port);
  inet_pton(AF_INET, address, &result.sin_addr);
  return result;
}

//------------------------------------------------------------------------------
// Helper: an IPv4 address in network byte order.
static in_addr_t ip(const char *address) {
  in_addr result{};
  inet_pton(AF_INET, address, &result);
  return result.s_addr;
}

//------------------------------------------------------------------------------
// Latching off: only the SDP address and port are the peer, and packets go there (the behaviour without the option).
static void LatchingOffKeepsSdpAddress() {
  MediaLatch latch;
  assert(latch.check(LatchStream::media, source("10.0.0.5", 4000), "10.0.0.5", 4000) == LatchVerdict::peer);
  assert(latch.check(LatchStream::media, source("10.0.0.5", 4001), "10.0.0.5", 4000) == LatchVerdict::refused);
  assert(latch.check(LatchStream::control, source("10.0.0.9", 5000), "10.0.0.5", 5000) == LatchVerdict::refused);
  assert(!latch.latch(LatchStream::media, source("10.0.0.9", 4000)));
  assert((latch.destination(LatchStream::media, "10.0.0.5", 4000) ==
          std::pair<std::string, std::uint16_t>{"10.0.0.5", 4000}));
}

//------------------------------------------------------------------------------
// RFC 4961: with latching, a packet from elsewhere is a candidate; once latched, only the latched address and port
// are the peer (the SDP address included), and packets go there.
static void LatchesOnceToTheFirstCheckedSource() {
  MediaLatch latch;
  latch.reset(true, true, std::nullopt);
  assert(latch.check(LatchStream::control, source("10.0.0.5", 5000), "10.0.0.5", 5000) == LatchVerdict::peer);
  assert(latch.check(LatchStream::control, source("172.16.0.2", 31000), "10.0.0.5", 5000) == LatchVerdict::candidate);
  assert(latch.latch(LatchStream::control, source("172.16.0.2", 31000)));
  assert(!latch.latch(LatchStream::control, source("172.16.0.3", 31000)));
  assert(latch.check(LatchStream::control, source("172.16.0.2", 31000), "10.0.0.5", 5000) == LatchVerdict::peer);
  assert(latch.check(LatchStream::control, source("10.0.0.5", 5000), "10.0.0.5", 5000) == LatchVerdict::refused);
  assert(latch.check(LatchStream::control, source("172.16.0.2", 31001), "10.0.0.5", 5000) == LatchVerdict::refused);
  assert((latch.destination(LatchStream::control, "10.0.0.5", 5000) ==
          std::pair<std::string, std::uint16_t>{"172.16.0.2", 31000}));
}

//------------------------------------------------------------------------------
// Anti-spoofing: a configured client address limits the candidates; media and video candidates come from the
// control channel's latched address, and protected media (needs_control) waits for the control channel to latch.
static void CandidatesLimitedToTheAuthenticatedAddresses() {
  MediaLatch latch;
  latch.reset(true, false, ip("172.16.0.2"));
  assert(latch.check(LatchStream::control, source("172.16.0.9", 5000), "192.0.2.10", 5000) == LatchVerdict::refused);
  assert(latch.check(LatchStream::media, source("172.16.0.2", 4000), "192.0.2.10", 4000) == LatchVerdict::candidate);
  assert(latch.check(LatchStream::media, source("172.16.0.2", 4000), "192.0.2.10", 4000, true) ==
         LatchVerdict::refused);
  // The untrusted SDP address is not the peer either.
  assert(latch.check(LatchStream::control, source("192.0.2.10", 5000), "192.0.2.10", 5000) == LatchVerdict::refused);
  assert(latch.latch(LatchStream::control, source("172.16.0.2", 5000)));
  assert(latch.check(LatchStream::media, source("172.16.0.2", 4000), "192.0.2.10", 4000, true) ==
         LatchVerdict::candidate);
  MediaLatch open;
  open.reset(true, true, std::nullopt);
  assert(open.latch(LatchStream::control, source("172.16.0.2", 5000)));
  assert(open.check(LatchStream::video, source("172.16.0.7", 6000), "10.0.0.5", 6000) == LatchVerdict::refused);
  assert(open.check(LatchStream::video, source("172.16.0.2", 6002), "10.0.0.5", 6000) == LatchVerdict::candidate);
}

//------------------------------------------------------------------------------
// Destinations: an untrusted SDP address gets nothing until a stream latches; once the control channel latched,
// media goes to its address at the SDP port, until the media stream latches itself.
static void DestinationsBeforeAndAfterLatching() {
  MediaLatch latch;
  latch.reset(true, false, std::nullopt);
  assert(!latch.destination(LatchStream::control, "192.0.2.10", 5000));
  assert(!latch.destination(LatchStream::media, "192.0.2.10", 4000));
  assert(latch.latch(LatchStream::control, source("172.16.0.2", 5000)));
  assert((latch.destination(LatchStream::media, "192.0.2.10", 4000) ==
          std::pair<std::string, std::uint16_t>{"172.16.0.2", 4000}));
  assert(latch.latch(LatchStream::media, source("172.16.0.2", 40123)));
  assert((latch.destination(LatchStream::media, "192.0.2.10", 4000) ==
          std::pair<std::string, std::uint16_t>{"172.16.0.2", 40123}));
}

//------------------------------------------------------------------------------
// A new SDP: streams whose SDP address stayed keep their latch; the others latch again; latching off forgets all.
static void NewSdpResetsChangedStreams() {
  MediaLatch latch;
  latch.reset(true, true, std::nullopt);
  assert(latch.latch(LatchStream::media, source("172.16.0.2", 4000)));
  assert(latch.latch(LatchStream::control, source("172.16.0.2", 5000)));
  latch.reset(true, true, std::nullopt, {true, false, false});
  assert(latch.at(LatchStream::media).latched && !latch.at(LatchStream::control).latched);
  latch.reset(false, true, std::nullopt, {true, true, true});
  assert(!latch.at(LatchStream::media).latched);
}

//------------------------------------------------------------------------------
// RFC 6263 sections 4.6 and 4.3: an RTP header without payload and with a payload type not negotiated; an RTCP
// receiver report without report blocks.
static void Rfc6263Keepalives() {
  const std::uint8_t rtp[12] = {0x80, 0x7f, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4};
  assert(is_rtp_keepalive(rtp, sizeof rtp, 96));
  assert(!is_rtp_keepalive(rtp, sizeof rtp, 127));
  assert(!is_rtp_keepalive(rtp, 11, 96));
  const std::uint8_t media[13] = {0x80, 0x60, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4, 0xf0};
  assert(!is_rtp_keepalive(media, sizeof media, 96));
  const std::uint8_t report[8] = {0x80, 201, 0, 1, 1, 2, 3, 4};
  assert(is_rtcp_keepalive(report, sizeof report));
  const std::uint8_t app[8] = {0x80, 204, 0, 1, 1, 2, 3, 4};
  assert(!is_rtcp_keepalive(app, sizeof app));
  const std::uint8_t blocks[8] = {0x81, 201, 0, 1, 1, 2, 3, 4};
  assert(!is_rtcp_keepalive(blocks, sizeof blocks));
}

int main() {
  LatchingOffKeepsSdpAddress();
  LatchesOnceToTheFirstCheckedSource();
  CandidatesLimitedToTheAuthenticatedAddresses();
  DestinationsBeforeAndAfterLatching();
  NewSdpResetsChangedStreams();
  Rfc6263Keepalives();
  std::cout << "latching tests passed\n";
}
