// Windows only: real BCrypt SHA-256 and RNG driving the device grant registry.
#include "DeviceCrypto.h"

#include <cstdio>
#include <cstring>

using namespace tv::device_grants;

int main() {
    int failures = 0;
    const auto expect = [&](bool ok, const char* what) {
        if (!ok) { std::fprintf(stderr, "FAILED: %s\n", what); ++failures; }
    };
    const std::uint8_t abc[] = {'a', 'b', 'c'};
    const Bytes32 want{0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
                       0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                       0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    bool ok = false;
    expect(sha256(abc, &ok) == want && ok, "SHA-256 test vector");
    const Bytes32 empty{0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8,
                        0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
                        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
    expect(sha256({}, &ok) == empty && ok, "SHA-256 of empty input");

    Bytes32 a{}, b{};
    expect(systemRandom(a) && systemRandom(b) && a != b && a != Bytes32{}, "RNG produces fresh bytes");

    auto reg = makeSystemRegistry();
    auto offer = reg.createOffer(Network::NetBird, View | Control, 1000, 300);
    expect(offer.has_value(), "offer with system RNG");
    auto again = reg.createOffer(Network::NetBird, View | Control, 1000, 300);
    expect(again && again->code != offer->code, "codes are random");
    const auto r = reg.redeem(Network::NetBird, encodePairingCode(again->code), "runner", 1001, 3600);
    expect(r.error == RedeemError::None && r.credential != Bytes32{}, "redeem with real digest");
    auto s = reg.openSession(Network::NetBird, r.credential, 1002, 3);
    expect(s && reg.allows(s->ticket, Control, Network::NetBird, 1002, 3) &&
               !reg.allows(s->ticket, Files, Network::NetBird, 1002, 3),
           "capability checks with real digest");
    expect(reg.revoke(r.deviceId).size() == 1 && !reg.allows(s->ticket, View, Network::NetBird, 1003, 3),
           "revocation with real digest");
    if (failures) return 1;
    std::puts("Device crypto: BCrypt SHA-256 vectors, RNG and registry round trip passed.");
}
