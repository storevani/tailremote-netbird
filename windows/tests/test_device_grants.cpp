// Logic tests for DeviceGrants.h. The digest here is a deterministic stand-in,
// not a cryptographic hash; the host must inject SHA-256.
#include "DeviceGrants.h"

#include <cctype>
#include <cstdio>
#include <set>
#include <string>

using namespace tv::device_grants;

namespace {

int failures = 0;
void expect(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAILED: %s\n", what);
        ++failures;
    }
}

Bytes32 fakeDigest(std::span<const std::uint8_t> in) {
    Bytes32 out{};
    std::uint64_t h = 1469598103934665603ull ^ in.size();
    for (std::size_t round = 0; round < 4; ++round) {
        for (auto b : in) h = (h ^ b) * 1099511628211ull;
        h ^= round;
        for (int i = 0; i < 8; ++i) out[round * 8 + i] = static_cast<std::uint8_t>(h >> (8 * i));
    }
    return out;
}

std::uint8_t counter = 1;
bool rngOk = true;
bool fakeRandom(std::span<std::uint8_t> out) {
    for (auto& b : out) b = counter++;
    return rngOk;
}

Registry make() { return Registry(fakeDigest, fakeRandom); }

} // namespace

int main() {
    // Encoding round trip and tolerant parsing.
    PairingCode sample{};
    for (std::size_t i = 0; i < sample.size(); ++i) sample[i] = static_cast<std::uint8_t>(i * 37 + 5);
    const auto text = encodePairingCode(sample);
    expect(text.size() == 24, "code has 24 characters");
    expect(decodePairingCode(text) == sample, "round trip");
    std::string grouped;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (i && i % 4 == 0) grouped += '-';
        grouped += static_cast<char>(std::tolower(static_cast<unsigned char>(text[i])));
    }
    expect(decodePairingCode(grouped) == sample, "lower case with dashes");
    expect(!decodePairingCode(text.substr(1)), "short code rejected");
    expect(!decodePairingCode(text + "0"), "long code rejected");
    expect(!decodePairingCode(text.substr(1) + "U"), "U is not in the alphabet");
    expect(!decodePairingCode(""), "empty rejected");

    const std::uint64_t t0 = 1000, gen = 7;
    {   // Happy path, single use, network binding, per-capability checks.
        auto reg = make();
        expect(!reg.createOffer(Network::NetBird, Control, t0, 60), "View is mandatory");
        expect(!reg.createOffer(Network::NetBird, View | 0x80, t0, 60), "unknown capability rejected");
        auto offer = reg.createOffer(Network::NetBird, View | Control, t0, 3600);
        expect(offer && offer->expiresAt == t0 + kMaxOfferTtl, "offer ttl capped");
        const auto code = encodePairingCode(offer->code);
        expect(reg.redeem(Network::Lan, code, "phone", t0 + 1, 3600).error == RedeemError::NoOffer,
               "NetBird offer not redeemable over LAN");
        auto r = reg.redeem(Network::NetBird, code, "Pixel", t0 + 1, 3600);
        expect(r.error == RedeemError::None && r.deviceId != 0, "redeem succeeds");
        expect(reg.redeem(Network::NetBird, code, "again", t0 + 2, 3600).error == RedeemError::NoOffer,
               "offer is single use");

        expect(!reg.openSession(Network::NetBird, r.credential, t0 + 2, 0), "no scope, no session");
        expect(!reg.openSession(Network::Lan, r.credential, t0 + 2, gen), "NetBird grant unusable on LAN");
        Bytes32 wrong = r.credential;
        wrong[0] ^= 1;
        expect(!reg.openSession(Network::NetBird, wrong, t0 + 2, gen), "wrong credential rejected");
        auto opened = reg.openSession(Network::NetBird, r.credential, t0 + 2, gen);
        expect(opened && opened->deviceId == r.deviceId, "session opens");
        auto t = std::optional<Ticket>(opened->ticket);
        expect(reg.allows(*t, View, Network::NetBird, t0 + 3, gen), "view allowed");
        expect(reg.allows(*t, Control, Network::NetBird, t0 + 3, gen), "control allowed");
        expect(!reg.allows(*t, Files, Network::NetBird, t0 + 3, gen), "files not granted");
        expect(!reg.allows(*t, Clipboard, Network::NetBird, t0 + 3, gen), "clipboard not granted");
        expect(!reg.allows(*t, View, Network::Lan, t0 + 3, gen), "ticket bound to its network");
        expect(!reg.allows(*t, View, Network::NetBird, t0 + 3, gen + 1), "scope change ends rights");
        expect(!reg.allows(*t, View, Network::NetBird, t0 + 3, 0), "no scope ends rights");
        expect(!reg.allows(Ticket{t->sessionId, {}}, View, Network::NetBird, t0 + 3, gen),
               "session id without its token rejected");
        Ticket flipped = *t;
        flipped.token[31] ^= 1;
        expect(!reg.allows(flipped, View, Network::NetBird, t0 + 3, gen), "wrong token rejected");
        expect(!reg.allows(*t, static_cast<Capability>(0), Network::NetBird, t0 + 3, gen),
               "empty capability never allowed");
        expect(!reg.allows(*t, static_cast<Capability>(View | Control), Network::NetBird, t0 + 3, gen),
               "one capability per check");
        reg.closeSession(flipped);
        expect(reg.sessionCount() == 1, "closeSession needs the real token");

        // Changing capabilities ends sessions; new session sees new rights.
        auto dropped = reg.setCapabilities(r.deviceId, View | Files);
        expect(dropped && dropped->size() == 1 && !reg.allows(*t, View, Network::NetBird, t0 + 4, gen),
               "capability change ends the session");
        auto o2s = reg.openSession(Network::NetBird, r.credential, t0 + 4, gen);
        auto t2 = std::optional<Ticket>(o2s->ticket);
        expect(o2s && reg.allows(*t2, Files, Network::NetBird, t0 + 4, gen) &&
                   !reg.allows(*t2, Control, Network::NetBird, t0 + 4, gen),
               "new session uses new capabilities");
        expect(!reg.setCapabilities(r.deviceId, Files), "setCapabilities keeps View mandatory");

        // Scope loss ends sessions of that generation only.
        expect(reg.closeScope(gen).size() == 1 && reg.sessionCount() == 0, "closeScope drops gen");
        auto o3s = reg.openSession(Network::NetBird, r.credential, t0 + 4, gen + 1);
        auto t3 = std::optional<Ticket>(o3s->ticket);
        expect(reg.closeScope(gen).empty() && reg.sessionCount() == 1 &&
                   reg.allows(*t3, View, Network::NetBird, t0 + 4, gen + 1),
               "closeScope is per generation");

        // Revocation ends sessions and the credential.
        expect(reg.revoke(r.deviceId).size() == 1, "revoke returns sessions to drop");
        expect(!reg.allows(*t3, View, Network::NetBird, t0 + 5, gen + 1), "revoked session denied");
        expect(!reg.openSession(Network::NetBird, r.credential, t0 + 5, gen + 1), "revoked credential");
        expect(reg.list().empty(), "grant gone");
    }
    {   // Wrong codes lock the offer; expiry; replacement.
        auto reg = make();
        auto offer = reg.createOffer(Network::NetBird, View, t0, 60);
        auto bad = offer->code;
        bad[3] ^= 0x10;
        const auto badText = encodePairingCode(bad);
        for (int i = 1; i < kOfferAttempts; ++i)
            expect(reg.redeem(Network::NetBird, badText, "x", t0, 60).error == RedeemError::BadCode, "bad code");
        expect(reg.redeem(Network::NetBird, "garbage", "x", t0, 60).error == RedeemError::Locked,
               "fifth failure locks");
        expect(reg.redeem(Network::NetBird, encodePairingCode(offer->code), "x", t0, 60).error ==
                   RedeemError::NoOffer, "locked offer is gone even for the right code");

        auto o2 = reg.createOffer(Network::NetBird, View, t0, 60);
        expect(reg.redeem(Network::NetBird, encodePairingCode(o2->code), "x", t0 + 60, 60).error ==
                   RedeemError::Expired, "offer expires");
        auto o3 = reg.createOffer(Network::NetBird, View, t0, 60);
        auto o4 = reg.createOffer(Network::NetBird, View, t0, 60);
        expect(reg.redeem(Network::NetBird, encodePairingCode(o3->code), "x", t0, 60).error ==
                   RedeemError::BadCode, "a new offer replaces the old one");
        expect(reg.redeem(Network::NetBird, encodePairingCode(o4->code), "", t0, 60).error ==
                   RedeemError::BadLabel, "empty label rejected");
        expect(reg.redeem(Network::NetBird, encodePairingCode(o4->code), "a\nb", t0, 60).error ==
                   RedeemError::BadLabel, "control characters rejected");
        expect(reg.redeem(Network::NetBird, encodePairingCode(o4->code), "ok", t0, 60).error ==
                   RedeemError::None, "offer survives a bad label");
    }
    {   // Grant expiry and limits, RNG failure.
        auto reg = make();
        auto o = reg.createOffer(Network::Lan, View, t0, 60);
        auto r = reg.redeem(Network::Lan, encodePairingCode(o->code), "tablet", t0, 100);
        auto os = reg.openSession(Network::Lan, r.credential, t0, gen);
        auto t = std::optional<Ticket>(os->ticket);
        expect(os && reg.allows(*t, View, Network::Lan, t0 + 99, gen), "valid before expiry");
        expect(!reg.allows(*t, View, Network::Lan, t0 + 100, gen), "denied at expiry");
        expect(reg.expire(t0 + 100).size() == 1 && reg.list().empty(), "expire drops grant and session");

        auto o2 = reg.createOffer(Network::Lan, View, t0, 60);
        auto r2 = reg.redeem(Network::Lan, encodePairingCode(o2->code), "tablet", t0, 0);
        expect(r2.error == RedeemError::None && reg.list().front().expiresAt == t0 + 1, "ttl at least 1s");
        auto o3 = reg.createOffer(Network::Lan, View, t0, 60);
        auto r3 = reg.redeem(Network::Lan, encodePairingCode(o3->code), "tablet", t0, ~0ull);
        expect(reg.list().back().expiresAt == t0 + kMaxGrantTtl, "ttl capped");
        int opened = 0;
        for (int i = 0; i < 10; ++i) opened += reg.openSession(Network::Lan, r3.credential, t0, gen).has_value();
        expect(opened == 4, "per-device session limit");

        rngOk = false;
        expect(!reg.createOffer(Network::Lan, View, t0, 60), "RNG failure blocks offers");
        rngOk = true;
        auto o4 = reg.createOffer(Network::Lan, View, t0, 60);
        rngOk = false;
        expect(reg.redeem(Network::Lan, encodePairingCode(o4->code), "x", t0, 60).error == RedeemError::Rng,
               "RNG failure blocks credentials");
        rngOk = true;
        expect(reg.revokeAll().size() == 4 && reg.list().empty() && reg.sessionCount() == 0, "revokeAll");
    }
    {   // Stale sessions free their slots; a scope change prunes old sessions.
        auto reg = make();
        std::vector<Bytes32> creds;
        for (int d = 0; d < 4; ++d) {
            auto o = reg.createOffer(Network::NetBird, View, t0, 60);
            creds.push_back(reg.redeem(Network::NetBird, encodePairingCode(o->code), "d", t0, 10).credential);
            for (int i = 0; i < 4; ++i) reg.openSession(Network::NetBird, creds.back(), t0, gen);
        }
        expect(reg.sessionCount() == kMaxSessions, "table full");
        auto o = reg.createOffer(Network::NetBird, View, t0 + 20, 60);
        auto fresh = reg.redeem(Network::NetBird, encodePairingCode(o->code), "new", t0 + 20, 100);
        auto s = reg.openSession(Network::NetBird, fresh.credential, t0 + 20, gen);
        expect(s && s->stale.size() == kMaxSessions && reg.sessionCount() == 1,
               "expired grants' sessions are pruned and reported");
        auto moved = reg.openSession(Network::NetBird, fresh.credential, t0 + 21, gen + 1);
        expect(moved && moved->stale.size() == 1 && !reg.allows(s->ticket, View, Network::NetBird, t0 + 21, gen),
               "old-generation sessions pruned on open");
    }
    {   // Labels, argument validation order, missing callbacks, overflow.
        auto reg = make();
        auto o = reg.createOffer(Network::NetBird, View, t0, 60);
        expect(!reg.createOffer(Network::NetBird, Control, t0, 60), "invalid offer refused");
        const auto code = encodePairingCode(o->code);
        for (const char* bad : {"\xC0\xAF", "a\xE2\x80\xAE" "b", "zero\xE2\x80\x8Bwidth", "\xED\xA0\x80",
                                "\xF4\x90\x80\x80", "cut\xE2\x80", "del\x7F", "c1\xC2\x85"})
            expect(reg.redeem(Network::NetBird, code, bad, t0, 60).error == RedeemError::BadLabel,
                   "bad label rejected");
        expect(reg.redeem(Network::NetBird, code, "\xC4\x90i\xE1\xBB\x87n tho\xE1\xBA\xA1i An", t0, 60).error == RedeemError::None,
               "invalid offer did not cancel the live one; Vietnamese label accepted");

        Registry broken(nullptr, fakeRandom);
        expect(!broken.usable() && !broken.createOffer(Network::Lan, View, t0, 60) &&
                   broken.redeem(Network::Lan, code, "x", t0, 60).error == RedeemError::NoOffer &&
                   !broken.allows(Ticket{}, View, Network::Lan, t0, gen),
               "missing digest fails closed without throwing");
        auto late = make();
        auto lo = late.createOffer(Network::Lan, View, ~0ull - 5, 60);
        expect(lo && lo->expiresAt == ~0ull, "expiry saturates");
        auto lr = late.redeem(Network::Lan, encodePairingCode(lo->code), "x", ~0ull - 5, kMaxGrantTtl);
        expect(lr.error == RedeemError::None && late.list().front().expiresAt == ~0ull, "grant expiry saturates");
    }
    {   // Device ids and credentials are unique; grant table is bounded.
        auto reg = make();
        std::set<std::uint64_t> ids;
        RedeemError last = RedeemError::None;
        for (std::size_t i = 0; i <= kMaxGrants; ++i) {
            auto o = reg.createOffer(Network::NetBird, View, t0, 60);
            auto r = reg.redeem(Network::NetBird, encodePairingCode(o->code), "d", t0, 3600);
            last = r.error;
            if (r.error == RedeemError::None) ids.insert(r.deviceId);
        }
        expect(ids.size() == kMaxGrants && last == RedeemError::Full, "grant table bounded");
    }
    {   // Persistence: digests only, all-or-nothing restore.
        auto reg = make();
        auto o = reg.createOffer(Network::NetBird, View | Clipboard, t0, 60);
        auto r = reg.redeem(Network::NetBird, encodePairingCode(o->code), "\xC4\x90i\xE1\xBB\x87n tho\xE1\xBA\xA1i", t0, 3600);
        auto o2 = reg.createOffer(Network::Lan, View, t0, 60);
        auto r2 = reg.redeem(Network::Lan, encodePairingCode(o2->code), "tablet", t0, 7200);
        reg.setCapabilities(r2.deviceId, View | Files);
        reg.openSession(Network::NetBird, r.credential, t0, gen);
        const auto saved = reg.serialize();
        const std::string credHex = [&] {
            std::string h; static const char* d = "0123456789abcdef";
            for (auto b : r.credential) { h += d[b >> 4]; h += d[b & 15]; }
            return h;
        }();
        expect(saved.find(credHex) == std::string::npos, "credential itself never serialized");

        auto copy = make();
        expect(copy.restore(saved, t0 + 1).has_value(), "restore succeeds");
        expect(copy.list().size() == 2 && copy.sessionCount() == 0, "grants restored, sessions not");
        auto s = copy.openSession(Network::NetBird, r.credential, t0 + 1, gen);
        expect(s && copy.allows(s->ticket, Clipboard, Network::NetBird, t0 + 1, gen), "restored credential works");
        auto s2 = copy.openSession(Network::Lan, r2.credential, t0 + 1, gen);
        expect(s2 && copy.allows(s2->ticket, Files, Network::Lan, t0 + 1, gen), "restored capabilities kept");
        expect(copy.list()[0].label == reg.list()[0].label, "UTF-8 label round trip");
        auto o3 = copy.createOffer(Network::Lan, View, t0 + 1, 60);
        auto r3 = copy.redeem(Network::Lan, encodePairingCode(o3->code), "new", t0 + 1, 60);
        expect(r3.deviceId > r2.deviceId, "device ids continue after restore");

        auto live = make();
        auto lo = live.createOffer(Network::Lan, View, t0, 60);
        auto lr = live.redeem(Network::Lan, encodePairingCode(lo->code), "x", t0, 600);
        live.openSession(Network::Lan, lr.credential, t0, gen);
        auto droppedOnRestore = live.restore(saved, t0 + 1);
        expect(droppedOnRestore && droppedOnRestore->size() == 1 && live.sessionCount() == 0,
               "restore reports the sessions it dropped");
        auto later = make();
        expect(later.restore(saved, t0 + 3600).has_value() && later.list().size() == 1, "expired grants dropped on restore");

        auto mutate = [&](std::string text, const char* what) {
            auto target = make();
            auto keep = target.createOffer(Network::Lan, View, t0, 60);
            auto kr = target.redeem(Network::Lan, encodePairingCode(keep->code), "keep", t0, 600);
            expect(!target.restore(text, t0).has_value() && target.list().size() == 1 &&
                       target.openSession(Network::Lan, kr.credential, t0, gen).has_value(), what);
        };
        mutate("", "empty file rejected");
        mutate("tvgrants 1 ffffffffffffffff\n", "exhausted id counter rejected");
        mutate(saved.substr(0, saved.size() - 1), "missing final newline rejected");
        mutate("tvgrants 2 3\n", "unknown version rejected");
        auto lineEnd = saved.find('\n') + 1;
        mutate(saved + saved.substr(lineEnd), "duplicate entries rejected");
        std::string bad = saved;
        bad.replace(bad.find(" n "), 3, " x ");
        mutate(bad, "unknown network rejected");
        bad = saved;
        bad.replace(bad.find(" n ") + 3, 1, "2");
        mutate(bad, "grant without View rejected");
        bad = saved;
        bad.replace(bad.find("tvgrants 1 ") + 11, 1, "1");
        mutate(bad, "next id not above stored ids rejected");
        mutate(saved.substr(0, lineEnd) + "g 1 n 1 0 10 1 " + std::string(64, '0') + " 61\n", "zero digest rejected");
        mutate(saved.substr(0, lineEnd) + "g 1 n 1 0 10 1 " + std::string(64, 'A') + " 61\n", "upper-case hex rejected");
        mutate(saved.substr(0, lineEnd) + "g 1 n 1 0 10 1 " + std::string(64, '1') + " e280ae\n", "bidi label rejected");
        mutate(saved.substr(0, lineEnd) + "g 01 n 1 0 10 1 " + std::string(64, '1') + " 61\n", "leading zero rejected");
    }
    if (failures) return 1;
    std::puts("Device grants: pairing, single use, lock-out, network binding, capabilities, revocation passed.");
}
