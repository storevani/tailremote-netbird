#pragma once

// Device pairing, grants, revocation and per-capability session checks for
// remote (NetBird or LAN) viewers. Pure and portable: the caller injects time,
// randomness and a cryptographic digest (BCrypt SHA-256 on Windows) and is
// responsible for running admin operations only for local/loopback requests.
// Not wired into the host yet.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tv::device_grants {

enum Capability : std::uint8_t {
    View = 1u << 0,      // Receive the screen.
    Control = 1u << 1,   // Send keyboard/mouse/touch input.
    Files = 1u << 2,     // Upload/download files.
    Clipboard = 1u << 3, // Read or write the clipboard.
};
inline constexpr std::uint8_t kAllCapabilities = View | Control | Files | Clipboard;

// A grant only works on the network it was paired on; LAN never reuses a
// NetBird grant and the reverse.
enum class Network : std::uint8_t { NetBird, Lan };

using Bytes32 = std::array<std::uint8_t, 32>;
using PairingCode = std::array<std::uint8_t, 15>; // 120 bits, 24 base32 chars.
using DigestFn = std::function<Bytes32(std::span<const std::uint8_t>)>;
using RandomFn = std::function<bool(std::span<std::uint8_t>)>; // false = RNG failure.

inline constexpr std::uint64_t kMaxOfferTtl = 10 * 60;           // seconds
inline constexpr std::uint64_t kMaxGrantTtl = 90ull * 24 * 3600; // seconds
inline constexpr int kOfferAttempts = 5;
inline constexpr std::size_t kMaxGrants = 64;
inline constexpr std::size_t kMaxSessions = 16;
inline constexpr std::size_t kMaxLabel = 64;

namespace detail {
inline bool equalConstantTime(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
    if (a.size() != b.size()) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}
inline constexpr char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32
inline std::uint64_t addSaturating(std::uint64_t a, std::uint64_t b) {
    return a > ~0ull - b ? ~0ull : a + b;
}
inline bool singleKnownCapability(std::uint8_t cap) {
    return cap != 0 && (cap & (cap - 1)) == 0 && (cap & kAllCapabilities) == cap;
}
// Strict UTF-8 without control, bidi-override or zero-width characters, so a
// remote label cannot disguise itself in the admin list.
inline bool validLabel(std::string_view label, std::size_t maxBytes) {
    if (label.empty() || label.size() > maxBytes) return false;
    for (std::size_t i = 0; i < label.size();) {
        const auto c = static_cast<unsigned char>(label[i]);
        std::uint32_t cp;
        std::size_t len;
        if (c < 0x80) { cp = c; len = 1; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; len = 2; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; len = 3; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; len = 4; }
        else return false;
        if (i + len > label.size()) return false;
        for (std::size_t k = 1; k < len; ++k) {
            const auto cc = static_cast<unsigned char>(label[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        static constexpr std::uint32_t kMin[] = {0, 0, 0x80, 0x800, 0x10000};
        if (cp < kMin[len] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0) || (cp >= 0x200B && cp <= 0x200F) ||
            (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) || cp == 0xFEFF ||
            cp == 0x2028 || cp == 0x2029) return false;
        i += len;
    }
    return true;
}
} // namespace detail

// 24 characters, shown on the host (text or QR) and typed into the viewer's
// form body. Never put it in a URL.
inline std::string encodePairingCode(const PairingCode& code) {
    std::string out;
    std::uint32_t buffer = 0;
    int bits = 0;
    for (auto byte : code) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            out.push_back(detail::kAlphabet[(buffer >> (bits - 5)) & 31u]);
            bits -= 5;
        }
    }
    return out;
}

// Accepts upper/lower case, '-' and spaces as separators, and the Crockford
// look-alikes O->0, I/L->1. Anything else, or the wrong length, is rejected.
inline std::optional<PairingCode> decodePairingCode(std::string_view text) {
    if (text.size() > 64) return std::nullopt;
    PairingCode code{};
    std::size_t outIndex = 0, chars = 0;
    std::uint32_t buffer = 0;
    int bits = 0;
    for (char c : text) {
        if (c == '-' || c == ' ') continue;
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        if (c == 'O') c = '0';
        if (c == 'I' || c == 'L') c = '1';
        int value = -1;
        for (int i = 0; i < 32; ++i)
            if (detail::kAlphabet[i] == c) value = i;
        if (value < 0 || ++chars > 24) return std::nullopt;
        buffer = (buffer << 5) | static_cast<std::uint32_t>(value);
        bits += 5;
        if (bits >= 8) {
            code[outIndex++] = static_cast<std::uint8_t>(buffer >> (bits - 8));
            bits -= 8;
        }
    }
    if (chars != 24 || outIndex != code.size()) return std::nullopt;
    return code;
}

struct IssuedOffer {
    PairingCode code; // Show once on the host; only its digest is kept.
    std::uint64_t expiresAt = 0;
};

enum class RedeemError { None, NoOffer, Expired, BadCode, Locked, Full, BadLabel, Rng };

struct Redeemed {
    RedeemError error = RedeemError::NoOffer;
    std::uint64_t deviceId = 0;
    Bytes32 credential{}; // Give to the device once (response body or HttpOnly cookie).
};

struct GrantInfo { // Safe to list in the local admin UI: holds no secret.
    std::uint64_t deviceId = 0;
    std::string label;
    Network network = Network::NetBird;
    std::uint8_t capabilities = 0;
    std::uint64_t createdAt = 0, expiresAt = 0;
};

// What the viewer presents on every request. The token is a 32-byte secret
// returned once by openSession; the host keeps only its digest. Never put it
// in a URL or log.
struct Ticket {
    std::uint64_t sessionId = 0;
    Bytes32 token{};
};

struct OpenedSession {
    Ticket ticket;
    std::uint64_t deviceId = 0;
    std::vector<std::uint64_t> stale; // Sessions pruned on the way; disconnect them.
};

class Registry {
public:
    Registry(DigestFn digest, RandomFn random) : digest_(std::move(digest)), random_(std::move(random)) {}

    bool usable() const { return static_cast<bool>(digest_) && static_cast<bool>(random_); }

    // Local admin only. Replaces any earlier offer for the same network.
    // View is always required; ttl is capped at kMaxOfferTtl.
    std::optional<IssuedOffer> createOffer(Network net, std::uint8_t caps, std::uint64_t now,
                                           std::uint64_t ttl) {
        if (!usable() || !(caps & View) || (caps & ~kAllCapabilities) || ttl == 0) return std::nullopt;
        cancelOffer(net);
        IssuedOffer issued;
        if (!random_(issued.code)) return std::nullopt;
        issued.expiresAt = detail::addSaturating(now, std::min(ttl, kMaxOfferTtl));
        offers_.push_back({net, digest_(issued.code), caps, issued.expiresAt, kOfferAttempts});
        return issued;
    }

    void cancelOffer(Network net) {
        std::erase_if(offers_, [&](const Offer& o) { return o.network == net; });
    }

    // Remote, unauthenticated. Single use: success or lock-out removes the offer.
    Redeemed redeem(Network net, std::string_view codeText, std::string_view label,
                    std::uint64_t now, std::uint64_t grantTtl) {
        Redeemed r;
        if (!usable()) return r;
        auto it = std::find_if(offers_.begin(), offers_.end(),
                               [&](const Offer& o) { return o.network == net; });
        if (it == offers_.end()) return r;
        if (now >= it->expiresAt) {
            offers_.erase(it);
            r.error = RedeemError::Expired;
            return r;
        }
        const auto code = decodePairingCode(codeText);
        const Bytes32 presented = code ? digest_(*code) : Bytes32{};
        if (!code || !detail::equalConstantTime(presented, it->codeDigest)) {
            if (--it->attemptsLeft <= 0) {
                offers_.erase(it);
                r.error = RedeemError::Locked;
            } else {
                r.error = RedeemError::BadCode;
            }
            return r;
        }
        if (!detail::validLabel(label, kMaxLabel)) {
            r.error = RedeemError::BadLabel; // Offer stays; the code was right.
            return r;
        }
        expireGrants(now);
        if (grants_.size() >= kMaxGrants) {
            r.error = RedeemError::Full;
            return r;
        }
        if (!random_(r.credential)) {
            r.error = RedeemError::Rng;
            return r;
        }
        if (nextDeviceId_ == ~0ull) {
            r.error = RedeemError::Full; // Ids are never reused or wrapped.
            return r;
        }
        const Offer offer = *it;
        offers_.erase(it);
        r.deviceId = nextDeviceId_++;
        const std::uint64_t ttl = std::clamp<std::uint64_t>(grantTtl, 1, kMaxGrantTtl);
        grants_.push_back({{r.deviceId, std::string(label), net, offer.caps, now,
                            detail::addSaturating(now, ttl)},
                           digest_(r.credential)});
        r.error = RedeemError::None;
        return r;
    }

    // Remote. Opens a session for a valid credential on the same network,
    // within the active network-scope generation (NetBirdScopeLifecycle).
    std::optional<OpenedSession> openSession(Network net, std::span<const std::uint8_t> credential,
                                             std::uint64_t now, std::uint64_t scopeGeneration) {
        if (!usable() || scopeGeneration == 0 || credential.size() != 32) return std::nullopt;
        OpenedSession out;
        // Free slots held by sessions that can no longer be used.
        expireGrants(now);
        out.stale = dropSessions([&](const Session& s) {
            return s.scopeGeneration != scopeGeneration || !liveGrant(s);
        });
        const Bytes32 presented = digest_(credential);
        const Grant* match = nullptr;
        for (const auto& g : grants_) // Compare every entry; no early exit.
            if (detail::equalConstantTime(presented, g.credentialDigest) && g.info.network == net)
                match = &g;
        if (!match) return std::nullopt;
        std::size_t open = 0;
        for (const auto& s : sessions_) open += s.deviceId == match->info.deviceId;
        if (sessions_.size() >= kMaxSessions || open >= 4) return std::nullopt;
        if (!random_(out.ticket.token)) return std::nullopt;
        out.ticket.sessionId = nextSessionId_++;
        out.deviceId = match->info.deviceId;
        sessions_.push_back({out.ticket.sessionId, out.deviceId, match->epoch, scopeGeneration, net,
                             digest_(out.ticket.token)});
        return out;
    }

    // Every privileged request (frame, input, file, clipboard) asks again:
    // fails once the grant is revoked, expired, changed, the capability is
    // missing, or the network scope moved to another generation.
    bool allows(const Ticket& t, Capability cap, Network net, std::uint64_t now,
                std::uint64_t activeScopeGeneration) const {
        if (!detail::singleKnownCapability(cap)) return false;
        const Session* s = findSession(t);
        if (!s || s->network != net || activeScopeGeneration == 0 ||
            s->scopeGeneration != activeScopeGeneration) return false;
        for (const auto& g : grants_)
            if (g.info.deviceId == s->deviceId)
                return g.epoch == s->grantEpoch && now < g.info.expiresAt &&
                       (g.info.capabilities & cap) == cap;
        return false;
    }

    void closeSession(const Ticket& t) {
        const Session* s = findSession(t);
        if (!s) return;
        const auto id = s->id;
        std::erase_if(sessions_, [&](const Session& x) { return x.id == id; });
    }

    // Local admin. Return the session ids the caller must disconnect now.
    std::vector<std::uint64_t> revoke(std::uint64_t deviceId) {
        std::erase_if(grants_, [&](const Grant& g) { return g.info.deviceId == deviceId; });
        return dropSessions([&](const Session& s) { return s.deviceId == deviceId; });
    }
    std::vector<std::uint64_t> revokeAll() {
        grants_.clear();
        offers_.clear();
        return dropSessions([](const Session&) { return true; });
    }
    // Changing capabilities (even widening) ends current sessions so that no
    // session keeps rights decided under the previous grant.
    std::optional<std::vector<std::uint64_t>> setCapabilities(std::uint64_t deviceId, std::uint8_t caps) {
        if (!(caps & View) || (caps & ~kAllCapabilities)) return std::nullopt;
        for (auto& g : grants_) {
            if (g.info.deviceId != deviceId) continue;
            g.info.capabilities = caps;
            ++g.epoch;
            return dropSessions([&](const Session& s) { return s.deviceId == deviceId; });
        }
        return std::nullopt;
    }
    // Network scope lost or changed: end every session of that generation.
    std::vector<std::uint64_t> closeScope(std::uint64_t generation) {
        return dropSessions([&](const Session& s) { return s.scopeGeneration == generation; });
    }
    // Expired grants and their sessions.
    std::vector<std::uint64_t> expire(std::uint64_t now) {
        expireGrants(now);
        return dropSessions([&](const Session& s) {
            return !liveGrant(s);
        });
    }

    std::vector<GrantInfo> list() const {
        std::vector<GrantInfo> out;
        for (const auto& g : grants_) out.push_back(g.info);
        return out;
    }
    std::size_t sessionCount() const { return sessions_.size(); }

    // Persistence of grants only (never offers, sessions or secrets: the file
    // holds credential digests). Line format, all numbers lower-case hex:
    //   tvgrants 1 <nextDeviceId>
    //   g <id> <n|l> <caps> <created> <expires> <epoch> <digest:64> <label-utf8-hex>
    std::string serialize() const {
        std::string out = "tvgrants 1 " + hex(nextDeviceId_) + "\n";
        for (const auto& g : grants_) {
            out += "g " + hex(g.info.deviceId) + (g.info.network == Network::Lan ? " l " : " n ") +
                   hex(g.info.capabilities) + ' ' + hex(g.info.createdAt) + ' ' + hex(g.info.expiresAt) +
                   ' ' + hex(g.epoch) + ' ' + hexBytes(g.credentialDigest) + ' ' +
                   hexBytes(std::span(reinterpret_cast<const std::uint8_t*>(g.info.label.data()),
                                      g.info.label.size())) + "\n";
        }
        return out;
    }

    // All or nothing: on any malformed, duplicate or out-of-range entry the
    // registry is left unchanged and nullopt is returned (treat as no grants).
    // On success, drops all current offers and sessions and returns the
    // session ids to disconnect (empty at startup).
    std::optional<std::vector<std::uint64_t>> restore(std::string_view text, std::uint64_t now) {
        if (text.size() > 64 * 1024) return std::nullopt;
        std::vector<Grant> loaded;
        std::uint64_t next = 0;
        bool header = false;
        while (!text.empty()) {
            const auto eol = text.find('\n');
            if (eol == std::string_view::npos) return std::nullopt; // Truncated file.
            const auto line = text.substr(0, eol);
            text.remove_prefix(eol + 1);
            std::vector<std::string_view> f;
            for (std::size_t i = 0; i <= line.size();) {
                const auto sp = line.find(' ', i);
                const auto end = sp == std::string_view::npos ? line.size() : sp;
                f.push_back(line.substr(i, end - i));
                i = end + 1;
            }
            if (!header) {
                if (f.size() != 3 || f[0] != "tvgrants" || f[1] != "1" || !parseHex(f[2], next) || next == 0 ||
                    next == ~0ull)
                    return std::nullopt;
                header = true;
                continue;
            }
            Grant g;
            std::uint64_t caps = 0;
            std::string label;
            if (f.size() != 9 || f[0] != "g" || (f[2] != "n" && f[2] != "l") ||
                !parseHex(f[1], g.info.deviceId) || !parseHex(f[3], caps) ||
                !parseHex(f[4], g.info.createdAt) || !parseHex(f[5], g.info.expiresAt) ||
                !parseHex(f[6], g.epoch) || !parseDigest(f[7], g.credentialDigest) ||
                !parseLabel(f[8], label))
                return std::nullopt;
            g.info.network = f[2] == "l" ? Network::Lan : Network::NetBird;
            g.info.capabilities = static_cast<std::uint8_t>(caps);
            g.info.label = std::move(label);
            if (g.info.deviceId == 0 || g.info.deviceId >= next || g.epoch == 0 || caps > kAllCapabilities ||
                !(caps & View) || g.info.expiresAt <= g.info.createdAt ||
                g.info.expiresAt - g.info.createdAt > kMaxGrantTtl || g.credentialDigest == Bytes32{} ||
                loaded.size() >= kMaxGrants)
                return std::nullopt;
            for (const auto& other : loaded)
                if (other.info.deviceId == g.info.deviceId ||
                    detail::equalConstantTime(other.credentialDigest, g.credentialDigest))
                    return std::nullopt;
            loaded.push_back(std::move(g));
        }
        if (!header) return std::nullopt;
        grants_ = std::move(loaded);
        nextDeviceId_ = next;
        offers_.clear();
        auto dropped = dropSessions([](const Session&) { return true; });
        expireGrants(now);
        return dropped;
    }

private:
    struct Offer {
        Network network;
        Bytes32 codeDigest;
        std::uint8_t caps;
        std::uint64_t expiresAt;
        int attemptsLeft;
    };
    struct Grant {
        GrantInfo info;
        Bytes32 credentialDigest;
        std::uint64_t epoch = 1;
    };
    struct Session {
        std::uint64_t id, deviceId, grantEpoch, scopeGeneration;
        Network network;
        Bytes32 tokenDigest;
    };

    bool liveGrant(const Session& s) const {
        return std::any_of(grants_.begin(), grants_.end(), [&](const Grant& g) {
            return g.info.deviceId == s.deviceId && g.epoch == s.grantEpoch;
        });
    }
    void expireGrants(std::uint64_t now) {
        std::erase_if(grants_, [&](const Grant& g) { return now >= g.info.expiresAt; });
    }
    const Session* findSession(const Ticket& t) const {
        if (!digest_) return nullptr;
        const Bytes32 presented = digest_(t.token);
        const Session* found = nullptr;
        for (const auto& s : sessions_)
            if (s.id == t.sessionId && detail::equalConstantTime(presented, s.tokenDigest)) found = &s;
        return found;
    }
    static std::string hex(std::uint64_t v) {
        static constexpr char digits[] = "0123456789abcdef";
        std::string out;
        do { out.insert(out.begin(), digits[v & 15]); v >>= 4; } while (v);
        return out;
    }
    static std::string hexBytes(std::span<const std::uint8_t> bytes) {
        static constexpr char digits[] = "0123456789abcdef";
        std::string out;
        for (auto b : bytes) { out += digits[b >> 4]; out += digits[b & 15]; }
        return out;
    }
    static int nibble(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1; // Upper case is not canonical.
    }
    static bool parseHex(std::string_view s, std::uint64_t& v) {
        if (s.empty() || s.size() > 16 || (s.size() > 1 && s[0] == '0')) return false;
        v = 0;
        for (char c : s) {
            const int n = nibble(c);
            if (n < 0) return false;
            v = (v << 4) | static_cast<std::uint64_t>(n);
        }
        return true;
    }
    static bool parseBytes(std::string_view s, std::string& out) {
        if (s.size() % 2) return false;
        out.clear();
        for (std::size_t i = 0; i < s.size(); i += 2) {
            const int hi = nibble(s[i]), lo = nibble(s[i + 1]);
            if (hi < 0 || lo < 0) return false;
            out.push_back(static_cast<char>((hi << 4) | lo));
        }
        return true;
    }
    static bool parseDigest(std::string_view s, Bytes32& d) {
        std::string raw;
        if (s.size() != 64 || !parseBytes(s, raw)) return false;
        std::copy(raw.begin(), raw.end(), d.begin());
        return true;
    }
    static bool parseLabel(std::string_view s, std::string& label) {
        return parseBytes(s, label) && detail::validLabel(label, kMaxLabel);
    }
    template <class Pred> std::vector<std::uint64_t> dropSessions(Pred pred) {
        std::vector<std::uint64_t> ids;
        for (const auto& s : sessions_)
            if (pred(s)) ids.push_back(s.id);
        std::erase_if(sessions_, pred);
        return ids;
    }

    DigestFn digest_;
    RandomFn random_;
    std::vector<Offer> offers_;
    std::vector<Grant> grants_;
    std::vector<Session> sessions_;
    std::uint64_t nextDeviceId_ = 1;
    std::uint64_t nextSessionId_ = 1;
};

} // namespace tv::device_grants
