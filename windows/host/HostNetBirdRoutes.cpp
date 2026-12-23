// Local admin routes for NetBird/LAN device pairing. Every route requires the
// loopback host plus the local key (state.local); state-changing routes also
// pass the same-origin check in the pre-routing handler. No remote route is
// registered here: redeeming a code needs the scoped NetBird listener, which
// stays off until NetBird Only can be verified.
#include "HostInternal.h"
#include "Firewall.h"
#include "NetBirdControl.h"
#include "SettingsStore.h"

#include <algorithm>
#include <charconv>
#include <chrono>

namespace tv::host_detail {
namespace {

namespace dg = tv::device_grants;

std::uint64_t unixNow() {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
}

std::optional<dg::Network> parseNetwork(std::string_view s) {
    if (s == "netbird") return dg::Network::NetBird;
    if (s == "lan") return dg::Network::Lan;
    return std::nullopt;
}
const char* networkName(dg::Network n) { return n == dg::Network::Lan ? "lan" : "netbird"; }

// ["view","control","files","clipboard"]; unknown names or duplicates fail.
std::optional<std::uint8_t> parseCapabilities(JsonVal list) {
    if (!list.isArray() || list.size() == 0 || list.size() > 4) return std::nullopt;
    std::uint8_t caps = 0;
    bool ok = true;
    list.forEachArray([&](JsonVal v) {
        const auto name = v.isString() ? v.str() : std::string();
        std::uint8_t bit = 0;
        if (name == "view") bit = dg::View;
        else if (name == "control") bit = dg::Control;
        else if (name == "files") bit = dg::Files;
        else if (name == "clipboard") bit = dg::Clipboard;
        if (!bit || (caps & bit)) ok = false;
        caps |= bit;
    });
    if (!ok || !(caps & dg::View)) return std::nullopt;
    return caps;
}

void writeCapabilities(MutJsonVal arr, std::uint8_t caps) {
    if (caps & dg::View) arr.push("view");
    if (caps & dg::Control) arr.push("control");
    if (caps & dg::Files) arr.push("files");
    if (caps & dg::Clipboard) arr.push("clipboard");
}

std::optional<std::uint64_t> parseDeviceId(std::string_view s) {
    std::uint64_t id = 0;
    if (s.empty() || s.size() > 19 || s[0] == '0') return std::nullopt;
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), id);
    if (ec != std::errc() || p != s.data() + s.size() || id == 0) return std::nullopt;
    return id;
}

// Persist after every grant change, outside test hosts. A failed write keeps
// the in-memory state (the change already applied) and is reported.
bool persistGrantsLocked(HostState& state) {
    if (state.test) return true;
    return settings::writeDeviceGrants(state.grants.serialize());
}

void noStore(Res& res) {
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
}

} // namespace

void loadDeviceGrants(HostState& state) {
    if (state.test) return;
    const auto text = settings::readDeviceGrants();
    if (text.empty()) return;
    std::lock_guard lock(state.grantsMutex);
    // A corrupt or tampered file restores nothing: no device stays paired.
    (void)state.grants.restore(text, unixNow());
}

void writeNetBirdControl(MutJsonVal root, HostState& state) {
    // NetBird control status. Only written for the local admin view.
    std::lock_guard lock(state.mutex);
    const auto& nb = state.netbird;
    const std::string port = std::to_string(tv::netbird_scope::kNetBirdControlPort);
    root.set("enabled", nb.enabled)
        .set("listening", nb.listening)
        .set("ip", nb.ip)
        .set("fqdn", nb.fqdn)
        .set("port", static_cast<int>(tv::netbird_scope::kNetBirdControlPort))
        .set("url", nb.listening ? "http://" + nb.ip + ":" + port + "/" : std::string())
        .set("error", nb.error);
    auto arr = root.addArr("peers");
    for (const auto& p : nb.peers) {
        const bool tr = std::find(nb.tailremotePeers.begin(), nb.tailremotePeers.end(), p.ip) !=
                        nb.tailremotePeers.end();
        arr.pushObj().set("name", p.name).set("ip", p.ip).set("tailremote", tr)
            .set("url", tr ? "http://" + p.ip + ":" + port + "/" : std::string());
    }
}

void registerNetBirdAdminRoutes(http::Server& srv, HostState& state) {
    auto writeControl = [&state](MutJsonVal root) { writeNetBirdControl(root, state); };
    srv.Get("/api/netbird/control", [&state, writeControl](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        auto out = MutJsonDoc::object();
        writeControl(out.root());
        reply(res, out);
    });
    srv.Post("/api/netbird/control", [&state, writeControl](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        auto doc = parseBody(r.body);
        if (!doc || !doc.root().isObject() || !doc.root()["enabled"].isBool())
            return replyError(res, "Expected {\"enabled\": true|false}", 400);
        const bool enabled = doc.root().boolean("enabled");
        if (!state.test) {
            std::string err;
            if (!saveNetBirdControlEnabled(enabled, &err))
                return replyError(res, err.empty() ? "Could not save the NetBird setting" : err, 500);
        }
        {
            std::lock_guard lock(state.mutex);
            state.netbird.enabled = enabled;
            if (!enabled) state.netbird.error.clear();
        }
        // The firewall rule follows the saved setting (opened only for NetBird
        // addresses on port 7445). It may ask for elevation, as Direct does.
        bool firewallOk = true;
        if (!state.test) firewallOk = ensureFirewallRules() || requestElevatedFirewallSync();
        {
            std::lock_guard lock(state.mutex);
            state.netbird.firewallError =
                enabled && !firewallOk
                    ? "Windows Firewall rule for NetBird was not added, so other devices cannot connect. Turn NetBird off and on to try again."
                    : std::string();
        }
        if (state.netbirdKick) state.netbirdKick();
        auto out = MutJsonDoc::object();
        writeControl(out.root());
        out.root().set("firewallUpdated", firewallOk);
        reply(res, out);
    });
    srv.Post("/api/netbird/pairing", [&state](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        auto doc = parseBody(r.body);
        if (!doc || !doc.root().isObject()) return replyError(res, "Expected a JSON object", 400);
        const auto body = doc.root();
        const auto net = parseNetwork(body.str("network"));
        const auto caps = parseCapabilities(body["capabilities"]);
        const auto ttl = body["ttlSeconds"].isNull() ? 300 : body.i64("ttlSeconds", -1);
        if (!net || !caps || ttl < 30 || ttl > static_cast<std::int64_t>(dg::kMaxOfferTtl))
            return replyError(res, "Invalid pairing request", 400);
        std::optional<dg::IssuedOffer> offer;
        {
            std::lock_guard lock(state.grantsMutex);
            offer = state.grants.createOffer(*net, *caps, unixNow(), static_cast<std::uint64_t>(ttl));
        }
        if (!offer) return replyError(res, "Could not create a pairing code", 500);
        auto out = MutJsonDoc::object();
        out.root().set("code", dg::encodePairingCode(offer->code))
            .set("expiresAt", offer->expiresAt)
            .set("network", networkName(*net));
        writeCapabilities(out.root().addArr("capabilities"), *caps);
        reply(res, out);
    });
    srv.Post("/api/netbird/pairing/cancel", [&state](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        auto doc = parseBody(r.body);
        const auto net = doc && doc.root().isObject() ? parseNetwork(doc.root().str("network")) : std::nullopt;
        if (!net) return replyError(res, "Invalid network", 400);
        std::lock_guard lock(state.grantsMutex);
        state.grants.cancelOffer(*net);
        replyEmpty(res);
    });
    srv.Get("/api/netbird/devices", [&state](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        std::vector<dg::GrantInfo> list;
        {
            std::lock_guard lock(state.grantsMutex);
            state.grants.expire(unixNow());
            list = state.grants.list();
        }
        auto out = MutJsonDoc::object();
        auto arr = out.root().addArr("devices");
        for (const auto& g : list) {
            auto item = arr.pushObj();
            item.set("id", g.deviceId).set("label", g.label).set("network", networkName(g.network))
                .set("createdAt", g.createdAt).set("expiresAt", g.expiresAt);
            writeCapabilities(item.addArr("capabilities"), g.capabilities);
        }
        reply(res, out);
    });
    srv.Post("/api/netbird/devices/{id}/revoke", [&state](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        const auto id = parseDeviceId(r.segment);
        if (!id) return replyError(res, "Invalid device", 400);
        std::lock_guard lock(state.grantsMutex);
        const auto before = state.grants.list().size();
        const auto dropped = state.grants.revoke(*id);
        if (state.grants.list().size() == before) return replyError(res, "Unknown device", 404);
        auto out = MutJsonDoc::object();
        out.root().set("revokedSessions", static_cast<std::uint64_t>(dropped.size()))
            .set("saved", persistGrantsLocked(state));
        reply(res, out);
    });
    srv.Post("/api/netbird/devices/{id}/capabilities", [&state](const Req& r, Res& res) {
        noStore(res);
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        const auto id = parseDeviceId(r.segment);
        auto doc = parseBody(r.body);
        const auto caps = doc && doc.root().isObject() ? parseCapabilities(doc.root()["capabilities"]) : std::nullopt;
        if (!id || !caps) return replyError(res, "Invalid request", 400);
        std::lock_guard lock(state.grantsMutex);
        const auto dropped = state.grants.setCapabilities(*id, *caps);
        if (!dropped) return replyError(res, "Unknown device", 404);
        auto out = MutJsonDoc::object();
        out.root().set("endedSessions", static_cast<std::uint64_t>(dropped->size()))
            .set("saved", persistGrantsLocked(state));
        reply(res, out);
    });
}

} // namespace tv::host_detail
