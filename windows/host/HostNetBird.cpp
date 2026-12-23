// NetBird control listener (first version, approved by the repo owner).
// When enabled locally, the host listens only on the IPv4 that NetBird reports,
// on the single adapter holding it, and only accepts NetBird peers that are
// currently Connected. Any loss or change of NetBird closes the listener and
// every NetBird session; there is never a fallback to LAN or Tailscale.
#include "HostNetBird.h"

#include "Firewall.h"
#include "HttpClient.h"
#include "NetBird.h"
#include "NetBirdAdapterInventory.h"
#include "NetBirdControl.h"
#include "SettingsStore.h"

#include <algorithm>
#include <chrono>

namespace tv {

bool loadNetBirdControlEnabled() {
    auto doc = settings::read();
    return doc.root().boolean("netbirdControlEnabled", false);
}

bool saveNetBirdControlEnabled(bool enabled, std::string* err) {
    return settings::update([&](MutJsonVal root) { root.set("netbirdControlEnabled", enabled); }, err);
}

} // namespace tv

namespace tv::host_detail {
namespace nbs = tv::netbird_scope;

namespace {

std::string lowerAscii(std::string s) {
    for (auto& c : s) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    return s;
}

std::uint64_t steadyMs() {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

// True when a TailRemote host answers on the peer's NetBird control port.
bool probeTailRemote(const std::string& ip) {
    const std::wstring host(ip.begin(), ip.end());
    auto conn = http::connectDirect(host.c_str(), nbs::kNetBirdControlPort, 700, 700, 700, 900, L"TailRemote");
    if (!conn) return false;
    http::RequestOptions opts;
    opts.path = L"/api/device";
    opts.maxBytes = 16 * 1024;
    const auto res = conn.send(opts);
    if (!res.transportOk || res.status != 200) return false;
    auto doc = JsonDoc::parse(res.body);
    return doc && doc.root().isObject() && doc.root().str("service") == "tailremote";
}

std::string tcpScopeLabel(nbs::TcpScopeBlock block) {
    switch (block) {
    case nbs::TcpScopeBlock::WeakHostReceive:
    case nbs::TcpScopeBlock::WeakHostSend:
        return "NetBird is off: a network adapter uses the Windows weak host model";
    case nbs::TcpScopeBlock::Forwarding:
        return "NetBird is off: IP forwarding is on (Hyper-V, ICS or WSL may turn it on)";
    default:
        return "NetBird is off: could not read the Windows network interface table";
    }
}

} // namespace

void registerNetBirdAuth(http::Server& srv, HostState& state) {
    srv.set_pre_routing_handler([&state](const Req& r, Res& res) {
        const std::string peer = r.remote_addr;
        const std::string host = lowerAscii(r.get_header_value("Host"));
        bool allowed = false, hostOk = false;
        {
            std::lock_guard lock(state.mutex);
            const auto& nb = state.netbird;
            if (nb.enabled && nb.listening && !peer.empty()) {
                for (const auto& p : nb.peers) allowed = allowed || p.ip == peer;
                const std::string port = ":" + std::to_string(nbs::kNetBirdControlPort);
                hostOk = host == nb.ip + port || (!nb.fqdn.empty() && host == lowerAscii(nb.fqdn) + port);
            }
        }
        if (!allowed || !hostOk || r.has_header("Tailscale-Funnel-Request") || r.has_header("X-Forwarded-For") ||
            (r.method != "GET" && r.method != "HEAD" && r.get_header_value("Origin") != "http://" + r.get_header_value("Host"))) {
            replyError(res, "NetBird peer connection required", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
        return http::Server::HandlerResponse::Unhandled;
    });
}

NetBirdRuntime::NetBirdRuntime(HostState& state) : state_(state) {
    {
        std::lock_guard lock(state_.mutex);
        state_.netbird.enabled = !state_.test && loadNetBirdControlEnabled();
    }
    state_.netbirdKick = [this] { kick(); };
}

NetBirdRuntime::~NetBirdRuntime() {
    stop();
    state_.netbirdKick = nullptr; // Routes must not wake a runtime that is gone.
}

void NetBirdRuntime::start() {
    if (state_.test) return; // Test hosts never touch real adapters or ports.
    thread_ = std::jthread([this](std::stop_token stop) { loop(stop); });
}

void NetBirdRuntime::stop() {
    if (thread_.joinable()) {
        thread_.request_stop();
        cv_.notify_all();
        thread_.join();
    }
    closeAll("");
}

void NetBirdRuntime::kick() {
    {
        std::lock_guard lock(wakeMutex_);
        kicked_ = true;
    }
    cv_.notify_all();
}

void NetBirdRuntime::stopServerLocked() {
    if (server_) server_->stop();
    if (serverThread_.joinable()) serverThread_.join();
    server_.reset();
}

void NetBirdRuntime::closeAll(const std::string& error) {
    // Stop admitting first, so nothing new passes pre-routing while the
    // server shuts down; then stop it; then end every NetBird session.
    {
        std::lock_guard lock(state_.mutex);
        state_.netbird.listening = false;
        state_.netbird.generation = 0;
    }
    std::vector<std::shared_ptr<Session>> ended;
    {
        std::lock_guard serverLock(serverMutex_);
        stopServerLocked();
        std::lock_guard lock(state_.mutex);
        auto& nb = state_.netbird;
        nb.listening = false;
        nb.generation = 0;
        nb.ifIndex = 0;
        nb.peers.clear();
        nb.tailremotePeers.clear();
        nb.error = error;
        for (auto it = state_.sessions.begin(); it != state_.sessions.end();) {
            if (it->second.netbirdGeneration != 0) {
                ended.push_back(std::move(it->second.session));
                it = state_.sessions.erase(it);
            } else {
                ++it;
            }
        }
    }
    lifecycle_.revokeAll();
    // Sessions are released here, outside both locks.
}

void NetBirdRuntime::tick(bool probe) {
    bool enabled = false;
    {
        std::lock_guard lock(state_.mutex);
        enabled = state_.netbird.enabled;
    }
    if (!enabled) {
        closeAll("");
        return;
    }
    const auto status = readNetBird();
    auto inventory = nbs::collectAdapterInventory({1, steadyMs()});
    nbs::BindingResult br;
    if (!inventory) {
        br.reason = nbs::BindingBlock::IncompleteInventory;
    } else {
        br = nbs::selectNetBirdBinding(status, inventory->view(),
                                       [&](const nbs::AdapterId& id) { return inventory->ipv4IfIndex(id); });
    }
    if (!br.binding) {
        closeAll(status.state == NetBirdState::Connected ? nbs::bindingBlockLabel(br.reason)
                                                         : netBirdStateLabel(status.state));
        return;
    }
    const auto& b = *br.binding;
    // Checked on every tick, not only at bind: forwarding or weak host turned
    // on later would let other networks reach the NetBird address.
    if (const auto block = http::tcpScopeState(b.ifIndex); block != nbs::TcpScopeBlock::None) {
        closeAll(tcpScopeLabel(block));
        return;
    }
    const auto change = lifecycle_.observe(nbs::scopeKeyOf(b));
    if (change.revoke) {
        closeAll("");
        lifecycle_.observe(nbs::scopeKeyOf(b)); // closeAll revoked; start a fresh generation.
    }
    const std::uint64_t generation = lifecycle_.active();
    if (generation == 0) {
        closeAll("NetBird address not usable");
        return;
    }
    {
        std::lock_guard serverLock(serverMutex_);
        if (!server_) {
            auto srv = std::make_unique<http::Server>();
            registerNetBirdAuth(*srv, state_);
            registerCommonRoutes(*srv, RemoteKind::NetBird, state_);
            if (!srv->wsaOk() || srv->bind_scoped_ipv4(b.ip.c_str(), b.ifIndex, nbs::kNetBirdControlPort) <= 0) {
                srv.reset();
                lifecycle_.revokeAll();
                std::lock_guard lock(state_.mutex);
                state_.netbird.listening = false;
                state_.netbird.error =
                    "Could not open NetBird port 7445 (port in use, Windows weak host or forwarding, or address not ready)";
                return;
            }
            http::Server* raw = srv.get();
            server_ = std::move(srv);
            serverThread_ = std::thread([raw] { raw->listen_after_bind(); });
        }
    }
    // Publish the peer list and end dropped peers' sessions before probing,
    // so a peer that left loses access now, not after a slow probe round.
    {
        std::vector<std::shared_ptr<Session>> ended; // Released after the lock below.
        std::lock_guard lock(state_.mutex);
        auto& nb = state_.netbird;
        nb.listening = true;
        nb.ip = b.ip;
        nb.fqdn = b.fqdn;
        nb.ifIndex = b.ifIndex;
        nb.generation = generation;
        nb.error = nb.firewallError; // Empty unless the firewall rule could not be set.
        for (auto it = state_.sessions.begin(); it != state_.sessions.end();) {
            const bool stillPeer = nbs::isConnectedPeer(b, it->second.owner);
            if (it->second.netbirdGeneration != 0 && (it->second.netbirdGeneration != generation || !stillPeer)) {
                ended.push_back(std::move(it->second.session));
                it = state_.sessions.erase(it);
            } else {
                ++it;
            }
        }
        nb.peers = b.connectedPeers;
        std::erase_if(nb.tailremotePeers, [&](const std::string& ip) { return !nbs::isConnectedPeer(b, ip); });
    }
    if (!probe) return;
    std::vector<std::string> tailremote;
    for (const auto& p : b.connectedPeers) {
        if (thread_.get_stop_token().stop_requested()) return;
        if (probeTailRemote(p.ip)) tailremote.push_back(p.ip);
    }
    std::lock_guard lock(state_.mutex);
    auto& nb = state_.netbird;
    if (!nb.listening || nb.generation != generation) return; // NetBird changed while probing.
    std::erase_if(tailremote, [&](const std::string& ip) {
        return std::none_of(nb.peers.begin(), nb.peers.end(), [&](const auto& p) { return p.ip == ip; });
    });
    nb.tailremotePeers = std::move(tailremote);
}

void NetBirdRuntime::loop(std::stop_token stop) {
    unsigned ticks = 0;
    while (!stop.stop_requested()) {
        tick(ticks % 6 == 0); // Probe peers for TailRemote every ~30 s.
        ++ticks;
        std::unique_lock lock(wakeMutex_);
        cv_.wait_for(lock, std::chrono::seconds(5), [&] { return kicked_ || stop.stop_requested(); });
        if (kicked_) ticks = 0; // A local change probes right away.
        kicked_ = false;
    }
}

} // namespace tv::host_detail
