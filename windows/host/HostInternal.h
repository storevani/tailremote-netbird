#pragma once
#include "DeviceCrypto.h"
#include "DirectNetwork.h"
#include "NetBirdBinding.h"
#include "rtc/Session.h"
#include "Tailnet.h"
#include "transfer/Transfer.h"
#include "updater/Updater.h"
#include "TailHTTP.h"
#include "SmallContainers.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace tv::host_detail {
using Req = http::Request;
using Res = http::Response;
struct Active {
    std::string owner, hostIP, clientId;
    bool direct = false;
    std::shared_ptr<Session> session;
    std::uint64_t netbirdGeneration = 0; // Nonzero for sessions opened over NetBird.
};
// Which listener a route set serves. NetBird is remote-only like Direct but
// authorizes by NetBird peer address instead of the Direct cookie.
enum class RemoteKind { Tailnet, Direct, NetBird };
// Live NetBird control state, guarded by HostState::mutex.
struct NetBirdLive {
    bool enabled = false;
    bool listening = false;
    std::string ip, fqdn, error;
    std::string firewallError; // Set when the NetBird firewall rule could not be added.
    std::uint32_t ifIndex = 0;
    std::uint64_t generation = 0;
    std::vector<tv::netbird_scope::NetBirdPeerAddr> peers;
    std::vector<std::string> tailremotePeers; // Peer IPs that answered /api/device.
};
using SessionMap = tv::FlatMap<std::string, Active>;
struct AuthFailures {
    tv::FlatMap<std::string, std::vector<std::chrono::steady_clock::time_point>> byPeer;
    void clear() {
        byPeer.clear();
    }
};
struct HostState {
    bool test = false;
    bool physicalModes = false;
    int port = 0;
    std::string localHost;
    std::string localKey;
    std::wstring web;
    std::mutex mutex;
    std::mutex displayModeMutex;
    Tailnet net;
    DirectConfig directCfg;
    std::string directError;
    std::string lastSessionError;
    std::string lastSessionErrorCode;
    uint64_t lastSessionErrorAtMs = 0;
    std::string lastVddInstallError;
    AuthFailures authFailures;
    Rtc rtc;
    Transfer transfer;
    updater::RemoteManager updaterMgr;
    SessionMap sessions;
    NetBirdLive netbird;
    std::function<void()> netbirdKick; // Wakes the NetBird monitor.
    std::mutex grantsMutex; // Guards grants; never held with mutex.
    tv::device_grants::Registry grants = tv::device_grants::makeSystemRegistry();
    bool restorePending = false;
    std::optional<std::chrono::steady_clock::time_point> idleSince;
    std::function<bool(const Req&)> local;
    std::function<bool(int, int)> tailscaleProxyVerifier;
    std::function<std::vector<Display>()> available;

    explicit HostState(std::wstring transferDir = {}) : transfer(std::move(transferDir)) {}
};
struct ProgressiveDiscovery {
    std::mutex mu;
    std::condition_variable cv;
    bool running = false;
    bool finished = false;
    std::vector<TailnetPeer> partial;
    std::thread worker;
};
struct PeerNetworkInfo {
    std::string peerId;
    std::string networkPath;
};
inline PeerNetworkInfo lookupPeerNetworkInfo(const std::vector<TailnetPeer>& peers, std::string_view owner) {
    PeerNetworkInfo out;
    for (const auto& peer : peers) {
        for (const auto& ip : peer.ips) {
            if (ip == owner) {
                out.peerId = peer.id;
                if (!peer.curAddr.empty()) out.networkPath = "direct";
                else if (!peer.relay.empty()) out.networkPath = "relay:" + peer.relay;
                return out;
            }
        }
    }
    return out;
}
inline void recordSessionDiagLocked(HostState& state, const SessionDiag& d) {
    if (!d.error.empty()) {
        state.lastSessionError = d.error;
        state.lastSessionErrorCode = d.errorCode;
        state.lastSessionErrorAtMs = GetTickCount64();
    } else if (d.connectedAtMs > state.lastSessionErrorAtMs) {
        state.lastSessionError.clear();
        state.lastSessionErrorCode.clear();
    }
}
void reply(Res& res, const MutJsonDoc& body, int status = 200);
void replyEmpty(Res& res, int status = 200);
void replyError(Res& res, std::string_view msg, int status = 400);
void writeUpdateStatus(MutJsonVal out, const updater::RemoteSnapshot& s);
JsonDoc parseBody(const std::string& text);
std::string peerIP(const Req& req);
std::string directPeerIP(const Req& req);
bool isDirectCookieValid(const Req& req, const std::string& token);
void registerTailnetAuth(http::Server& server, HostState& state);
void registerDirectAuth(http::Server& srv, HostState& state);
void expireAuthFailures(HostState& state);
void registerSessionRoutes(http::Server& srv, RemoteKind kind, HostState& state);
void registerCommonRoutes(http::Server& srv, RemoteKind kind, HostState& state);
void registerNetBirdAuth(http::Server& srv, HostState& state);
bool checkBodyLimit(const Req& r, Res& res);
void registerNetBirdAdminRoutes(http::Server& srv, HostState& state);
void writeNetBirdControl(MutJsonVal root, HostState& state);
void loadDeviceGrants(HostState& state);
void registerPeersRoute(http::Server& server, HostState& state, ProgressiveDiscovery& progDisc,
                        std::atomic<bool>& quitting, std::function<void()> onLocalRequest = {});
} // namespace tv::host_detail
