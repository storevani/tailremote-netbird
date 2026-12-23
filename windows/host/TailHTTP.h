#pragma once
#include "SmallContainers.h"
#include "NetBirdTcpScope.h"
#include "../../shared/transfer_pacer.h"
#include <winsock2.h>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace tv::http {
class TransferPacer {
public:
    void sessionStarted();
    void sessionEnded();
    void noteCongestion();
    uint64_t reserveDeadlineNs(size_t bytes);
    void pace(size_t bytes, const std::atomic<bool>* abort = nullptr);

private:
    static uint64_t monotonicNowNs();

    std::atomic<uint64_t> capBytesPerSec_{0};
    std::mutex mutex_;
    int activeSessions_ = 0;
    tr_pacer_clock_t clock_{};
};

TransferPacer& globalTransferPacer();

using Fields = tv::FlatMap<std::string, std::string>;
struct Request {
    std::string method, path, segment, body, remote_addr;
    int remote_port{};
    uint64_t contentLength{};
    Fields headers, params;
    bool has_header(std::string_view key) const;
    std::string get_header_value(std::string_view key) const;
    bool has_param(const std::string& key) const { return params.contains(key); }
    std::string get_param_value(const std::string& key) const;
};
using Sink = std::function<bool(const char*, size_t)>;
using ContentReader = std::function<bool(const Sink&)>;
struct Response {
    int status = 200;
    Fields headers;
    std::string body;
    uint64_t fileSize{};
    std::function<bool(const Sink&)> provider;
    const std::atomic<bool>* stopFlag = nullptr;
    void set_header(std::string key, std::string value) { headers[std::move(key)] = std::move(value); }
    void set_content(std::string data, std::string type);
    bool file(const std::wstring& path, std::string type);
    bool file(HANDLE handle, std::string type);
};

class Server {
public:
    enum class HandlerResponse { Handled, Unhandled };
    using Handler = std::function<void(const Request&, Response&)>;
    using StreamHandler = std::function<void(const Request&, Response&, const ContentReader&)>;
    using PreRoute = std::function<HandlerResponse(const Request&, Response&)>;
    Server();
    ~Server();
    bool wsaOk() const { return wsaOk_; }
    void Get(std::string path, Handler h) { routes.push_back({"GET", std::move(path), std::move(h), {}}); }
    void Delete(std::string path, Handler h) { routes.push_back({"DELETE", std::move(path), std::move(h), {}}); }
    void Post(std::string path, Handler h) { routes.push_back({"POST", std::move(path), std::move(h), {}}); }
    void Post(std::string path, StreamHandler h) { routes.push_back({"POST", std::move(path), {}, std::move(h)}); }
    void set_pre_routing_handler(PreRoute h) { pre = std::move(h); }
    void mount(const std::wstring& path);
    int bind_to_any_port(const char* address) { return bind(address, 0); }
    bool bind_to_port(const char* address, int port) { return bind(address, port) > 0; }
    // NetBird Only: listen on exactly one IPv4 that is assigned (DAD preferred)
    // to ifIndex, refuse unless every interface uses the strong host model with
    // no forwarding, and pin replies to ifIndex. Returns the port or -1. Not
    // used by the host yet; call stop() when the scope generation is revoked.
    int bind_scoped_ipv4(const char* ipv4, std::uint32_t ifIndex, int port);
    void listen_after_bind();
    void stop();
private:
    struct Route { std::string method, path; Handler handler; StreamHandler stream; };
    int bind(const char*, int);
    void serve(SOCKET, std::string, int);
    bool staticFile(const std::string&, Response&) const;
    std::wstring root;
    std::vector<Route> routes;
    PreRoute pre;
    bool wsaOk_ = false;
    SOCKET listener = INVALID_SOCKET;
    std::uint32_t scopeIfIndex_ = 0;
    std::uint32_t scopeAddr_ = 0; // network byte order
    std::atomic<bool> stopping_{false};
    std::mutex mutex;
    std::condition_variable done;
    std::vector<SOCKET> workers;
};
// Strong-host check for a listener scoped to one interface (see NetBirdTcpScope.h).
// Re-run it while the listener is up: Hyper-V, ICS or WSL can turn on
// forwarding or weak host later.
tv::netbird_scope::TcpScopeBlock tcpScopeState(std::uint32_t ifIndex);
} // namespace tv::http
