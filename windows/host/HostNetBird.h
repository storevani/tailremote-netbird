#pragma once

#include "HostInternal.h"

#include <condition_variable>
#include <memory>
#include <mutex>
#include <stop_token>
#include <thread>

namespace tv::host_detail {

class NetBirdRuntime {
public:
    explicit NetBirdRuntime(HostState& state);
    ~NetBirdRuntime();
    NetBirdRuntime(const NetBirdRuntime&) = delete;
    NetBirdRuntime& operator=(const NetBirdRuntime&) = delete;

    void start();
    void stop();
    void kick();

private:
    void loop(std::stop_token stop);
    void tick(bool probe);
    void closeAll(const std::string& error);
    void stopServerLocked();

    HostState& state_;
    tv::netbird_scope::ScopeLifecycle lifecycle_;
    std::mutex serverMutex_; // Never acquired while holding state_.mutex.
    std::unique_ptr<http::Server> server_;
    std::thread serverThread_;
    std::mutex wakeMutex_;
    std::condition_variable cv_;
    bool kicked_ = false;
    std::jthread thread_;
};

} // namespace tv::host_detail
