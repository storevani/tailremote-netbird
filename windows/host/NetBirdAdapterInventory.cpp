#include "NetBirdAdapterInventory.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <cstring>

namespace tv::netbird_scope {

std::optional<std::uint32_t> AdapterInventory::ipv4IfIndex(const AdapterId& id) const {
    std::optional<std::uint32_t> found;
    for (std::size_t i = 0; i < interfaces_.size(); ++i) {
        if (interfaces_[i].id != id) continue;
        if (found) return std::nullopt; // Ambiguous: refuse.
        found = ifIndex_[i];
    }
    if (found && *found == 0) return std::nullopt;
    return found;
}

std::optional<AdapterInventory> collectAdapterInventory(Stamp stamp) {
    // Include down/hidden adapters so a duplicate claim cannot hide.
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME |
                        GAA_FLAG_INCLUDE_ALL_INTERFACES;
    ULONG size = 32 * 1024;
    std::vector<std::uint8_t> buf;
    ULONG ret = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4 && ret == ERROR_BUFFER_OVERFLOW; ++attempt) {
        if (size > 4u * 1024 * 1024) return std::nullopt;
        buf.assign(size, 0);
        ret = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                   reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &size);
    }
    AdapterInventory out;
    out.stamp_ = stamp;
    if (ret == ERROR_NO_DATA) {
        out.complete_ = true; // No IPv4 adapters at all: complete and empty.
        return out;
    }
    if (ret != NO_ERROR) return std::nullopt;

    bool complete = true;
    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        if (out.interfaces_.size() >= 256) { complete = false; break; }
        AdapterId id;
        id.luid = a->Luid.Value;
        GUID guid{};
        if (ConvertInterfaceLuidToGuid(&a->Luid, &guid) != NO_ERROR) {
            complete = false;
            continue;
        }
        static_assert(sizeof(guid) == sizeof(id.guid));
        std::memcpy(id.guid.data(), &guid, sizeof(guid));

        std::vector<Assignment> v4;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            const auto* sa = u->Address.lpSockaddr;
            if (!sa || sa->sa_family != AF_INET ||
                u->Address.iSockaddrLength < static_cast<INT>(sizeof(sockaddr_in))) continue;
            if (v4.size() >= 64) { complete = false; break; }
            const auto* in = reinterpret_cast<const sockaddr_in*>(sa);
            Ipv4 ip;
            std::memcpy(ip.data(), &in->sin_addr, ip.size());
            v4.push_back({ip, u->DadState == IpDadStatePreferred});
        }
        out.storage_.push_back(std::move(v4));
        out.interfaces_.push_back({id, a->OperStatus == IfOperStatusUp, {}});
        out.ifIndex_.push_back(static_cast<std::uint32_t>(a->IfIndex));
    }
    // Spans are bound only after storage_ stops growing.
    for (std::size_t i = 0; i < out.interfaces_.size(); ++i) out.interfaces_[i].ipv4 = out.storage_[i];
    out.complete_ = complete;
    return out;
}

} // namespace tv::netbird_scope
