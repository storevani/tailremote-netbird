#include "tailrtc_internal.h"
#include "test_common.h"

#include <string.h>
#if defined(_WIN32)
#include <iphlpapi.h>
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#endif

static uint32_t loopback_ifindex(void)
{
#if defined(_WIN32)
    DWORD idx = 0;
    IPAddr lo = htonl(INADDR_LOOPBACK);
    return GetBestInterface(lo, &idx) == NO_ERROR ? (uint32_t)idx : 0;
#elif defined(__APPLE__)
    return if_nametoindex("lo0");
#else
    return if_nametoindex("lo");
#endif
}

static int wait_readable(tailrtc_sock_t s, int timeout_ms)
{
#if defined(_WIN32)
    WSAPOLLFD p = {.fd = s, .events = POLLRDNORM, .revents = 0};
    return WSAPoll(&p, 1, timeout_ms) > 0 && (p.revents & POLLRDNORM) != 0;
#else
    struct pollfd p = {.fd = s, .events = POLLIN, .revents = 0};
    return poll(&p, 1, timeout_ms) > 0 && (p.revents & POLLIN) != 0;
#endif
}

static void send_to(tailrtc_sock_t peer, const tailrtc_t *rtc, const char *msg, size_t len)
{
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(tailrtc_local_port(rtc));
    CHECK(tailrtc_sendto(peer, msg, len, 0, (const struct sockaddr *)&dst, sizeof(dst)) ==
          (ssize_t)len);
}

static void check_predicate(void)
{
    const uint32_t a = htonl(0x7f000001u);
    const uint32_t b = htonl(0xc0000228u);
    CHECK(tailrtc_scope_accept(3, a, 1, 3, a));
    CHECK(!tailrtc_scope_accept(3, a, 0, 3, a)); /* no packet info: reject */
    CHECK(!tailrtc_scope_accept(3, a, 1, 4, a)); /* other interface */
    CHECK(!tailrtc_scope_accept(3, a, 1, 3, b)); /* other destination */
    CHECK(!tailrtc_scope_accept(0, a, 1, 0, a)); /* unscoped is never "accepted" */
}

int main(void)
{
    check_predicate();

    const uint32_t lo = loopback_ifindex();
    CHECK(lo != 0);
    const char *const invalid[] = {NULL, "", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "127.1"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        CHECK(tailrtc_create_scoped_ipv4(NULL, invalid[i], lo) == NULL);
    }
    CHECK(tailrtc_create_scoped_ipv4(NULL, "127.0.0.1", 0) == NULL);
    CHECK(tailrtc_create_scoped_ipv4(NULL, "127.0.0.1", 0x7fffff00u) == NULL);
    CHECK(tailrtc_create_scoped_ipv4(NULL, "192.0.2.123", lo) == NULL); /* unassigned */

    tailrtc_t *rtc = tailrtc_create_scoped_ipv4(NULL, "127.0.0.1", lo);
    CHECK(rtc != NULL && !rtc->is_dual_stack && rtc->scope_ifindex == lo);
    CHECK(tailrtc_scope_rejected(rtc) == 0 && tailrtc_scope_rejected(NULL) == 0);

    tailrtc_sock_t peer = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(tailrtc_sock_is_valid(peer));
    const char msg[] = "synthetic scoped datagram";
    char got[sizeof(msg)];
    struct sockaddr_storage from;
    socklen_t from_len = sizeof(from);

    /* Matching interface and destination: delivered. */
    send_to(peer, rtc, msg, sizeof(msg));
    CHECK(wait_readable(rtc->sock, 1000));
    CHECK(tailrtc_recv_datagram(rtc, got, sizeof(got), (struct sockaddr *)&from, &from_len) ==
          (ssize_t)sizeof(msg));
    CHECK(memcmp(got, msg, sizeof(msg)) == 0 && from.ss_family == AF_INET);
    CHECK(tailrtc_scope_rejected(rtc) == 0);

    /* User-space ingress check alone: pretend the scope is another interface.
       Packets that really arrived on loopback must be dropped and counted. */
    rtc->scope_ifindex = lo + 1000;
    send_to(peer, rtc, msg, sizeof(msg));
    CHECK(wait_readable(rtc->sock, 1000));
    from_len = sizeof(from);
    CHECK(tailrtc_recv_datagram(rtc, got, sizeof(got), (struct sockaddr *)&from, &from_len) ==
          TAILRTC_RECV_SCOPE_REJECTED);
    CHECK(tailrtc_scope_rejected(rtc) == 1);
    rtc->scope_ifindex = lo;
    tailrtc_destroy(rtc);

#if !defined(_WIN32)
    /* An address must belong to the interface it is scoped to: loopback's
       address with another interface, or another interface's address with
       loopback's index, must both be refused. */
    struct ifaddrs *list = NULL;
    CHECK(getifaddrs(&list) == 0);
    int pairs = 0;
    for (struct ifaddrs *it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET || !it->ifa_name) continue;
        const uint32_t idx = if_nametoindex(it->ifa_name);
        if (!idx || idx == lo) continue;
        char ip[INET_ADDRSTRLEN];
        const struct sockaddr_in *in = (const struct sockaddr_in *)(const void *)it->ifa_addr;
        CHECK(inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip)) != NULL);
        CHECK(tailrtc_create_scoped_ipv4(NULL, "127.0.0.1", idx) == NULL);
        CHECK(tailrtc_create_scoped_ipv4(NULL, ip, lo) == NULL);
        ++pairs;
    }
    freeifaddrs(list);
    printf("scoped IPv4: %d mismatched address/interface pairs refused\n", pairs);
#endif
    tailrtc_sock_close(peer);
    puts("scoped IPv4 socket: address/interface pairing and ingress packet-info checks verified");
    return 0;
}
