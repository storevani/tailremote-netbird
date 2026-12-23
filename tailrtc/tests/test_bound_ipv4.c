#include "tailrtc_internal.h"
#include "test_common.h"

#include <string.h>
#if !defined(_WIN32)
#include <poll.h>
#endif

int main(void)
{
    const char *const invalid[] = {
        NULL, "", "0.0.0.0", "0.1.2.3", "255.255.255.255", "224.0.0.1", "240.0.0.1", "::1",
        "::ffff:127.0.0.1", "127.0.0.1/8", "localhost", "127.1", " 127.0.0.1"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        CHECK(tailrtc_create_bound_ipv4(NULL, invalid[i]) == NULL);
    }

    tailrtc_t *rtc = tailrtc_create_bound_ipv4(NULL, "127.0.0.1");
    CHECK(rtc != NULL && !rtc->is_dual_stack);
    struct sockaddr_in actual = {0};
    socklen_t actual_len = sizeof(actual);
    CHECK(getsockname(rtc->sock, (struct sockaddr *)&actual, &actual_len) == 0);
    CHECK(actual_len == sizeof(actual) && actual.sin_family == AF_INET);
    CHECK(actual.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && actual.sin_port != 0);
    CHECK(ntohs(actual.sin_port) == tailrtc_local_port(rtc));

    tailrtc_sock_t peer = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(tailrtc_sock_is_valid(peer));
    const char message[] = "synthetic local datagram";
    CHECK(tailrtc_sendto(peer, message, sizeof(message), 0,
          (const struct sockaddr *)&actual, actual_len) == (ssize_t)sizeof(message));
#if defined(_WIN32)
    WSAPOLLFD ready = {.fd = rtc->sock, .events = POLLRDNORM, .revents = 0};
    CHECK(WSAPoll(&ready, 1, 1000) > 0 && (ready.revents & POLLRDNORM) != 0);
#else
    struct pollfd ready = {.fd = rtc->sock, .events = POLLIN, .revents = 0};
    CHECK(poll(&ready, 1, 1000) > 0 && (ready.revents & POLLIN) != 0);
#endif
    char received[sizeof(message)];
    CHECK(tailrtc_recvfrom(rtc->sock, received, sizeof(received), 0,
          NULL, NULL) == (ssize_t)sizeof(message));
    CHECK(memcmp(received, message, sizeof(message)) == 0);
    tailrtc_destroy(rtc);

    // First verify this synthetically reserved address is unbindable in
    // this process/network namespace (it could be assigned on some test OS).
    actual.sin_port = 0;
    CHECK(inet_pton(AF_INET, "192.0.2.123", &actual.sin_addr) == 1);
    if (bind(peer, (struct sockaddr *)&actual, sizeof(actual)) != 0) {
        CHECK(tailrtc_create_bound_ipv4(NULL, "192.0.2.123") == NULL);
    } else {
        puts("unavailable-IP negative case skipped: fixture IP can be bound on this OS");
    }
    tailrtc_sock_close(peer);
    puts("explicit IPv4 socket binding verified");
    return 0;
}
