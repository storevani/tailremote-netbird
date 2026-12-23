#include "NetBirdTcpScope.h"

#include <cstdio>

using namespace tv::netbird_scope;

constexpr IpInterfaceRow strong[]{{1}, {9}, {14}};
constexpr IpInterfaceRow lanWeakRecv[]{{1}, {9}, {14, true}};
constexpr IpInterfaceRow scopeWeakRecv[]{{1}, {9, true}};
constexpr IpInterfaceRow forwarding[]{{1}, {9}, {14, false, false, true}};
constexpr IpInterfaceRow scopeWeakSend[]{{1}, {9, false, true}};
constexpr IpInterfaceRow lanWeakSend[]{{1}, {9}, {14, false, true}};
constexpr IpInterfaceRow duplicate[]{{9}, {9}};
constexpr IpInterfaceRow zero[]{{0}, {9}};

static_assert(checkTcpScope(strong, true, 9) == TcpScopeBlock::None);
static_assert(checkTcpScope(lanWeakSend, true, 9) == TcpScopeBlock::None); // Other egress is not ours.
static_assert(checkTcpScope(strong, false, 9) == TcpScopeBlock::IncompleteTable);
static_assert(checkTcpScope({}, true, 9) == TcpScopeBlock::IncompleteTable);
static_assert(checkTcpScope(strong, true, 10) == TcpScopeBlock::ScopeMissing);
static_assert(checkTcpScope(strong, true, 0) == TcpScopeBlock::ScopeMissing);
static_assert(checkTcpScope(lanWeakRecv, true, 9) == TcpScopeBlock::WeakHostReceive);
static_assert(checkTcpScope(scopeWeakRecv, true, 9) == TcpScopeBlock::WeakHostReceive);
static_assert(checkTcpScope(forwarding, true, 9) == TcpScopeBlock::Forwarding);
static_assert(checkTcpScope(scopeWeakSend, true, 9) == TcpScopeBlock::WeakHostSend);
static_assert(checkTcpScope(duplicate, true, 9) == TcpScopeBlock::Duplicate);
static_assert(checkTcpScope(zero, true, 9) == TcpScopeBlock::IncompleteTable);

int main() {
    std::puts("NetBird TCP scope: strong-host, forwarding and table completeness checks passed.");
}
