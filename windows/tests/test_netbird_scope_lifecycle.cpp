#include "NetBirdScopeLifecycle.h"

#include <cstdio>

using namespace tv::netbird_scope;

namespace {

int failures = 0;
void expect(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAILED: %s\n", what);
        ++failures;
    }
}

ScopeKey key() { return {{1, {11}}, {192, 0, 2, 40}, 9, "default"}; }

} // namespace

int main() {
    ScopeLifecycle life;
    expect(life.active() == 0 && !life.admits(0) && !life.admits(1), "starts closed");

    auto c = life.observe(key());
    const auto first = c.active;
    expect(first != 0 && c.revoke == 0 && life.admits(first), "first verification opens");
    c = life.observe(key());
    expect(c.active == first && c.revoke == 0, "unchanged scope keeps its generation");

    const auto changes = [&](ScopeKey changed, const char* what) {
        ScopeLifecycle l;
        const auto g = l.observe(key()).active;
        const auto r = l.observe(changed);
        expect(r.revoke == g && r.active != 0 && r.active != g && !l.admits(g), what);
    };
    auto k = key(); k.address = {192, 0, 2, 41}; changes(k, "IP change revokes");
    k = key(); k.id.luid = 2; changes(k, "adapter LUID change revokes");
    k = key(); k.id.guid = {12}; changes(k, "adapter GUID change revokes");
    k = key(); k.ipv4IfIndex = 10; changes(k, "interface index change revokes");
    k = key(); k.profile = "work"; changes(k, "profile change revokes");

    c = life.observe(std::nullopt);
    expect(c.revoke == first && c.active == 0 && !life.admits(first), "loss revokes, no fallback");
    c = life.observe(key());
    expect(c.revoke == 0 && c.active != 0 && c.active != first && !life.admits(first),
           "reconnect re-verifies under a fresh generation");
    const auto second = c.active;
    expect(life.revokeAll() == second && life.active() == 0, "revokeAll closes");
    expect(life.revokeAll() == 0, "nothing left to revoke");

    for (auto bad : {ScopeKey{{0, {11}}, {192, 0, 2, 40}, 9, "default"},
                     ScopeKey{{1, {}}, {192, 0, 2, 40}, 9, "default"},
                     ScopeKey{{1, {11}}, {192, 0, 2, 40}, 0, "default"},
                     ScopeKey{{1, {11}}, {0, 0, 0, 0}, 9, "default"},
                     ScopeKey{{1, {11}}, {192, 0, 2, 40}, 9, ""}}) {
        ScopeLifecycle l;
        const auto g = l.observe(key()).active;
        const auto r = l.observe(bad);
        expect(r.revoke == g && r.active == 0 && l.active() == 0, "incomplete key never opens");
    }

    if (failures) return 1;
    std::puts("NetBird scope lifecycle: revoke on loss/change, fresh generation on re-verify passed.");
}
