#include "BrowserSelect.h"
#include "NetBird.h"
#include <cwchar>
#include <memory>
#include <mutex>
#include <thread>
#include "PanelState.h"
#include "WinFs.h"

namespace panel_ui {
namespace {

constexpr int kNetBirdPrevious = 4101;
constexpr int kNetBirdNext = 4102;
constexpr size_t kPeersPerPage = 3;

struct NetBirdRead {
    std::mutex mutex;
    std::optional<tv::NetBirdStatus> result;
};

struct NetBirdDialog {
    std::shared_ptr<NetBirdRead> read;
    std::optional<tv::NetBirdStatus> snapshot;
    size_t page = 0;
};

std::wstring netBirdDisplayValue(const std::string &value) {
    auto text = tv::i18n::toWide(value);
    if (text.size() > 72) {
        text.resize(69);
        text += L"...";
    }
    return text;
}

void drawNetBirdDialog(HWND dlg, const NetBirdDialog &state) {
    std::wstring body = L"Reading the locally installed NetBird client...";
    bool previous = false, next = false;
    if (state.snapshot) {
        const auto &s = *state.snapshot;
        body = L"NetBird: " + tv::i18n::toWide(tv::netBirdStateLabel(s.state));
        if (!s.name.empty()) body += L"\nDNS: " + netBirdDisplayValue(s.name);
        if (!s.ip.empty()) body += L"\nIPv4: " + netBirdDisplayValue(s.ip);
        if (!s.ipv6.empty()) body += L"\nIPv6: " + netBirdDisplayValue(s.ipv6);

        if (!s.peers.empty()) {
            const size_t first = state.page * kPeersPerPage;
            const size_t end = std::min(first + kPeersPerPage, s.peers.size());
            previous = first != 0;
            next = end < s.peers.size();
            body += L"\n\nNetBird peers (" + std::to_wstring(first + 1) + L"-" +
                    std::to_wstring(end) + L" of " + std::to_wstring(s.peers.size()) + L"):";
            for (size_t i = first; i < end; ++i) {
                const auto &p = s.peers[i];
                body += L"\n\n" + (p.name.empty() ? std::wstring(L"Unnamed peer") : netBirdDisplayValue(p.name));
                if (!p.ip.empty()) body += L"\nIPv4: " + netBirdDisplayValue(p.ip);
                if (!p.ipv6.empty()) body += L"\nIPv6: " + netBirdDisplayValue(p.ipv6);
                if (!p.status.empty()) body += L"\n" + netBirdDisplayValue(p.status);
                if (!p.connectionType.empty()) body += L"  " + netBirdDisplayValue(p.connectionType);
                if (p.latencyMs) {
                    wchar_t latency[48]{};
                    std::swprintf(latency, ARRAYSIZE(latency), L"  %.1f ms", *p.latencyMs);
                    body += latency;
                }
            }
        } else if (s.state == tv::NetBirdState::Connected) {
            body += L"\n\nNo peers reported.";
        }
    }
    SendMessageW(dlg, TDM_SET_ELEMENT_TEXT, TDE_CONTENT, reinterpret_cast<LPARAM>(body.c_str()));
    SendMessageW(dlg, TDM_ENABLE_BUTTON, kNetBirdPrevious, previous);
    SendMessageW(dlg, TDM_ENABLE_BUTTON, kNetBirdNext, next);
}

HRESULT CALLBACK netBirdDialogCallback(HWND dlg, UINT msg, WPARAM param, LPARAM, LONG_PTR data) {
    auto &state = *reinterpret_cast<NetBirdDialog *>(data);
    if (msg == TDN_CREATED) {
        drawNetBirdDialog(dlg, state);
    } else if (msg == TDN_TIMER && !state.snapshot) {
        // Never wait on the read or on a mutex from the panel message thread.
        {
            std::unique_lock lock(state.read->mutex, std::try_to_lock);
            if (!lock.owns_lock() || !state.read->result) return S_OK;
            state.snapshot = std::move(state.read->result);
        }
        drawNetBirdDialog(dlg, state);
    } else if (msg == TDN_BUTTON_CLICKED && (param == kNetBirdPrevious || param == kNetBirdNext)) {
        if (state.snapshot && param == kNetBirdPrevious && state.page > 0) --state.page;
        if (state.snapshot && param == kNetBirdNext &&
            (state.page + 1) * kPeersPerPage < state.snapshot->peers.size()) ++state.page;
        drawNetBirdDialog(dlg, state);
        return S_FALSE;
    }
    return S_OK;
}

void showNetBirdStatus(HWND owner) {
    // The owner is modal. Reuse an unfinished read if the dialog is dismissed
    // and reopened quickly, rather than running multiple CLI processes.
    static std::shared_ptr<NetBirdRead> inFlight;
    static bool showing = false;
    if (showing) return;
    bool finished = false;
    if (inFlight) {
        std::unique_lock lock(inFlight->mutex, std::try_to_lock);
        finished = lock.owns_lock() && inFlight->result.has_value();
    }
    if (!inFlight || finished) {
        inFlight = std::make_shared<NetBirdRead>();
        std::thread([worker = inFlight] {
            auto result = tv::readNetBird();
            std::lock_guard lock(worker->mutex);
            worker->result = std::move(result);
        }).detach();
    }

    NetBirdDialog state{inFlight, std::nullopt, 0};
    const TASKDIALOG_BUTTON buttons[] = {{kNetBirdPrevious, L"Previous"}, {kNetBirdNext, L"Next"}};
    TASKDIALOGCONFIG cfg{};
    cfg.cbSize = sizeof cfg;
    cfg.hwndParent = owner;
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW | TDF_CALLBACK_TIMER;
    cfg.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    cfg.pszWindowTitle = L"TailRemote - NetBird";
    cfg.pszMainInstruction = L"NetBird network status";
    cfg.pszContent = L"Reading the locally installed NetBird client...";
    cfg.pszFooter = L"Read-only snapshot (up to 512 peers). Not verified as TailRemote hosts.";
    cfg.cButtons = ARRAYSIZE(buttons);
    cfg.pButtons = buttons;
    cfg.nDefaultButton = IDCLOSE;
    cfg.cxWidth = 320;
    cfg.pfCallback = netBirdDialogCallback;
    cfg.lpCallbackData = reinterpret_cast<LONG_PTR>(&state);
    showing = true;
    const auto hr = TaskDialogIndirect(&cfg, nullptr, nullptr, nullptr);
    showing = false;
    if (FAILED(hr)) {
        MessageBoxW(owner, L"Could not open the NetBird status dialog. Try 'tailremote netbird'.",
                    L"TailRemote - NetBird", MB_ICONWARNING);
    }
}

std::wstring toLowerCopy(std::wstring_view s) {
    std::wstring out(s);
    for (auto &ch : out)
        ch = towlower(ch);
    return out;
}

bool focusExistingPeerWindow(const std::wstring &peerName) {
    if (peerName.empty())
        return false;
    struct FindCtx {
        HWND self;
        std::wstring needle;
        HWND found = nullptr;
    } ctx{window, toLowerCopy(peerName), nullptr};

    EnumWindows(
        [](HWND hwnd, LPARAM lp) -> BOOL {
            auto *c = reinterpret_cast<FindCtx *>(lp);
            if (hwnd == c->self || !IsWindowVisible(hwnd))
                return TRUE;
            int len = GetWindowTextLengthW(hwnd);
            if (len <= 0)
                return TRUE;
            std::wstring title(size_t(len) + 1, L'\0');
            int got = GetWindowTextW(hwnd, title.data(), len + 1);
            if (got <= 0)
                return TRUE;
            title.resize(size_t(got));
            auto lower = toLowerCopy(title);
            const std::wstring prefix = c->needle + L" \u00B7 ";
            const std::wstring tightPrefix = c->needle + L" \u00B7";
            if (lower.find(L"tailremote") != std::wstring::npos &&
                (lower.rfind(prefix, 0) == 0 || lower.rfind(tightPrefix, 0) == 0)) {
                c->found = hwnd;
                return FALSE;
            }
            return TRUE;
        },
        reinterpret_cast<LPARAM>(&ctx));

    if (!ctx.found)
        return false;
    if (IsIconic(ctx.found))
        ShowWindow(ctx.found, SW_RESTORE);
    SetForegroundWindow(ctx.found);
    return true;
}
std::wstring findAppPathExe(const wchar_t *exeName) {
    std::wstring subkey = L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\";
    subkey += exeName;
    const HKEY kRoots[] = {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    for (HKEY root : kRoots) {
        wchar_t buf[MAX_PATH]{};
        DWORD sz = sizeof(buf);
        if (RegGetValueW(root, subkey.c_str(), nullptr, RRF_RT_REG_SZ, nullptr, buf, &sz) == ERROR_SUCCESS &&
            buf[0] != L'\0') {
            std::wstring path = normalizeExePath(buf);
            if (!path.empty() && tv::fs::exists(path))
                return path;
        }
    }
    return {};
}

std::wstring findInKnownFolders(std::initializer_list<KNOWNFOLDERID> folders,
                                std::initializer_list<const wchar_t *> relPaths) {
    for (const wchar_t *rel : relPaths) {
        for (const auto &folderId : folders) {
            PWSTR folder = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(folderId, 0, nullptr, &folder)) && folder) {
                auto candidate = tv::fs::join(folder, rel);
                CoTaskMemFree(folder);
                if (tv::fs::exists(candidate))
                    return candidate;
            }
        }
    }
    return {};
}

std::wstring findInstalledBrowser(BrowserFamily family) {
    switch (family) {
    case BrowserFamily::Chrome:
        if (auto p = findAppPathExe(L"chrome.exe"); !p.empty() && isRecognizedChromiumAppModeExe(p))
            return p;
        return findInKnownFolders(
            {FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_LocalAppData},
            {L"Google\\Chrome\\Application\\chrome.exe",
             L"Google\\Chrome Beta\\Application\\chrome.exe",
             L"Google\\Chrome Dev\\Application\\chrome.exe",
             L"Google\\Chrome SxS\\Application\\chrome.exe"});
    case BrowserFamily::Edge:
        if (auto p = findAppPathExe(L"msedge.exe"); !p.empty())
            return p;
        return findInKnownFolders(
            {FOLDERID_ProgramFilesX86, FOLDERID_ProgramFiles, FOLDERID_LocalAppData},
            {L"Microsoft\\Edge\\Application\\msedge.exe",
             L"Microsoft\\Edge Beta\\Application\\msedge.exe",
             L"Microsoft\\Edge Dev\\Application\\msedge.exe",
             L"Microsoft\\Edge SxS\\Application\\msedge.exe"});
    case BrowserFamily::Brave:
        if (auto p = findAppPathExe(L"brave.exe"); !p.empty())
            return p;
        return findInKnownFolders(
            {FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_LocalAppData},
            {L"BraveSoftware\\Brave-Browser\\Application\\brave.exe",
             L"BraveSoftware\\Brave-Browser-Beta\\Application\\brave.exe",
             L"BraveSoftware\\Brave-Browser-Nightly\\Application\\brave.exe"});
    case BrowserFamily::Chromium:
        if (auto p = findAppPathExe(L"chromium.exe"); !p.empty())
            return p;
        return findInKnownFolders(
            {FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86},
            {L"Chromium\\Application\\chrome.exe",
             L"Chromium\\Application\\chromium.exe"});
    case BrowserFamily::Helium:
        if (auto p = findAppPathExe(L"helium.exe"); !p.empty())
            return p;
        return findInKnownFolders(
            {FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86},
            {L"imput\\Helium\\Application\\helium.exe",
             L"imput\\Helium\\Application\\chrome.exe",
             L"Helium\\Application\\helium.exe",
             L"Helium\\Application\\chrome.exe"});
    case BrowserFamily::Vivaldi:
        if (auto p = findAppPathExe(L"vivaldi.exe"); !p.empty())
            return p;
        return findInKnownFolders(
            {FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86},
            {L"Vivaldi\\Application\\vivaldi.exe"});
    }
    return {};
}

std::wstring queryDefaultHttpsExe() {
    wchar_t browser[MAX_PATH]{};
    DWORD len = ARRAYSIZE(browser);
    if (SUCCEEDED(AssocQueryStringW(ASSOCF_IS_PROTOCOL, ASSOCSTR_EXECUTABLE, L"https", nullptr, browser, &len)) &&
        len > 0) {
        std::wstring clean = normalizeExePath(browser);
        if (!clean.empty() && tv::fs::exists(clean))
            return clean;
    }
    return {};
}
} // namespace
LRESULT CALLBACK hoverProc(HWND w, UINT msg, WPARAM a, LPARAM b, UINT_PTR subclassId, DWORD_PTR) {
    if (msg == WM_ERASEBKGND)
        return 1;
    if (msg == WM_MOUSEMOVE && hotButton != w) {
        auto old = hotButton;
        hotButton = w;
        if (old)
            InvalidateRect(old, nullptr, FALSE);
        TRACKMOUSEEVENT track{sizeof track, TME_LEAVE, w, 0};
        TrackMouseEvent(&track);
        InvalidateRect(w, nullptr, FALSE);
    }
    if ((msg == WM_MOUSELEAVE || msg == WM_NCDESTROY) && hotButton == w) {
        hotButton = nullptr;
        if (msg == WM_MOUSELEAVE)
            InvalidateRect(w, nullptr, FALSE);
    }
    if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(w, hoverProc, subclassId);
    }
    return DefSubclassProc(w, msg, a, b);
}

void refresh() {
    if (busy || IsIconic(window))
        return;
    busy = true;
    auto change = pending;
    pending.reset();
    HWND owner = window;
    std::thread([owner, change] {
        auto result = std::make_unique<Snapshot>(fetch(change));
        if (PostMessageW(owner, fetched, change.has_value(), (LPARAM)result.get()))
            result.release();
    }).detach();
}

std::wstring currentDirectShareUrl() {
    if (model.directAddresses.empty())
        return {};
    int idx = std::clamp(directAddrIndex, 0, int(model.directAddresses.size()) - 1);
    const auto &a = model.directAddresses[idx];
    return a.shareUrl.empty() ? a.url : a.shareUrl;
}

std::wstring currentDirectQrUrl() {
    if (model.directAddresses.empty())
        return {};
    int idx = std::clamp(directAddrIndex, 0, int(model.directAddresses.size()) - 1);
    const auto &a = model.directAddresses[idx];
    if (!a.qrUrl.empty())
        return a.qrUrl;
    return a.shareUrl.empty() ? a.url : a.shareUrl;
}

void copyTextToClipboard(const std::wstring &text, UINT timerId, UINT durationMs) {
    if (text.empty())
        return;
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    auto mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        if (auto p = GlobalLock(mem)) {
            memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            if (OpenClipboard(window)) {
                bool ok = EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, mem);
                CloseClipboard();
                if (ok) {
                    if (timerId == 2)
                        tsCopied = true;
                    if (timerId == 4)
                        directCopied = true;
                    if (timerId == 12)
                        tsAiCopied = true;
                    if (timerId == 13)
                        dirAiCopied = true;
                    if (timerId == 15)
                        nbCopied = true;
                    if (timerId) {
                        SetTimer(window, timerId, durationMs, nullptr);
                        render();
                    }
                    return;
                }
            }
        }
        GlobalFree(mem);
    }
    MessageBoxW(window, T(tv::i18n::Key::ErrClipboardBusy).c_str(), T(tv::i18n::Key::AppTitle).c_str(),
                MB_ICONINFORMATION);
}

static std::wstring redactTokens(const std::wstring &input) {
    std::wstring out;
    out.reserve(input.size());
    auto isWord = [](wchar_t c) {
        return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'_';
    };
    auto isDelim = [](wchar_t c) {
        return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == L'&' || c == L'\'' || c == L'"' ||
               c == L'`' || c == L',' || c == L';' || c == L')' || c == L']';
    };
    const size_t n = input.size();
    for (size_t i = 0; i < n;) {
        bool boundary = (i == 0) || !isWord(input[i - 1]);
        if (boundary && i + 6 <= n &&
            (input[i] == L't' || input[i] == L'T') &&
            (input[i + 1] == L'o' || input[i + 1] == L'O') &&
            (input[i + 2] == L'k' || input[i + 2] == L'K') &&
            (input[i + 3] == L'e' || input[i + 3] == L'E') &&
            (input[i + 4] == L'n' || input[i + 4] == L'N') &&
            input[i + 5] == L'=') {
            out += L"token=<redacted>";
            i += 6;
            while (i < n && !isDelim(input[i])) ++i;
            continue;
        }
        out.push_back(input[i++]);
    }
    return out;
}

void copyAiPrompt(const std::wstring &context, const std::wstring &rawError, const std::wstring &status,
                  UINT timerId) {
    const bool isZh = (appliedLanguage == "zh-Hans" || appliedLanguage == "zh-Hant");
    const std::wstring ver = tv::i18n::toWide(
        model.updateCurrent.empty() ? tv::updater::currentVersion() : model.updateCurrent);
    const std::wstring cleanCtx = redactTokens(context);
    const std::wstring cleanErr = redactTokens(rawError);
    const std::wstring cleanStatus = redactTokens(status);
    std::wstring prompt;
    if (isZh) {
        prompt = L"参考 https://tailremote.com/SKILL.md 排查以下问题：\r\n"
                 L"平台: Windows\r\n"
                 L"版本: " + ver + L"\r\n"
                 L"场景: " + cleanCtx + L"\r\n"
                 L"错误: " + cleanErr + L"\r\n"
                 L"状态: " + cleanStatus;
    } else {
        prompt = L"Troubleshoot this issue using https://tailremote.com/SKILL.md:\r\n"
                 L"Platform: Windows\r\n"
                 L"Version: " + ver + L"\r\n"
                 L"Context: " + cleanCtx + L"\r\n"
                 L"Error: " + cleanErr + L"\r\n"
                 L"Status: " + cleanStatus;
    }
    copyTextToClipboard(prompt, timerId, 2000);
}

void copy() { copyTextToClipboard(model.url, 2); }

void pumpDirectToggleQueue() {
    if (directToggleInFlight || !desiredDirectEnabled.has_value())
        return;
    bool target = *desiredDirectEnabled;
    desiredDirectEnabled.reset();
    directToggleInFlight = true;
    HWND owner = window;
    std::thread([owner, target] {
        auto doc = tv::MutJsonDoc::object();
        doc.root().set("enabled", target);
        auto err = updateDirect(doc.dump());
        auto *ptr = err ? new std::wstring(*err) : nullptr;
        if (!PostMessageW(owner, directToggleStepDone, target ? 1 : 0, (LPARAM)ptr))
            delete ptr;
    }).detach();
}

void toggleDirectOptimistic(bool next) {
    model.directEnabled = next;
    model.directError.clear();
    desiredDirectEnabled = next;
    if (!next && portWindow)
        DestroyWindow(portWindow);
    render();
    pumpDirectToggleQueue();
}

void toggleNetBirdControl() {
    // Optimistic: the switch moves at once; the host's answer follows.
    const bool next = desiredNetBirdEnabled.value_or(!model.netbirdEnabled);
    desiredNetBirdEnabled = next;
    model.netbirdEnabled = next;
    render();
    if (netbirdToggleInFlight)
        return; // netbirdDone sends the latest wish when the request returns.
    netbirdToggleInFlight = true;
    HWND owner = window;
    std::thread([owner, next] {
        auto err = updateNetBirdControl(next);
        auto *ptr = err ? new std::wstring(*err) : nullptr;
        if (!PostMessageW(owner, netbirdDone, next ? 1 : 0, (LPARAM)ptr))
            delete ptr;
    }).detach();
}

void showNetBirdDevices(HWND owner) {
    // TailRemote hosts that answered on NetBird. A choice opens the browser
    // at that host's NetBird address; nothing is sent until then.
    std::vector<NetBirdPeerRow> hosts;
    size_t others = 0;
    for (const auto &p : model.netbirdPeers) {
        if (p.tailremote && !p.url.empty())
            hosts.push_back(p);
        else
            ++others;
    }
    constexpr size_t kMax = 20;
    if (hosts.size() > kMax)
        hosts.resize(kMax);
    std::vector<std::wstring> labels;
    labels.reserve(hosts.size());
    for (const auto &h : hosts)
        labels.push_back((h.name.empty() ? h.ip : h.name) + L"\n" + h.ip);
    std::vector<TASKDIALOG_BUTTON> buttons;
    for (size_t i = 0; i < hosts.size(); ++i)
        buttons.push_back({int(1000 + i), labels[i].c_str()});
    std::wstring content = hosts.empty()
        ? L"No TailRemote device found on NetBird yet. Turn on NetBird in TailRemote on the other PC, then wait a few seconds."
        : L"Choose a device to control it in your browser.";
    if (others)
        content += L"\n" + std::to_wstring(others) + L" other NetBird peer(s) online without TailRemote.";
    TASKDIALOGCONFIG cfg{};
    cfg.cbSize = sizeof cfg;
    cfg.hwndParent = owner;
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW |
                  (hosts.empty() ? 0 : TDF_USE_COMMAND_LINKS);
    cfg.dwCommonButtons = TDCBF_CLOSE_BUTTON;
    cfg.pszWindowTitle = L"TailRemote - NetBird";
    cfg.pszMainInstruction = L"TailRemote devices on NetBird";
    cfg.pszContent = content.c_str();
    cfg.pszFooter = L"Any NetBird peer allowed by your NetBird access rules can open this PC.";
    cfg.cButtons = UINT(buttons.size());
    cfg.pButtons = buttons.empty() ? nullptr : buttons.data();
    cfg.nDefaultButton = IDCLOSE;
    cfg.cxWidth = 300;
    int choice = 0;
    if (FAILED(TaskDialogIndirect(&cfg, &choice, nullptr, nullptr)))
        return;
    if (choice < 1000 || size_t(choice - 1000) >= hosts.size())
        return;
    // The host builds http://<NetBird IPv4>:7445/. Open nothing else.
    const std::wstring &url = hosts[size_t(choice - 1000)].url;
    const std::wstring prefix = L"http://";
    if (url.rfind(prefix, 0) != 0 || url.size() > 32 ||
        url.find_first_not_of(L"0123456789.:/", prefix.size()) != std::wstring::npos)
        return;
    openUrl(url, /*appMode=*/true);
}

void sendDirectAction(std::string payload) {
    HWND owner = window;
    std::thread([owner, payload = std::move(payload)] {
        auto err = updateDirect(payload);
        auto *ptr = err ? new std::wstring(*err) : nullptr;
        if (!PostMessageW(owner, directDone, 0, (LPARAM)ptr))
            delete ptr;
    }).detach();
}


void beginDiscovery(bool background) {
    if (discovering || IsIconic(window))
        return;
    if (background && model.url.empty() && model.directEnabled)
        return;
    discovering = true;
    const bool progressive = peers.empty();
    auto owner = window;
    std::thread([owner, progressive] {
        size_t seen = 0;
        for (int iter = 0; iter < 32; ++iter) {
            if (!IsWindow(owner)) return;
            auto res = discover(progressive, seen);
            if (!res) {
                auto payload = std::make_unique<std::optional<std::vector<Peer>>>(std::nullopt);
                if (PostMessageW(owner, discovered, 1, (LPARAM)payload.get()))
                    payload.release();
                return;
            }
            const bool done = !progressive || res->complete;
            seen = res->peers.size();
            auto payload = std::make_unique<std::optional<std::vector<Peer>>>(std::move(res->peers));
            if (PostMessageW(owner, discovered, done ? 1 : 0, (LPARAM)payload.get()))
                payload.release();
            if (done) return;
        }
        auto fallback = std::make_unique<std::optional<std::vector<Peer>>>(std::nullopt);
        if (PostMessageW(owner, discovered, 1, (LPARAM)fallback.get()))
            fallback.release();
    }).detach();
}

void showPeers(std::optional<std::vector<Peer>> &result, bool complete) {
    if (!complete) {
        if (!result || result->size() <= peers.size())
            return;
        stalePeers = false;
        peers = std::move(*result);
        render(true);
        return;
    }
    const bool prevStale = stalePeers;
    stalePeers = !result;
    bool changed = (stalePeers != prevStale);
    if (result && *result != peers) {
        changed = true;
        std::wstring dns = (focused >= FirstPeer && size_t(focused - FirstPeer) < peers.size())
            ? peers[focused - FirstPeer].dns
            : L"";
        peers = std::move(*result);
        if (focused >= FirstPeer) {
            auto peer = std::find_if(peers.begin(), peers.end(), [&](const Peer &p) { return p.dns == dns; });
            focused = peer == peers.end() ? Login : FirstPeer + int(peer - peers.begin());
        }
        if (hovered >= FirstPeer) hovered = 0;
        if (pressedControl >= FirstPeer) pressedControl = 0;
        pressedPeerRelay = -1;
        pressedPeerName = -1;
    }
    render(changed);
}

bool openUrl(const std::wstring &url, bool appMode) {
    const std::wstring defaultExe = queryDefaultHttpsExe();
    if (appMode) {
        if (auto browser = resolveAppModeBrowser(defaultExe, findInstalledBrowser); !browser.empty()) {
            const std::wstring arg = L"--app=" + url;
            if ((INT_PTR)ShellExecuteW(window, L"open", browser.c_str(), arg.c_str(), nullptr, SW_SHOWNORMAL) > 32)
                return true;
        }
    }
    if (!defaultExe.empty() && !isSystemUrlWrapperExe(defaultExe)) {
        const std::wstring arg = L"\"" + url + L"\"";
        if ((INT_PTR)ShellExecuteW(window, L"open", defaultExe.c_str(), arg.c_str(), nullptr, SW_SHOWNORMAL) > 32)
            return true;
    }
    return (INT_PTR)ShellExecuteW(window, nullptr, url.c_str(), nullptr, nullptr, SW_SHOWNORMAL) > 32;
}

void connectPeer(size_t i) {
    if (i >= peers.size())
        return;
    const ULONGLONG now = GetTickCount64();
    if (isPeerConnecting(peers[i].dns))
        return;
    auto armCooldown = [&](ULONGLONG ms) {
        connectingPeers[peers[i].dns] = GetTickCount64() + ms;
        ULONGLONG nextExpiry = 0;
        const ULONGLONG cur = GetTickCount64();
        for (const auto &kv : connectingPeers) {
            if (kv.second > cur && (nextExpiry == 0 || kv.second < nextExpiry))
                nextExpiry = kv.second;
        }
        if (nextExpiry > cur)
            SetTimer(window, 9, UINT(nextExpiry - cur + 50), nullptr);
        invalidateControl(FirstPeer + int(i));
    };
    if (focusExistingPeerWindow(peers[i].name)) {
        armCooldown(600);
        return;
    }
    auto url = L"https://" + peers[i].dns + L":7443";
    if (openUrl(url, /*appMode=*/true)) {
        armCooldown(3000);
    } else {
        MessageBoxW(window, T(tv::i18n::Key::ErrOpenBrowser).c_str(), T(tv::i18n::Key::AppTitle).c_str(),
                    MB_ICONWARNING);
    }
}

void wakePeerAt(size_t i) {
    if (i >= peers.size()) return;
    const auto &peer = peers[i];
    if (peer.available || !peer.canWake) return;
    const std::wstring key = peerFeedbackKey(peer);
    if (wakingPeers.count(key)) return;
    wakingPeers[key] = true;
    peerWakeFeedback.erase(key);
    invalidateControl(FirstPeer + int(i));

    const std::string peerQuery = !peer.id.empty() ? peer.id : (!peer.dns.empty() ? utf8(peer.dns) : peer.mac);
    HWND owner = window;
    std::string lang = model.language;
    std::thread([owner, key, peerQuery, lang] {
        auto res = panel::wakePeer(peerQuery);
        auto payload = std::make_unique<WakeDonePayload>();
        payload->key = key;
        payload->ok = res.ok;
        if (res.ok) {
            auto host = res.via.empty()
                ? tv::i18n::tr(lang, tv::i18n::Key::ThisPc)
                : tv::i18n::toWide(res.via);
            payload->text = tv::i18n::format(tv::i18n::tr(lang, tv::i18n::Key::DeviceWakeSentViaFmt), L"{host}", host);
        } else {
            const bool noRelay = res.error.find("no online TailRemote peer") != std::string::npos
                || res.error.find("Not on ") != std::string::npos;
            payload->text = tv::i18n::tr(lang, noRelay ? tv::i18n::Key::DeviceWakeNoRelay : tv::i18n::Key::DeviceWakeFailed);
        }
        if (!PostMessageW(owner, wakeDone, 0, reinterpret_cast<LPARAM>(payload.get()))) {
            return;
        }
        payload.release();
    }).detach();
}

void activate(int id) {
    if (!id || !controls[id].visible || !controls[id].enabled) return;
    if (id >= FirstPeer) {
        size_t idx = size_t(id - FirstPeer);
        if (idx < peers.size() && !peers[idx].available) {
            wakePeerAt(idx);
        } else {
            connectPeer(idx);
        }
        return;
    }
    switch (id) {
    case RemoteUnlock: {
        bool enable = !model.remoteUnlock;
        serviceBusy = true;
        render();
        HWND owner = window;
        std::thread([owner, enable] {
            wchar_t selfPath[MAX_PATH]{};
            GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
            auto hostExe = tv::fs::join(tv::fs::parentPath(selfPath), L"TailRemote.exe");
            SHELLEXECUTEINFOW sei{sizeof sei};
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.hwnd = owner;
            sei.lpVerb = L"runas";
            sei.lpFile = hostExe.c_str();
            sei.lpParameters = enable ? L"--install-service" : L"--uninstall-service";
            sei.nShow = SW_HIDE;
            DWORD err = 0;
            if (!ShellExecuteExW(&sei)) {
                err = GetLastError();
            } else if (sei.hProcess) {
                WaitForSingleObject(sei.hProcess, 15000);
                DWORD code = 1;
                if (GetExitCodeProcess(sei.hProcess, &code) && code != 0)
                    err = code;
                CloseHandle(sei.hProcess);
            }
            PostMessageW(owner, serviceDone, enable ? 1 : 0, LPARAM(err));
        }).detach();
        return;
    }
    case WinMinBtn: {
        ShowWindow(window, SW_MINIMIZE);
        return;
    }
    case WinCloseBtn: {
        PostMessageW(window, WM_CLOSE, 0, 0);
        return;
    }
    case TsOpenConsole: {
        if (!openUrl(L"https://login.tailscale.com/admin/dns")) {
            MessageBoxW(window, T(tv::i18n::Key::ErrOpenBrowser).c_str(), T(tv::i18n::Key::AppTitle).c_str(),
                        MB_ICONWARNING);
        }
        return;
    }
    case TsCopyAiBtn: {
        if (!model.networkError.empty()) {
            std::wstring st = L"reachable=" + std::wstring(model.reachable ? L"true" : L"false") +
                              L", directEnabled=" + std::wstring(model.directEnabled ? L"true" : L"false") +
                              L", directPort=" + std::to_wstring(model.directPort);
            copyAiPrompt(L"Tailscale host setup", model.networkError, st, 12);
        }
        return;
    }
    case DirCopyAiBtn: {
        if (!model.directError.empty()) {
            std::wstring st = L"enabled=" + std::wstring(model.directEnabled ? L"true" : L"false") +
                              L", port=" + std::to_wstring(model.directPort) +
                              L", interfaces=" + std::to_wstring(model.directAddresses.size());
            copyAiPrompt(L"Direct Network (port " + std::to_wstring(model.directPort) + L")",
                         model.directError, st, 13);
        }
        return;
    }
    case NetBirdInfo:
        showNetBirdStatus(window);
        return;
    case FooterVersion: {
        const bool isInFlight = dialogs.updateApplyBusy || model.updateState == "downloading" ||
                                model.updateState == "verifying" || model.updateState == "installing";
        if (isInFlight) return;
        if (model.updateState == "available") {
            promptAvailableUpdate();
        } else if (model.updateState == "error") {
            startUpdateInstall();
        } else {
            startUpdateCheck(true);
        }
        return;
    }
    case TabTailscale:
    case TabDirect:
    case TabNetBird: {
        ShareTab next = id == TabDirect    ? ShareTab::Direct
                      : id == TabNetBird   ? ShareTab::NetBird
                                           : ShareTab::Tailscale;
        if (shareTab != next) {
            shareTab = next;
            saveShareTab(shareTab);
            if (portWindow)
                DestroyWindow(portWindow);
            render();
        }
        return;
    }
    case DirToggle: {
        toggleDirectOptimistic(!model.directEnabled);
        return;
    }
    case NbToggle: {
        desiredNetBirdEnabled = !model.netbirdEnabled;
        toggleNetBirdControl();
        return;
    }
    case NbCopyBtn: {
        copyTextToClipboard(model.netbirdUrl, 15);
        return;
    }
    case NbDevicesBtn: {
        showNetBirdDevices(window);
        return;
    }
    case DirPortPill: {
        openPortPopover();
        return;
    }
    case DirAddrCombo: {
        std::vector<PopupMenuItem> items;
        for (size_t i = 0; i < model.directAddresses.size(); ++i) {
            items.push_back({UINT(3000 + i), model.directAddresses[i].label, int(i) == directAddrIndex, false});
        }
        RECT r = controlScreenRect(DirAddrCombo);
        UINT choice = showPopupMenu(window, r.left, r.bottom + px(4), items);
        if (!window || !IsWindow(window))
            return;
        if (choice >= 3000 && choice < 3000 + model.directAddresses.size()) {
            directAddrIndex = int(choice - 3000);
            render();
        }
        return;
    }
    case DirCopyBtn: {
        copyTextToClipboard(currentDirectShareUrl(), 4);
        return;
    }
    case DirResetBtn: {
        auto doc = tv::MutJsonDoc::object();
        doc.root().set("rotateToken", true);
        sendDirectAction(doc.dump());
        return;
    }
    case Login: {
        pending = !model.login;
        settingsBusy = true;
        render();
        refresh();
        return;
    }
    case Copy: copy(); return;
    }
}

} // namespace panel_ui
