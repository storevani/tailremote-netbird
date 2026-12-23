#include "NetBird.h"
#include "WinFs.h"
#include <windows.h>
#include <shlobj.h>
#include <algorithm>
#include <vector>

namespace tv {
namespace {
constexpr ULONGLONG kTimeoutMs = 3500;

struct Handle {
    HANDLE value = nullptr;
    ~Handle() { close(); }
    bool valid() const { return value && value != INVALID_HANDLE_VALUE; }
    void close() {
        if (valid()) CloseHandle(value);
        value = nullptr;
    }
};

struct AttributeList {
    std::vector<unsigned char> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    ~AttributeList() { if (list) DeleteProcThreadAttributeList(list); }
    bool handles(HANDLE* array, size_t size) {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        if (!bytes) return false;
        storage.resize(bytes);
        auto attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        if (!InitializeProcThreadAttributeList(attrs, 1, 0, &bytes)) return false;
        list = attrs;
        return UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                         array, size, nullptr, nullptr) != FALSE;
    }
};

std::wstring trustedNetBirdDirectory() {
    // Deliberately support only the protected default x64 MSI location.
    // Never search PATH, per-user installs, service paths or reparse points.
    PWSTR programFiles = nullptr;
    auto hr = SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &programFiles);
    std::wstring base;
    if (SUCCEEDED(hr) && programFiles) base = programFiles;
    CoTaskMemFree(programFiles);
    if (base.empty()) return {};
    auto dir = fs::join(base, L"Netbird");
    DWORD attributes = GetFileAttributesW(dir.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return {};
    auto exe = fs::join(dir, L"netbird.exe");
    attributes = GetFileAttributesW(exe.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return {};
    return dir;
}

std::wstring childEnvironment() {
    wchar_t path[MAX_PATH]{};
    const UINT len = GetSystemWindowsDirectoryW(path, MAX_PATH);
    if (!len || len >= MAX_PATH) return {};
    // The CLI binds flags from environment variables. Do not pass NB_* or
    // other caller-controlled values that can change this fixed status call.
    std::wstring result = std::wstring(L"SystemRoot=") + path;
    result.push_back(L'\0');
    result.append(L"WINDIR=").append(path);
    result.push_back(L'\0');  // wstring's terminator makes this double-NUL.
    return result;
}

NetBirdState runStatus(const std::wstring& directory, std::string& output) {
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    Handle reader, writer;
    if (!CreatePipe(&reader.value, &writer.value, &inherit, 0) ||
        !SetHandleInformation(reader.value, HANDLE_FLAG_INHERIT, 0)) {
        return NetBirdState::DaemonUnavailable;
    }
    Handle discard{CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (!discard.valid()) return NetBirdState::DaemonUnavailable;
    HANDLE inherited[]{writer.value, discard.value};
    AttributeList attrs;
    if (!attrs.handles(inherited, sizeof(inherited))) return NetBirdState::DaemonUnavailable;

    // Also kills descendants on return.
    Handle job{CreateJobObjectW(nullptr, nullptr)};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job.valid() || !SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
                                                  &limits, sizeof(limits))) {
        return NetBirdState::DaemonUnavailable;
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = discard.value;
    startup.StartupInfo.hStdOutput = writer.value;
    startup.StartupInfo.hStdError = discard.value;
    startup.lpAttributeList = attrs.list;
    PROCESS_INFORMATION pi{};
    auto exe = fs::join(directory, L"netbird.exe");
    auto cmd = L"\"" + exe + L"\" status --json";
    auto env = childEnvironment();
    if (env.empty() || !CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT |
            CREATE_SUSPENDED, env.data(), directory.c_str(), &startup.StartupInfo, &pi)) {
        return NetBirdState::DaemonUnavailable;
    }
    Handle process{pi.hProcess}, thread{pi.hThread};
    writer.close();
    if (!AssignProcessToJobObject(job.value, process.value)) {
        TerminateProcess(process.value, 1);  // It has not started.
        return NetBirdState::DaemonUnavailable;
    }
    const auto end = GetTickCount64() + kTimeoutMs;
    if (ResumeThread(thread.value) == DWORD(-1)) return NetBirdState::DaemonUnavailable;

    for (;;) {
        if (GetTickCount64() >= end) return NetBirdState::TimedOut;
        DWORD available = 0;
        if (!PeekNamedPipe(reader.value, nullptr, 0, nullptr, &available, nullptr)) {
            if (GetLastError() != ERROR_BROKEN_PIPE) return NetBirdState::DaemonUnavailable;
            const auto now = GetTickCount64();
            if (now >= end) return NetBirdState::TimedOut;
            const auto result = WaitForSingleObject(process.value, DWORD(end - now));
            if (result == WAIT_TIMEOUT) return NetBirdState::TimedOut;
            if (result != WAIT_OBJECT_0) return NetBirdState::DaemonUnavailable;
            break;
        }
        if (available) {
            if (available > kNetBirdStatusMaxBytes - output.size()) {
                return NetBirdState::OutputTooLarge;
            }
            char bytes[4096];
            DWORD read = 0;
            if (!ReadFile(reader.value, bytes, std::min<DWORD>(available, sizeof(bytes)), &read, nullptr) ||
                !read) return NetBirdState::DaemonUnavailable;
            output.append(bytes, read);
        } else {
            const auto result = WaitForSingleObject(process.value, 15);
            if (result == WAIT_FAILED) return NetBirdState::DaemonUnavailable;
            if (result == WAIT_OBJECT_0) {
                // Drain output that arrived after the first peek.
                if (!PeekNamedPipe(reader.value, nullptr, 0, nullptr, &available, nullptr)) {
                    if (GetLastError() != ERROR_BROKEN_PIPE) return NetBirdState::DaemonUnavailable;
                    break;
                }
                if (!available) break;
            }
        }
    }
    DWORD exitCode = 1;
    if (!GetExitCodeProcess(process.value, &exitCode) || exitCode != 0) {
        return NetBirdState::DaemonUnavailable;
    }
    return NetBirdState::Unknown;  // Successfully collected; parser establishes actual state.
}
}  // namespace

NetBirdStatus readNetBird() {
    auto directory = trustedNetBirdDirectory();
    if (directory.empty()) return {NetBirdState::NotInstalled, {}, {}, {}, {}};
    std::string output;
    auto state = runStatus(directory, output);
    if (state != NetBirdState::Unknown) return {state, {}, {}, {}, {}};
    return parseNetBirdStatus(output);
}
}  // namespace tv
