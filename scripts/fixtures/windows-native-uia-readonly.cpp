#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <ole2.h>
#include <UIAutomation.h>
#include <wtsapi32.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

// Diagnostic only. No UI patterns are acquired or executed, and no input,
// desktop, registry, policy, process, or logon state is modified.
namespace {
constexpr unsigned MaxNodes = 128, MaxDepth = 12;
constexpr DWORD ProviderTimeoutMs = 1000;
constexpr ULONGLONG DeadlineMs = 20000;
struct Failure { const char* stage; HRESULT code; };
void need(bool ok, const char* stage) {
    if (!ok) { const DWORD error = GetLastError(); throw Failure{stage, HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA)}; }
}
void check(HRESULT hr, const char* stage) { if (FAILED(hr)) throw Failure{stage, hr}; }
template<class T> struct Com {
    T* p = nullptr;
    Com() = default;
    ~Com() { if (p) p->Release(); }
    Com(const Com&) = delete;
    Com& operator=(const Com&) = delete;
    Com(Com&& other) noexcept : p(other.p) { other.p = nullptr; }
    Com& operator=(Com&& other) noexcept { if (p) p->Release(); p = other.p; other.p = nullptr; return *this; }
    T** out() { return &p; }
    T* operator->() const { return p; }
};
struct Handle {
    HANDLE h;
    explicit Handle(HANDLE value = nullptr) : h(value) {}
    ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
struct Variant {
    VARIANT v;
    HRESULT hr;
    Variant(IUIAutomationElement* element, PROPERTYID id) {
        VariantInit(&v); hr = element->GetCachedPropertyValueEx(id, TRUE, &v);
    }
    ~Variant() { VariantClear(&v); }
    Variant(const Variant&) = delete;
    bool integer() const { return SUCCEEDED(hr) && v.vt == VT_I4; }
    bool boolean() const { return SUCCEEDED(hr) && v.vt == VT_BOOL; }
    std::string number() const { return integer() ? std::to_string(v.lVal) : "null"; }
    std::string flag() const { return boolean() ? (v.boolVal != VARIANT_FALSE ? "true" : "false") : "null"; }
};
struct Writer {
    Handle file;
    size_t written = 0;
    explicit Writer(const wchar_t* path) : file(CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)) {
        need(file.h != INVALID_HANDLE_VALUE, "receipt_create_new");
    }
    void line(const std::string& value) {
        if (value.size() > 16384 || written + value.size() + 1 > 524288) throw Failure{"receipt_bound", E_BOUNDS};
        const auto bytes = value + "\n"; DWORD count = 0;
        need(WriteFile(file.h, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) && count == bytes.size(), "receipt_write");
        need(FlushFileBuffers(file.h) != FALSE, "receipt_flush"); written += bytes.size();
    }
};
std::wstring objectName(HANDLE handle) {
    wchar_t text[128]{}; DWORD size = 0;
    need(handle && GetUserObjectInformationW(handle, UOI_NAME, text, sizeof(text), &size), "desktop_name");
    return text;
}
void ordinaryDesktop() {
    need(objectName(GetProcessWindowStation()) == L"WinSta0", "station_guard");
    need(objectName(GetThreadDesktop(GetCurrentThreadId())) == L"Default", "thread_desktop_guard");
    HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    need(input != nullptr, "input_desktop_open");
    bool normal = false;
    try { normal = objectName(input) == L"Default"; } catch (...) { CloseDesktop(input); throw; }
    CloseDesktop(input); need(normal, "input_desktop_guard");
}
ULONGLONG created(HANDLE process) {
    FILETIME c{}, e{}, k{}, u{}; need(GetProcessTimes(process, &c, &e, &k, &u) != FALSE, "process_creation");
    return (static_cast<ULONGLONG>(c.dwHighDateTime) << 32) | c.dwLowDateTime;
}
std::vector<unsigned char> tokenUser(HANDLE process) {
    HANDLE raw = nullptr; need(OpenProcessToken(process, TOKEN_QUERY, &raw) != FALSE, "token_open"); Handle token(raw);
    DWORD size = 0; GetTokenInformation(token.h, TokenUser, nullptr, 0, &size);
    need(size > 0 && size <= 4096, "token_user_bound"); std::vector<unsigned char> bytes(size);
    need(GetTokenInformation(token.h, TokenUser, bytes.data(), size, &size) != FALSE, "token_user_read");
    return bytes;
}
DWORD integrity(HANDLE process) {
    HANDLE raw = nullptr; need(OpenProcessToken(process, TOKEN_QUERY, &raw) != FALSE, "integrity_open"); Handle token(raw);
    alignas(TOKEN_MANDATORY_LABEL) unsigned char bytes[4096]{}; DWORD size = 0;
    need(GetTokenInformation(token.h, TokenIntegrityLevel, bytes, sizeof(bytes), &size) != FALSE, "integrity_read");
    auto sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(bytes)->Label.Sid;
    need(IsValidSid(sid) != FALSE, "integrity_sid"); const UCHAR count = *GetSidSubAuthorityCount(sid);
    need(count > 0 && count <= 15, "integrity_bound"); return *GetSidSubAuthority(sid, count - 1);
}
struct Identity {
    HWND window;
    DWORD pid, session;
    ULONGLONG creation;
    WORD processMachine = 0, nativeMachine = 0, selfMachine = 0, selfNative = 0;
    DWORD selfIntegrity = 0, targetIntegrity = 0;
    void guard() const {
        ordinaryDesktop(); DWORD owner = 0, currentSession = 0, targetSession = 0;
        need(IsWindow(window) && IsWindowVisible(window) && !IsIconic(window) && GetForegroundWindow() == window, "window_guard");
        need(GetWindowThreadProcessId(window, &owner) != 0 && owner == pid, "window_owner_guard");
        need(ProcessIdToSessionId(GetCurrentProcessId(), &currentSession) && ProcessIdToSessionId(pid, &targetSession)
             && session != 0 && session == currentSession && session == targetSession, "session_guard");
        LPWSTR data = nullptr; DWORD size = 0;
        need(WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSConnectState, &data, &size) != FALSE, "session_state_read");
        const bool active = size >= sizeof(WTS_CONNECTSTATE_CLASS) && *reinterpret_cast<WTS_CONNECTSTATE_CLASS*>(data) == WTSActive;
        WTSFreeMemory(data); need(active, "active_session_guard");
        wchar_t cls[128]{}; need(GetClassNameW(window, cls, 128) > 0 && wcscmp(cls, L"Windows.UI.Core.CoreWindow") == 0, "window_class_guard");
        RECT rect{}; need(GetWindowRect(window, &rect) && rect.left == 0 && rect.top == 0
            && rect.right == GetSystemMetrics(SM_CXSCREEN) && rect.bottom == GetSystemMetrics(SM_CYSCREEN), "fullscreen_guard");
        Handle target(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)); need(target.h != nullptr, "target_open");
        need(created(target.h) == creation, "target_creation_guard");
        wchar_t image[32768]{}; DWORD length = 32768;
        need(QueryFullProcessImageNameW(target.h, 0, image, &length) != FALSE, "target_image_read");
        wchar_t system[32768]{}; const UINT systemLength = GetSystemDirectoryW(system, 32768);
        need(systemLength > 0 && systemLength < 32768, "system_directory_read");
        const std::wstring expected = std::wstring(system) + L"\\WWAHost.exe";
        need(_wcsicmp(image, expected.c_str()) == 0, "target_system_image_guard");
    }
    void initialize() {
        guard(); Handle target(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)); need(target.h != nullptr, "target_open");
        need(IsWow64Process2(GetCurrentProcess(), &selfMachine, &selfNative) && IsWow64Process2(target.h, &processMachine, &nativeMachine), "architecture_read");
        need(selfMachine == IMAGE_FILE_MACHINE_UNKNOWN && selfNative == IMAGE_FILE_MACHINE_ARM64
            && processMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_ARM64, "native_arm64_guard");
        auto selfUser = tokenUser(GetCurrentProcess()), targetUser = tokenUser(target.h);
        const PSID a = reinterpret_cast<TOKEN_USER*>(selfUser.data())->User.Sid, b = reinterpret_cast<TOKEN_USER*>(targetUser.data())->User.Sid;
        need(IsValidSid(a) && IsValidSid(b) && EqualSid(a, b), "same_user_guard");
        selfIntegrity = integrity(GetCurrentProcess()); targetIntegrity = integrity(target.h);
    }
    std::string json() const {
        std::ostringstream s;
        s << "{\"window\":" << reinterpret_cast<uintptr_t>(window) << ",\"pid\":" << pid << ",\"session\":" << session
          << ",\"creationFileTime\":\"" << creation << "\",\"processMachine\":" << processMachine << ",\"nativeMachine\":" << nativeMachine
          << ",\"helperPid\":" << GetCurrentProcessId() << ",\"helperProcessMachine\":" << selfMachine << ",\"helperNativeMachine\":" << selfNative
          << ",\"helperIntegrityRid\":" << selfIntegrity << ",\"targetIntegrityRid\":" << targetIntegrity
          << ",\"sameUser\":true,\"systemImage\":\"WWAHost.exe\",\"windowClass\":\"Windows.UI.Core.CoreWindow\",\"station\":\"WinSta0\",\"desktop\":\"Default\",\"inputDesktop\":\"Default\"}";
        return s.str();
    }
};
const char* publicName(const Variant& value) {
    if (FAILED(value.hr) || value.v.vt != VT_BSTR || value.v.bstrVal == nullptr) return "[unavailable]";
    const UINT length = SysStringLen(value.v.bstrVal); if (length > 4096) return "[redacted]";
    std::wstring text; bool pendingSpace = false;
    for (UINT i = 0; i < length; ++i) {
        const wchar_t c = value.v.bstrVal[i];
        if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n') { pendingSpace = !text.empty(); continue; }
        if (pendingSpace) text += L' '; pendingSpace = false; text += c;
    }
    struct Label { const wchar_t* input; const char* output; bool prefix; };
    static const Label labels[] = {
        {L"Choose privacy settings for your device", "Choose privacy settings for your device", false},
        {L"Next", "Next", false}, {L"Accept", "Accept", false}, {L"Learn more", "Learn more", false},
        {L"Yes", "Yes", false}, {L"No", "No", false}, {L"Required only", "Required only", false}, {L"Optional", "Optional", false},
        {L"Location", "Location", true}, {L"Find my device", "Find my device", true},
        {L"Inking & typing", "Inking & typing", true}, {L"Improve inking and typing", "Inking & typing", true},
        {L"Diagnostic data", "Diagnostic data", true}, {L"Send optional diagnostic data", "Diagnostic data", true},
        {L"Tailored experiences", "Tailored experiences", true}, {L"Personalized offers", "Tailored experiences", true},
        {L"Advertising ID", "Advertising ID", true}
    };
    if (text.empty()) return "";
    for (const auto& label : labels) {
        const std::wstring key(label.input);
        if (text == key || (label.prefix && (text.rfind(key + L": ", 0) == 0 || text.rfind(key + L", ", 0) == 0))) return label.output;
    }
    return "[redacted]";
}
std::vector<LONG> runtimeId(const Variant& value) {
    if (FAILED(value.hr) || value.v.vt != (VT_ARRAY | VT_I4) || !value.v.parray || SafeArrayGetDim(value.v.parray) != 1) return {};
    LONG first = 0, last = -1; check(SafeArrayGetLBound(value.v.parray, 1, &first), "runtime_id_lower");
    check(SafeArrayGetUBound(value.v.parray, 1, &last), "runtime_id_upper");
    if (last < first || static_cast<int64_t>(last) - first >= 32) return {};
    std::vector<LONG> result;
    const auto count = static_cast<unsigned>(static_cast<int64_t>(last) - first + 1);
    for (unsigned offset = 0; offset < count; ++offset) {
        LONG i = static_cast<LONG>(static_cast<int64_t>(first) + offset), part = 0;
        check(SafeArrayGetElement(value.v.parray, &i, &part), "runtime_id_item"); result.push_back(part);
    }
    return result;
}
std::string array(const std::vector<LONG>& values) {
    std::ostringstream s; s << '['; for (size_t i = 0; i < values.size(); ++i) { if (i) s << ','; s << values[i]; } s << ']'; return s.str();
}
std::string boundedNavigationText(const Variant& value) {
    if (FAILED(value.hr) || value.v.vt != VT_BSTR || value.v.bstrVal == nullptr) return "{\"status\":\"unavailable\"}";
    const UINT length = SysStringLen(value.v.bstrVal);
    if (length > 64) return "{\"status\":\"rejected_length\"}";
    if (length == 0) return "{\"status\":\"empty\",\"text\":\"\"}";
    const std::wstring text(value.v.bstrVal, length);
    for (size_t i = 0; i < text.size(); ++i) {
        const wchar_t c = text[i];
        if (c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x061c || (c >= 0x200b && c <= 0x200f)
            || (c >= 0x2028 && c <= 0x202e) || (c >= 0x2060 && c <= 0x206f) || c == 0xfeff)
            return "{\"status\":\"rejected_control\"}";
        if (c == L'@' || c == L':' || c == L'/' || c == L'\\' || c == L'%' || c == L'?' || c == L'#')
            return "{\"status\":\"rejected_address\"}";
    }
    for (size_t i = 1; i + 1 < text.size(); ++i)
        if ((text[i] == L'.' || text[i] == 0x3002 || text[i] == 0xff0e || text[i] == 0xff61)
            && IsCharAlphaNumericW(text[i - 1]) && IsCharAlphaNumericW(text[i + 1]))
            return "{\"status\":\"rejected_address\"}";
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > 256) return "{\"status\":\"rejected_encoding\"}";
    std::string utf8(static_cast<size_t>(size), '\0');
    need(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), &utf8[0], size, nullptr, nullptr) == size, "navigation_utf8");
    std::string escaped;
    for (const char c : utf8) { if (c == '\\' || c == '"') escaped += '\\'; escaped += c; }
    return "{\"status\":\"bounded\",\"text\":\"" + escaped + "\"}";
}
struct Item { Com<IUIAutomationElement> element; unsigned depth; int parent; };
void scan(Writer& writer, Identity& identity, ULONGLONG start) {
    const auto admission = [&]() { if (GetTickCount64() - start >= DeadlineMs) throw Failure{"elapsed_limit", HRESULT_FROM_WIN32(ERROR_TIMEOUT)}; identity.guard(); };
    Com<IUIAutomation2> automation; admission();
    check(CoCreateInstance(__uuidof(CUIAutomation8), nullptr, CLSCTX_INPROC_SERVER, __uuidof(IUIAutomation2), reinterpret_cast<void**>(automation.out())), "CUIAutomation8_create");
    check(automation->put_ConnectionTimeout(ProviderTimeoutMs), "connection_timeout_set");
    check(automation->put_TransactionTimeout(ProviderTimeoutMs), "transaction_timeout_set");
    DWORD connection = 0, transaction = 0;
    check(automation->get_ConnectionTimeout(&connection), "connection_timeout_read");
    check(automation->get_TransactionTimeout(&transaction), "transaction_timeout_read");
    need(connection == ProviderTimeoutMs && transaction == ProviderTimeoutMs, "timeout_readback_guard");
    Com<IUIAutomationTreeWalker> walker; check(automation->get_RawViewWalker(walker.out()), "raw_walker");
    Com<IUIAutomationCondition> raw; check(automation->get_RawViewCondition(raw.out()), "raw_condition");
    Com<IUIAutomationCacheRequest> cache; check(automation->CreateCacheRequest(cache.out()), "cache_create");
    check(cache->put_TreeScope(TreeScope_Element), "cache_scope"); check(cache->put_TreeFilter(raw.p), "cache_raw_filter");
    const PROPERTYID properties[] = { UIA_ProcessIdPropertyId, UIA_RuntimeIdPropertyId, UIA_NamePropertyId, UIA_AutomationIdPropertyId,
        UIA_ControlTypePropertyId, UIA_IsEnabledPropertyId, UIA_IsOffscreenPropertyId, UIA_IsPasswordPropertyId,
        UIA_IsTogglePatternAvailablePropertyId, UIA_IsInvokePatternAvailablePropertyId, UIA_ToggleToggleStatePropertyId };
    for (const auto property : properties) check(cache->AddProperty(property), "cache_add_property");
    writer.line("{\"event\":\"uia_ready\",\"client\":\"CUIAutomation8/IUIAutomation2\",\"view\":\"RawViewWalker\",\"connectionTimeoutMs\":1000,\"transactionTimeoutMs\":1000}");
    std::vector<Item> queue; queue.reserve(MaxNodes);
    Item root{}; root.depth = 0; root.parent = -1; admission();
    check(automation->ElementFromHandleBuildCache(identity.window, cache.p, root.element.out()), "root_build_cache");
    need(root.element.p != nullptr, "root_present"); queue.push_back(std::move(root));
    std::vector<std::vector<LONG>> seen; unsigned nodes = 0, headingCount = 0, duplicates = 0, blockedOwners = 0;
    bool depthBound = false, nodeBound = false;
    unsigned blockedPassword = 0, unsupportedContainerWalks = 0, firstChildCalls = 0, nextSiblingCalls = 0;
    unsigned visibleTextHeadings = 0, headingIndex = 0;
    std::vector<unsigned> navigationCandidates;
    for (size_t cursor = 0; cursor < queue.size(); ++cursor) {
        admission(); auto& item = queue[cursor]; auto* element = item.element.p;
        Variant pid(element, UIA_ProcessIdPropertyId), id(element, UIA_RuntimeIdPropertyId), name(element, UIA_NamePropertyId),
            automationId(element, UIA_AutomationIdPropertyId), type(element, UIA_ControlTypePropertyId), enabled(element, UIA_IsEnabledPropertyId),
            offscreen(element, UIA_IsOffscreenPropertyId), password(element, UIA_IsPasswordPropertyId), toggle(element, UIA_IsTogglePatternAvailablePropertyId),
            invoke(element, UIA_IsInvokePatternAvailablePropertyId), toggleState(element, UIA_ToggleToggleStatePropertyId);
        const auto runtime = runtimeId(id);
        const bool duplicate = !runtime.empty() && std::find(seen.begin(), seen.end(), runtime) != seen.end();
        if (!runtime.empty() && !duplicate) seen.push_back(runtime);
        if (duplicate) ++duplicates;
        const bool sameOwner = pid.integer() && static_cast<DWORD>(pid.v.lVal) == identity.pid;
        if (!sameOwner) ++blockedOwners;
        BOOL passwordUnsupported = FALSE;
        if (SUCCEEDED(password.hr) && password.v.vt == VT_UNKNOWN)
            check(automation->CheckNotSupported(password.v, &passwordUnsupported), "password_support_check");
        const bool nonEditingContainer = type.integer()
            && (type.v.lVal == UIA_WindowControlTypeId || type.v.lVal == UIA_PaneControlTypeId);
        const bool unsupportedContainer = passwordUnsupported != FALSE && nonEditingContainer;
        const bool explicitNonPassword = password.boolean() && password.v.boolVal == VARIANT_FALSE;
        // Unsupported is not false. Only Window/Pane structure may be walked;
        // all text on such nodes remains redacted and no patterns are acquired.
        const bool readOnlyChildrenAllowed = explicitNonPassword || unsupportedContainer;
        const char* label = password.boolean() && password.v.boolVal == VARIANT_FALSE ? publicName(name) : "[redacted]";
        if (strcmp(label, "Choose privacy settings for your device") == 0) ++headingCount;
        const bool visibleSafe = !duplicate && sameOwner && explicitNonPassword && enabled.boolean() && enabled.v.boolVal != VARIANT_FALSE
            && offscreen.boolean() && offscreen.v.boolVal == VARIANT_FALSE;
        if (visibleSafe && type.integer() && type.v.lVal == UIA_TextControlTypeId && strcmp(label, "Choose privacy settings for your device") == 0) {
            ++visibleTextHeadings; headingIndex = static_cast<unsigned>(cursor);
        }
        if (visibleSafe && type.integer() && type.v.lVal == UIA_ButtonControlTypeId && invoke.boolean() && invoke.v.boolVal != VARIANT_FALSE
            && !(toggle.boolean() && toggle.v.boolVal != VARIANT_FALSE) && strcmp(label, "[redacted]") == 0)
            navigationCandidates.push_back(static_cast<unsigned>(cursor));
        std::ostringstream s;
        s << "{\"event\":\"node\",\"index\":" << cursor << ",\"parent\":" << item.parent << ",\"depth\":" << item.depth
          << ",\"runtimeId\":" << array(runtime) << ",\"duplicate\":" << (duplicate ? "true" : "false")
          << ",\"processId\":" << pid.number() << ",\"sameOwner\":" << (sameOwner ? "true" : "false") << ",\"controlType\":" << type.number()
          << ",\"enabled\":" << enabled.flag() << ",\"offscreen\":" << offscreen.flag() << ",\"password\":" << password.flag()
          << ",\"passwordUnsupported\":" << (passwordUnsupported ? "true" : "false")
          << ",\"unsupportedNonEditingContainer\":" << (unsupportedContainer ? "true" : "false")
          << ",\"readOnlyChildrenAllowed\":" << (readOnlyChildrenAllowed ? "true" : "false")
          << ",\"toggleAvailable\":" << toggle.flag() << ",\"invokeAvailable\":" << invoke.flag() << ",\"toggleState\":" << toggleState.number()
          << ",\"name\":\"" << label << "\",\"automationIdPresent\":"
          << (SUCCEEDED(automationId.hr) && automationId.v.vt == VT_BSTR ? (SysStringLen(automationId.v.bstrVal) > 0 ? "true" : "false") : "null")
          << ",\"automationId\":\"[redacted]\",\"cacheHresults\":[";
        const Variant* values[] = {&pid, &id, &name, &automationId, &type, &enabled, &offscreen, &password, &toggle, &invoke, &toggleState};
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) { if (i) s << ','; s << static_cast<int32_t>(values[i]->hr); }
        s << "],\"cacheVariantTypes\":[";
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) { if (i) s << ','; s << values[i]->v.vt; }
        s << "]}"; writer.line(s.str()); ++nodes;
        if (duplicate || !sameOwner) continue;
        if (!readOnlyChildrenAllowed) { ++blockedPassword; continue; }
        if (item.depth >= MaxDepth) { depthBound = true; continue; }
        if (unsupportedContainer) ++unsupportedContainerWalks;
        Com<IUIAutomationElement> child; admission(); ++firstChildCalls;
        check(walker->GetFirstChildElementBuildCache(element, cache.p, child.out()), "first_child_build_cache");
        writer.line(std::string("{\"event\":\"first_child_result\",\"parent\":") + std::to_string(cursor)
            + ",\"present\":" + (child.p ? "true" : "false") + "}");
        while (child.p) {
            if (queue.size() >= MaxNodes) { nodeBound = true; break; }
            Item next{}; next.depth = item.depth + 1; next.parent = static_cast<int>(cursor); next.element = std::move(child);
            queue.push_back(std::move(next)); admission(); ++nextSiblingCalls;
            check(walker->GetNextSiblingElementBuildCache(queue.back().element.p, cache.p, child.out()), "next_sibling_build_cache");
        }
    }
    // Focused disclosure only after the independently observed, unique visible
    // Text heading. Unknown buttons are never treated as Next/Accept actions.
    need(visibleTextHeadings == 1 && !depthBound && !nodeBound && blockedOwners == 0, "navigation_disclosure_admission");
    const int paneIndex = queue[headingIndex].parent;
    need(paneIndex >= 0, "privacy_heading_parent");
    const size_t candidatesBeforePaneFilter = navigationCandidates.size();
    navigationCandidates.erase(std::remove_if(navigationCandidates.begin(), navigationCandidates.end(),
        [&](unsigned index) { return queue[index].parent != paneIndex; }), navigationCandidates.end());
    need(navigationCandidates.size() <= 2, "navigation_disclosure_bound");
    const auto refresh = [&](IUIAutomationElement* element) {
        Com<IUIAutomationElement> updated; admission();
        check(element->BuildUpdatedCache(cache.p, updated.out()), "navigation_refresh_cache");
        need(updated.p != nullptr, "navigation_refreshed_element"); return updated;
    };
    const auto pinnedRuntime = [](IUIAutomationElement* element) {
        Variant value(element, UIA_RuntimeIdPropertyId); const auto id = runtimeId(value);
        need(!id.empty(), "navigation_pinned_runtime"); return id;
    };
    const auto validateFresh = [&](IUIAutomationElement* element, CONTROLTYPEID expectedType, const std::vector<LONG>& expectedRuntime, bool heading) {
        Variant type(element, UIA_ControlTypePropertyId), pid(element, UIA_ProcessIdPropertyId), enabled(element, UIA_IsEnabledPropertyId),
            offscreen(element, UIA_IsOffscreenPropertyId), password(element, UIA_IsPasswordPropertyId), name(element, UIA_NamePropertyId);
        need(type.integer() && type.v.lVal == expectedType && pid.integer() && static_cast<DWORD>(pid.v.lVal) == identity.pid
            && enabled.boolean() && enabled.v.boolVal != VARIANT_FALSE && offscreen.boolean() && offscreen.v.boolVal == VARIANT_FALSE
            && password.boolean() && password.v.boolVal == VARIANT_FALSE && pinnedRuntime(element) == expectedRuntime, "fresh_privacy_element");
        if (heading) need(strcmp(publicName(name), "Choose privacy settings for your device") == 0, "fresh_privacy_text_heading");
    };
    const auto headingRuntime = pinnedRuntime(queue[headingIndex].element.p);
    const auto paneRuntime = pinnedRuntime(queue[static_cast<size_t>(paneIndex)].element.p);
    for (const unsigned index : navigationCandidates) {
        auto* heading = queue[headingIndex].element.p; auto* pane = queue[static_cast<size_t>(paneIndex)].element.p;
        auto* candidate = queue[index].element.p;
        const auto candidateRuntime = pinnedRuntime(candidate);
        auto currentPane = refresh(pane); auto currentHeading = refresh(heading); auto currentButton = refresh(candidate);
        validateFresh(currentPane.p, UIA_PaneControlTypeId, paneRuntime, false);
        validateFresh(currentHeading.p, UIA_TextControlTypeId, headingRuntime, true);
        validateFresh(currentButton.p, UIA_ButtonControlTypeId, candidateRuntime, false);
        Variant cn(currentButton.p, UIA_NamePropertyId), ca(currentButton.p, UIA_AutomationIdPropertyId);
        const auto currentName = boundedNavigationText(cn), currentId = boundedNavigationText(ca);
        // Reconfirm both typed parents and a refreshed page/control identity
        // after reading labels. A recycled HWND/PID alone is insufficient.
        Com<IUIAutomationElement> headingParent, buttonParent;
        admission(); check(walker->GetParentElementBuildCache(heading, cache.p, headingParent.out()), "navigation_heading_parent");
        admission(); check(walker->GetParentElementBuildCache(candidate, cache.p, buttonParent.out()), "navigation_button_parent");
        need(headingParent.p && buttonParent.p, "navigation_parent_presence");
        validateFresh(headingParent.p, UIA_PaneControlTypeId, paneRuntime, false);
        validateFresh(buttonParent.p, UIA_PaneControlTypeId, paneRuntime, false);
        auto afterPane = refresh(pane); auto afterHeading = refresh(heading); auto afterButton = refresh(candidate);
        validateFresh(afterPane.p, UIA_PaneControlTypeId, paneRuntime, false);
        validateFresh(afterHeading.p, UIA_TextControlTypeId, headingRuntime, true);
        validateFresh(afterButton.p, UIA_ButtonControlTypeId, candidateRuntime, false);
        Variant afterName(afterButton.p, UIA_NamePropertyId), afterId(afterButton.p, UIA_AutomationIdPropertyId);
        need(currentName == boundedNavigationText(afterName) && currentId == boundedNavigationText(afterId), "navigation_labels_stable");
        Variant cachedName(candidate, UIA_NamePropertyId), cachedId(candidate, UIA_AutomationIdPropertyId);
        identity.guard();
        writer.line(std::string("{\"event\":\"bounded_navigation_disclosure\",\"readOnly\":true,\"nodeIndex\":") + std::to_string(index)
            + ",\"headingIndex\":" + std::to_string(headingIndex) + ",\"paneIndex\":" + std::to_string(paneIndex)
            + ",\"runtimeId\":" + array(candidateRuntime) + ",\"headingRuntimeId\":" + array(headingRuntime)
            + ",\"readMethod\":\"BuildUpdatedCache\",\"postReadGuards\":true,\"currentName\":" + currentName
            + ",\"cachedName\":" + boundedNavigationText(cachedName) + ",\"currentAutomationId\":" + currentId
            + ",\"cachedAutomationId\":" + boundedNavigationText(cachedId) + "}");
    }
    identity.guard();
    std::ostringstream final;
    final << "{\"event\":\"complete\",\"releaseAcceptance\":false,\"readOnly\":true,\"nodes\":" << nodes << ",\"headingCount\":" << headingCount
        << ",\"duplicates\":" << duplicates << ",\"blockedOwners\":" << blockedOwners
        << ",\"blockedPassword\":" << blockedPassword << ",\"unsupportedContainerWalks\":" << unsupportedContainerWalks
        << ",\"firstChildCalls\":" << firstChildCalls << ",\"nextSiblingCalls\":" << nextSiblingCalls
        << ",\"visibleTextHeadings\":" << visibleTextHeadings << ",\"navigationDisclosures\":" << navigationCandidates.size()
        << ",\"navigationExcludedOutsidePane\":" << candidatesBeforePaneFilter - navigationCandidates.size()
        << ",\"nodeBound\":" << (nodeBound ? "true" : "false")
        << ",\"depthBound\":" << (depthBound ? "true" : "false") << ",\"finalIdentityGuard\":true,\"elapsedMs\":" << GetTickCount64() - start << '}';
    writer.line(final.str());
}
ULONGLONG number(const wchar_t* text) {
    if (!text || !*text || wcslen(text) > 20) throw Failure{"numeric_argument", E_INVALIDARG};
    for (const wchar_t* p = text; *p; ++p) if (*p < L'0' || *p > L'9') throw Failure{"numeric_argument", E_INVALIDARG};
    wchar_t* end = nullptr; errno = 0; const auto value = _wcstoui64(text, &end, 10);
    if (errno || !end || *end) throw Failure{"numeric_argument", E_INVALIDARG}; return value;
}
}
int wmain(int argc, wchar_t** argv) {
    if (argc != 6) return 64;
    const ULONGLONG start = GetTickCount64(); bool initialized = false;
    try {
        Writer writer(argv[1]);
        try {
            const auto pid = number(argv[3]), session = number(argv[5]);
            need(pid > 0 && pid <= MAXDWORD && session > 0 && session <= MAXDWORD, "argument_range");
            Identity identity{reinterpret_cast<HWND>(static_cast<uintptr_t>(number(argv[2]))), static_cast<DWORD>(pid), static_cast<DWORD>(session), number(argv[4])};
            identity.initialize();
            writer.line("{\"event\":\"admitted\",\"schema\":\"bez.windows.native-uia-readonly.v1\",\"releaseAcceptance\":false,\"readOnly\":true,\"maxNodes\":128,\"maxDepth\":12,\"elapsedLimitMs\":20000,\"identity\":" + identity.json() + "}");
            check(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "COM_MTA_initialize"); initialized = true;
            scan(writer, identity, start);
        } catch (const Failure& failure) {
            writer.line(std::string("{\"event\":\"aborted\",\"releaseAcceptance\":false,\"readOnly\":true,\"stage\":\"") + failure.stage
                + "\",\"hresult\":" + std::to_string(static_cast<int32_t>(failure.code)) + ",\"elapsedMs\":" + std::to_string(GetTickCount64() - start) + "}");
            if (initialized) CoUninitialize(); return 2;
        } catch (...) {
            writer.line("{\"event\":\"aborted\",\"releaseAcceptance\":false,\"readOnly\":true,\"stage\":\"native_exception\"}");
            if (initialized) CoUninitialize(); return 3;
        }
        if (initialized) CoUninitialize(); return 0;
    } catch (...) { if (initialized) CoUninitialize(); return 4; }
}
