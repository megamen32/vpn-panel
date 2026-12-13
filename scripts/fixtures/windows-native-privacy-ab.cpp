#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <ole2.h>
#include <UIAutomation.h>
#include <wtsapi32.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

// Disposable-runner A/B only. The only effects are known privacy toggles to Off
// and exact in-page Next/Accept Invoke calls. No desktop/input, registry,
// policy, process, or logon operations are performed.
namespace {
constexpr unsigned MaxNodes = 128, MaxDepth = 12;
constexpr DWORD ProviderTimeoutMs = 1000;
constexpr ULONGLONG DeadlineMs = 60000;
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
// Scalars from the five Variant objects already read by validate(). Never
// query another property, element, label or pattern for failure diagnostics.
std::string typedGuardProperty(const Variant& value) {
    return "{\"hresult\":" + std::to_string(value.hr) + ",\"vartype\":" + std::to_string(value.v.vt)
        + ",\"integer\":" + value.number() + ",\"boolean\":" + value.flag()
        + ",\"booleanRaw\":" + (value.boolean() ? std::to_string(value.v.boolVal) : "null") + "}";
}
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
struct Snapshot {
    std::vector<Item> nodes;
    unsigned heading = 0, pane = 0, navigation = 0;
    std::array<unsigned, 4> groups{}, toggles{};
};
constexpr const char* Categories[] = {"Location", "Find my device", "Inking & typing", "Tailored experiences"};
constexpr const wchar_t* NextName = L"Next, tab through all privacy settings to continue";
constexpr const wchar_t* AcceptName = L"Accept these privacy settings";
constexpr const wchar_t* NavigationId = L"OobeSettingsAcceptButton";
bool isTrue(const Variant& value) { return value.boolean() && value.v.boolVal != VARIANT_FALSE; }
bool isFalse(const Variant& value) { return value.boolean() && value.v.boolVal == VARIANT_FALSE; }
bool exactText(const Variant& value, const wchar_t* expected) {
    return SUCCEEDED(value.hr) && value.v.vt == VT_BSTR && value.v.bstrVal
        && SysStringLen(value.v.bstrVal) == wcslen(expected) && wcscmp(value.v.bstrVal, expected) == 0;
}
std::vector<LONG> pinnedId(IUIAutomationElement* element) {
    Variant value(element, UIA_RuntimeIdPropertyId); const auto id = runtimeId(value);
    need(!id.empty(), "pinned_runtime_id"); return id;
}
struct Uia {
    Writer& writer; Identity& identity; ULONGLONG start;
    Com<IUIAutomation2> automation;
    Com<IUIAutomationTreeWalker> walker;
    Com<IUIAutomationCacheRequest> cache;
    void guard() const {
        need(GetTickCount64() - start < DeadlineMs, "elapsed_limit"); identity.guard();
    }
    Uia(Writer& output, Identity& owner, ULONGLONG began) : writer(output), identity(owner), start(began) {
        guard();
        check(CoCreateInstance(__uuidof(CUIAutomation8), nullptr, CLSCTX_INPROC_SERVER, __uuidof(IUIAutomation2), reinterpret_cast<void**>(automation.out())), "CUIAutomation8_create");
        check(automation->put_ConnectionTimeout(ProviderTimeoutMs), "connection_timeout_set");
        check(automation->put_TransactionTimeout(ProviderTimeoutMs), "transaction_timeout_set");
        DWORD connection = 0, transaction = 0;
        check(automation->get_ConnectionTimeout(&connection), "connection_timeout_read");
        check(automation->get_TransactionTimeout(&transaction), "transaction_timeout_read");
        need(connection == ProviderTimeoutMs && transaction == ProviderTimeoutMs, "timeout_readback_guard");
        check(automation->get_RawViewWalker(walker.out()), "raw_walker");
        Com<IUIAutomationCondition> raw; check(automation->get_RawViewCondition(raw.out()), "raw_condition");
        check(automation->CreateCacheRequest(cache.out()), "cache_create");
        check(cache->put_TreeScope(TreeScope_Element), "cache_scope"); check(cache->put_TreeFilter(raw.p), "cache_raw_filter");
        const PROPERTYID properties[] = { UIA_ProcessIdPropertyId, UIA_RuntimeIdPropertyId, UIA_NamePropertyId, UIA_AutomationIdPropertyId,
            UIA_ControlTypePropertyId, UIA_IsEnabledPropertyId, UIA_IsOffscreenPropertyId, UIA_IsPasswordPropertyId,
            UIA_IsTogglePatternAvailablePropertyId, UIA_IsInvokePatternAvailablePropertyId, UIA_ToggleToggleStatePropertyId };
        for (const auto property : properties) check(cache->AddProperty(property), "cache_add_property");
        writer.line("{\"event\":\"uia_ready\",\"client\":\"CUIAutomation8/IUIAutomation2\",\"view\":\"RawViewWalker\",\"connectionTimeoutMs\":1000,\"transactionTimeoutMs\":1000}");
    }
    Com<IUIAutomationElement> refresh(IUIAutomationElement* element) {
        Com<IUIAutomationElement> result; guard();
        check(element->BuildUpdatedCache(cache.p, result.out()), "fresh_cache");
        need(result.p != nullptr, "fresh_element_present"); return result;
    }
    void validate(IUIAutomationElement* element, CONTROLTYPEID typeId, const std::vector<LONG>& runtime, bool visible) {
        Variant type(element, UIA_ControlTypePropertyId), pid(element, UIA_ProcessIdPropertyId), enabled(element, UIA_IsEnabledPropertyId),
            offscreen(element, UIA_IsOffscreenPropertyId), password(element, UIA_IsPasswordPropertyId);
        std::vector<LONG> actualRuntime; bool runtimeRead = false;
        const bool accepted = type.integer() && type.v.lVal == typeId && pid.integer() && static_cast<DWORD>(pid.v.lVal) == identity.pid
            && isTrue(enabled) && isFalse(password) && offscreen.boolean() && (!visible || isFalse(offscreen))
            && ([&]() { actualRuntime = pinnedId(element); runtimeRead = true; return actualRuntime == runtime; })();
        if (!accepted) {
            // Preserve the original short circuit, property reads and failure
            // HRESULT. The last error may otherwise change while flushing JSONL.
            const DWORD originalError = GetLastError();
            try {
                writer.line("{\"event\":\"typed_guard_failed\",\"expected\":{\"controlType\":" + std::to_string(typeId)
                    + ",\"pid\":" + std::to_string(identity.pid) + ",\"visibleRequired\":" + (visible ? "true" : "false")
                    + ",\"runtimeId\":" + array(runtime) + "},\"actual\":{\"controlType\":" + typedGuardProperty(type)
                    + ",\"pid\":" + typedGuardProperty(pid) + ",\"enabled\":" + typedGuardProperty(enabled)
                    + ",\"password\":" + typedGuardProperty(password) + ",\"offscreen\":" + typedGuardProperty(offscreen)
                    + ",\"runtimeIdRead\":" + (runtimeRead ? "true" : "false")
                    + ",\"runtimeId\":" + (runtimeRead ? array(actualRuntime) : "null") + "}}");
            } catch (...) {
                // Diagnostic output cannot replace the original failing guard
                // or permit another action. Its original failure follows below.
            }
            SetLastError(originalError);
        }
        need(accepted, "typed_element_guard");
    }
    Com<IUIAutomationElement> fresh(const Snapshot& snapshot, unsigned index, CONTROLTYPEID typeId, bool visible) {
        auto value = refresh(snapshot.nodes[index].element.p);
        validate(value.p, typeId, pinnedId(snapshot.nodes[index].element.p), visible); return value;
    }
    void parentIs(IUIAutomationElement* child, const Snapshot& snapshot, unsigned index, CONTROLTYPEID typeId, bool visible) {
        Com<IUIAutomationElement> parent; guard();
        check(walker->GetParentElementBuildCache(child, cache.p, parent.out()), "fresh_parent");
        need(parent.p != nullptr, "fresh_parent_present");
        validate(parent.p, typeId, pinnedId(snapshot.nodes[index].element.p), visible);
    }
    void page(const Snapshot& snapshot) {
        auto pane = fresh(snapshot, snapshot.pane, UIA_PaneControlTypeId, true);
        auto heading = fresh(snapshot, snapshot.heading, UIA_TextControlTypeId, true);
        Variant name(heading.p, UIA_NamePropertyId);
        need(strcmp(publicName(name), "Choose privacy settings for your device") == 0, "visible_text_heading");
        parentIs(heading.p, snapshot, snapshot.pane, UIA_PaneControlTypeId, true);
    }
    Snapshot observe(unsigned round) {
        Snapshot result; result.nodes.reserve(MaxNodes);
        Item root{}; root.depth = 0; root.parent = -1; guard();
        check(automation->ElementFromHandleBuildCache(identity.window, cache.p, root.element.out()), "root_build_cache");
        need(root.element.p != nullptr, "root_present"); result.nodes.push_back(std::move(root));
        std::vector<std::vector<LONG>> seen; unsigned headings = 0;
        for (size_t cursor = 0; cursor < result.nodes.size(); ++cursor) {
            guard(); auto& item = result.nodes[cursor]; auto* element = item.element.p;
            Variant pid(element, UIA_ProcessIdPropertyId), rid(element, UIA_RuntimeIdPropertyId), type(element, UIA_ControlTypePropertyId),
                enabled(element, UIA_IsEnabledPropertyId), offscreen(element, UIA_IsOffscreenPropertyId), password(element, UIA_IsPasswordPropertyId),
                name(element, UIA_NamePropertyId), toggle(element, UIA_IsTogglePatternAvailablePropertyId), invoke(element, UIA_IsInvokePatternAvailablePropertyId), state(element, UIA_ToggleToggleStatePropertyId);
            const auto runtime = runtimeId(rid);
            need(pid.integer() && static_cast<DWORD>(pid.v.lVal) == identity.pid && type.integer() && !runtime.empty(), "tree_owner_and_type");
            need(std::find(seen.begin(), seen.end(), runtime) == seen.end(), "duplicate_runtime"); seen.push_back(runtime);
            BOOL unsupported = FALSE;
            if (SUCCEEDED(password.hr) && password.v.vt == VT_UNKNOWN)
                check(automation->CheckNotSupported(password.v, &unsupported), "password_support_check");
            const bool structural = unsupported && (type.v.lVal == UIA_WindowControlTypeId || type.v.lVal == UIA_PaneControlTypeId);
            need(isFalse(password) || structural, "tree_password_guard");
            const char* label = isFalse(password) ? publicName(name) : "[redacted]";
            if (type.v.lVal == UIA_TextControlTypeId && isTrue(enabled) && isFalse(offscreen) && isFalse(password)
                && strcmp(label, "Choose privacy settings for your device") == 0) { ++headings; result.heading = static_cast<unsigned>(cursor); }
            std::ostringstream line;
            line << "{\"event\":\"node\",\"round\":" << round << ",\"index\":" << cursor << ",\"parent\":" << item.parent
                << ",\"runtimeId\":" << array(runtime) << ",\"processId\":" << pid.number() << ",\"controlType\":" << type.number()
                << ",\"enabled\":" << enabled.flag() << ",\"offscreen\":" << offscreen.flag() << ",\"password\":" << password.flag()
                << ",\"passwordUnsupported\":" << (unsupported ? "true" : "false") << ",\"name\":\"" << label
                << "\",\"toggleAvailable\":" << toggle.flag() << ",\"invokeAvailable\":" << invoke.flag() << ",\"toggleState\":" << state.number() << '}';
            writer.line(line.str());
            need(item.depth < MaxDepth, "depth_limit");
            Com<IUIAutomationElement> child; guard();
            check(walker->GetFirstChildElementBuildCache(element, cache.p, child.out()), "first_child");
            while (child.p) {
                need(result.nodes.size() < MaxNodes, "node_limit");
                Item next{}; next.depth = item.depth + 1; next.parent = static_cast<int>(cursor); next.element = std::move(child);
                result.nodes.push_back(std::move(next)); guard();
                check(walker->GetNextSiblingElementBuildCache(result.nodes.back().element.p, cache.p, child.out()), "next_sibling");
            }
        }
        need(headings == 1 && result.nodes[result.heading].parent >= 0, "unique_visible_text_heading");
        result.pane = static_cast<unsigned>(result.nodes[result.heading].parent);
        page(result);
        std::array<unsigned, 4> groupCounts{}, toggleCounts{}; unsigned navigations = 0, totalToggles = 0;
        for (unsigned index = 0; index < result.nodes.size(); ++index) {
            auto* element = result.nodes[index].element.p;
            Variant type(element, UIA_ControlTypePropertyId), name(element, UIA_NamePropertyId), toggle(element, UIA_IsTogglePatternAvailablePropertyId);
            const char* label = publicName(name);
            if (result.nodes[index].parent == static_cast<int>(result.pane) && type.v.lVal == UIA_GroupControlTypeId) {
                unsigned category = 4;
                for (unsigned c = 0; c < 4; ++c) if (strcmp(label, Categories[c]) == 0) category = c;
                need(category < 4, "unknown_privacy_category"); ++groupCounts[category]; result.groups[category] = index;
            }
            if (result.nodes[index].parent == static_cast<int>(result.pane) && type.v.lVal == UIA_ButtonControlTypeId && !isTrue(toggle)) {
                if (strcmp(label, "Learn more") != 0) { ++navigations; result.navigation = index; }
            }
            if (isTrue(toggle)) ++totalToggles;
            int ancestor = result.nodes[index].parent; bool inside = false;
            while (ancestor >= 0) {
                if (ancestor == static_cast<int>(result.pane)) { inside = true; break; }
                ancestor = result.nodes[static_cast<size_t>(ancestor)].parent;
            }
            if (inside) need(type.v.lVal == UIA_TextControlTypeId || type.v.lVal == UIA_GroupControlTypeId
                || type.v.lVal == UIA_ButtonControlTypeId, "unknown_privacy_control_type");
        }
        need(navigations == 1 && totalToggles == 4, "exact_navigation_and_toggle_count");
        for (unsigned c = 0; c < 4; ++c) need(groupCounts[c] == 1, "exact_category_set");
        for (unsigned index = 0; index < result.nodes.size(); ++index) {
            Variant toggle(result.nodes[index].element.p, UIA_IsTogglePatternAvailablePropertyId);
            if (!isTrue(toggle)) continue;
            int ancestor = static_cast<int>(index);
            for (unsigned distance = 0; distance < 3; ++distance) {
                ancestor = result.nodes[static_cast<size_t>(ancestor)].parent; need(ancestor >= 0, "toggle_ancestor_chain");
            }
            unsigned category = 4;
            for (unsigned c = 0; c < 4; ++c) if (ancestor == static_cast<int>(result.groups[c])) category = c;
            need(category < 4, "toggle_named_group_binding"); ++toggleCounts[category]; result.toggles[category] = index;
        }
        for (unsigned c = 0; c < 4; ++c) need(toggleCounts[c] == 1, "one_toggle_per_category");
        writer.line("{\"event\":\"snapshot_complete\",\"round\":" + std::to_string(round)
            + ",\"nodes\":" + std::to_string(result.nodes.size()) + ",\"visibleTextHeadings\":1,\"knownCategories\":4,\"unknownControls\":0}");
        return result;
    }
};
enum class Navigation { Next, Accept };
struct State {
    Navigation navigation = Navigation::Next;
    std::array<LONG, 4> states{};
    std::array<bool, 4> visible{};
    std::string progressSignature() const {
        std::string value = navigation == Navigation::Next ? "next" : "accept";
        for (const bool shown : visible) value += shown ? ":v" : ":h";
        return value;
    }
    std::string signature() const {
        std::string value = progressSignature();
        for (const LONG state : states) value += ":" + std::to_string(state);
        return value;
    }
    bool allOff() const { return std::all_of(states.begin(), states.end(), [](LONG value) { return value == ToggleState_Off; }); }
};
struct RoleState { LONG state; bool visible; };
RoleState freshRole(Uia& uia, const Snapshot& snapshot, unsigned category, bool requireVisible) {
    RoleState result{}; unsigned index = snapshot.toggles[category];
    const CONTROLTYPEID types[] = {UIA_ButtonControlTypeId, UIA_GroupControlTypeId, UIA_TextControlTypeId, UIA_GroupControlTypeId};
    for (unsigned distance = 0; distance < 4; ++distance) {
        auto element = uia.fresh(snapshot, index, types[distance], requireVisible);
        Variant name(element.p, UIA_NamePropertyId);
        if (distance == 0) {
            Variant toggle(element.p, UIA_IsTogglePatternAvailablePropertyId), state(element.p, UIA_ToggleToggleStatePropertyId), offscreen(element.p, UIA_IsOffscreenPropertyId);
            need(isTrue(toggle) && state.integer() && (state.v.lVal == ToggleState_Off || state.v.lVal == ToggleState_On), "binary_toggle_state");
            result.state = state.v.lVal; result.visible = isFalse(offscreen);
        } else if (distance < 3) need(strcmp(publicName(name), "") == 0, "known_unnamed_toggle_ancestor");
        else need(index == snapshot.groups[category] && strcmp(publicName(name), Categories[category]) == 0, "fresh_category_name");
        const int parent = snapshot.nodes[index].parent; need(parent >= 0, "fresh_toggle_parent_index");
        const CONTROLTYPEID parentType = distance < 3 ? types[distance + 1] : UIA_PaneControlTypeId;
        uia.parentIs(element.p, snapshot, static_cast<unsigned>(parent), parentType, requireVisible);
        index = static_cast<unsigned>(parent);
    }
    need(index == snapshot.pane, "fresh_category_pane_binding"); return result;
}
State preflight(Uia& uia, const Snapshot& snapshot, int visibleCategory = -1) {
    uia.page(snapshot); State result;
    for (unsigned c = 0; c < 4; ++c) {
        const auto role = freshRole(uia, snapshot, c, visibleCategory == static_cast<int>(c));
        result.states[c] = role.state; result.visible[c] = role.visible;
    }
    auto button = uia.fresh(snapshot, snapshot.navigation, UIA_ButtonControlTypeId, true);
    uia.parentIs(button.p, snapshot, snapshot.pane, UIA_PaneControlTypeId, true);
    Variant name(button.p, UIA_NamePropertyId), aid(button.p, UIA_AutomationIdPropertyId), invoke(button.p, UIA_IsInvokePatternAvailablePropertyId), toggle(button.p, UIA_IsTogglePatternAvailablePropertyId);
    const auto nameText = boundedNavigationText(name), idText = boundedNavigationText(aid);
    uia.page(snapshot);
    auto postButton = uia.fresh(snapshot, snapshot.navigation, UIA_ButtonControlTypeId, true);
    uia.parentIs(postButton.p, snapshot, snapshot.pane, UIA_PaneControlTypeId, true);
    Variant postName(postButton.p, UIA_NamePropertyId), postId(postButton.p, UIA_AutomationIdPropertyId),
        postInvoke(postButton.p, UIA_IsInvokePatternAvailablePropertyId), postToggle(postButton.p, UIA_IsTogglePatternAvailablePropertyId);
    need(nameText == boundedNavigationText(postName) && idText == boundedNavigationText(postId), "navigation_labels_stable");
    uia.guard();
    uia.writer.line("{\"event\":\"navigation_observation\",\"runtimeId\":" + array(pinnedId(postButton.p))
        + ",\"postReadGuards\":true,\"name\":" + nameText + ",\"automationId\":" + idText + "}");
    need(isTrue(invoke) && !isTrue(toggle) && exactText(aid, NavigationId)
        && isTrue(postInvoke) && !isTrue(postToggle) && exactText(postId, NavigationId), "known_navigation_identity");
    if (exactText(postName, NextName)) result.navigation = Navigation::Next;
    else if (exactText(postName, AcceptName)) result.navigation = Navigation::Accept;
    else throw Failure{"unknown_navigation_name_preserved", E_INVALIDARG};
    std::ostringstream line;
    line << "{\"event\":\"preflight\",\"navigation\":\"" << (result.navigation == Navigation::Next ? "Next" : "Accept") << "\",\"categories\":[";
    for (unsigned c = 0; c < 4; ++c) { if (c) line << ','; line << "{\"name\":\"" << Categories[c] << "\",\"state\":" << result.states[c] << ",\"visible\":" << (result.visible[c] ? "true" : "false") << '}'; }
    line << "]}"; uia.writer.line(line.str()); return result;
}
bool pendingNextNavigationReady(Uia& uia, const Snapshot& snapshot, const std::array<LONG, 4>& states) {
    const auto expectedRuntime = pinnedId(snapshot.nodes[snapshot.navigation].element.p);
    uia.page(snapshot);
    for (unsigned c = 0; c < 4; ++c)
        need(freshRole(uia, snapshot, c, false).state == states[c], "next_changed_toggle_state");
    const auto freshReadOnlyButton = [&]() {
        auto button = uia.refresh(snapshot.nodes[snapshot.navigation].element.p);
        Variant type(button.p, UIA_ControlTypePropertyId), pid(button.p, UIA_ProcessIdPropertyId), enabled(button.p, UIA_IsEnabledPropertyId),
            offscreen(button.p, UIA_IsOffscreenPropertyId), password(button.p, UIA_IsPasswordPropertyId);
        // Only this read-only observation permits an explicitly disabled button.
        // All ordinary preflight/action validators still require enabled=true.
        need(type.integer() && type.v.lVal == UIA_ButtonControlTypeId && pid.integer() && static_cast<DWORD>(pid.v.lVal) == uia.identity.pid
            && enabled.boolean() && isFalse(password) && isFalse(offscreen) && pinnedId(button.p) == expectedRuntime,
            "pending_next_navigation_typed_identity");
        uia.parentIs(button.p, snapshot, snapshot.pane, UIA_PaneControlTypeId, true);
        return button;
    };
    auto button = freshReadOnlyButton();
    Variant name(button.p, UIA_NamePropertyId), aid(button.p, UIA_AutomationIdPropertyId), enabled(button.p, UIA_IsEnabledPropertyId),
        invoke(button.p, UIA_IsInvokePatternAvailablePropertyId), toggle(button.p, UIA_IsTogglePatternAvailablePropertyId);
    const auto nameText = boundedNavigationText(name), idText = boundedNavigationText(aid);
    uia.page(snapshot);
    auto postButton = freshReadOnlyButton();
    Variant postName(postButton.p, UIA_NamePropertyId), postId(postButton.p, UIA_AutomationIdPropertyId), postEnabled(postButton.p, UIA_IsEnabledPropertyId),
        postInvoke(postButton.p, UIA_IsInvokePatternAvailablePropertyId), postToggle(postButton.p, UIA_IsTogglePatternAvailablePropertyId);
    const auto postNameText = boundedNavigationText(postName), postIdText = boundedNavigationText(postId);
    uia.guard();
    uia.writer.line("{\"event\":\"pending_next_navigation_observation\",\"readOnly\":true,\"runtimeId\":" + array(expectedRuntime)
        + ",\"postReadGuards\":true,\"enabled\":" + typedGuardProperty(enabled) + ",\"postEnabled\":" + typedGuardProperty(postEnabled)
        + ",\"name\":" + nameText + ",\"automationId\":" + idText + ",\"postName\":" + postNameText + ",\"postAutomationId\":" + postIdText + "}");
    need(nameText == postNameText && idText == postIdText, "pending_next_navigation_labels_stable");
    need(isTrue(invoke) && !isTrue(toggle) && exactText(aid, NavigationId)
        && isTrue(postInvoke) && !isTrue(postToggle) && exactText(postId, NavigationId), "pending_next_known_navigation_identity");
    need((exactText(name, NextName) || exactText(name, AcceptName))
        && (exactText(postName, NextName) || exactText(postName, AcceptName)), "pending_next_known_navigation_name");
    return isTrue(enabled) && isTrue(postEnabled);
}
void actionResult(Writer& writer, unsigned sequence, const char* action, HRESULT result) {
    writer.line("{\"event\":\"action_result\",\"sequence\":" + std::to_string(sequence) + ",\"action\":\"" + action
        + "\",\"hresult\":" + std::to_string(static_cast<int32_t>(result)) + ",\"automaticReplayAllowed\":false}");
}
void apply(Writer& writer, Identity& identity, ULONGLONG start) {
    Uia uia(writer, identity, start);
    std::array<bool, 4> toggled{}; unsigned toggleCalls = 0, nextCalls = 0, actionSequence = 0, pendingReads = 0;
    std::string pendingProgress; std::array<LONG, 4> pendingStates{};
    unsigned snapshots = 0;
    const auto observeNext = [&]() {
        need(snapshots < 20, "snapshot_bound"); return uia.observe(snapshots++);
    };
    while (snapshots < 20) {
        Snapshot snapshot = observeNext();
        if (!pendingProgress.empty() && !pendingNextNavigationReady(uia, snapshot, pendingStates)) {
            need(++pendingReads < 8, "next_navigation_readiness_bound"); Sleep(250); continue;
        }
        State state = preflight(uia, snapshot);
        if (!pendingProgress.empty()) {
            need(state.states == pendingStates, "next_changed_toggle_state");
            if (state.progressSignature() == pendingProgress) {
                need(++pendingReads < 8, "next_made_no_observed_progress"); Sleep(250); continue;
            }
            writer.line("{\"event\":\"next_progress_observed\",\"readOnlyReacquisition\":true}"); pendingProgress.clear(); pendingReads = 0;
        }
        int target = -1;
        for (unsigned c = 0; c < 4; ++c) if (state.states[c] == ToggleState_On && state.visible[c]) { target = static_cast<int>(c); break; }
        if (target >= 0) {
            const auto c = static_cast<unsigned>(target); need(!toggled[c] && toggleCalls < 4, "no_toggle_replay");
            state = preflight(uia, snapshot, target); need(state.states[c] == ToggleState_On, "toggle_on_admission");
            auto button = uia.fresh(snapshot, snapshot.toggles[c], UIA_ButtonControlTypeId, true);
            Com<IUIAutomationTogglePattern> pattern; uia.guard();
            check(button->GetCurrentPatternAs(UIA_TogglePatternId, __uuidof(IUIAutomationTogglePattern), reinterpret_cast<void**>(pattern.out())), "toggle_pattern");
            need(pattern.p != nullptr, "toggle_pattern_present");
            state = preflight(uia, snapshot, target); need(state.states[c] == ToggleState_On, "toggle_on_recheck");
            toggled[c] = true; ++toggleCalls; ++actionSequence;
            writer.line("{\"event\":\"action_intent\",\"sequence\":" + std::to_string(actionSequence)
                + ",\"action\":\"ToggleOff\",\"category\":\"" + Categories[c] + "\",\"from\":1,\"desired\":0,\"runtimeId\":"
                + array(pinnedId(button.p)) + ",\"automaticReplayAllowed\":false}");
            uia.page(snapshot); need(freshRole(uia, snapshot, c, true).state == ToggleState_On, "immediate_toggle_on_guard");
            uia.guard(); const HRESULT hr = pattern->Toggle(); actionResult(writer, actionSequence, "ToggleOff", hr); check(hr, "toggle_outcome_no_replay");
            bool off = false;
            for (unsigned read = 0; read < 20; ++read) {
                // A successful Toggle can recreate the page's UIA elements.
                // Reacquire from the same guarded HWND; never reuse old elements
                // for readback and never issue the Toggle a second time.
                try {
                    Snapshot observed = observeNext();
                    const State after = preflight(uia, observed, target);
                    if (after.states[c] == ToggleState_Off) { off = true; break; }
                } catch (const Failure& failure) {
                    if (failure.code != UIA_E_ELEMENTNOTAVAILABLE) throw;
                    uia.guard();
                    writer.line("{\"event\":\"off_readback_element_recreated\",\"readOnly\":true,\"category\":\"" + std::string(Categories[c])
                        + "\",\"hresult\":" + std::to_string(static_cast<int32_t>(failure.code)) + ",\"automaticActionReplayAllowed\":false}");
                }
                Sleep(100);
            }
            need(off, "toggle_off_readback_required");
            writer.line("{\"event\":\"off_readback\",\"category\":\"" + std::string(Categories[c]) + "\",\"state\":0}"); continue;
        }
        auto button = uia.fresh(snapshot, snapshot.navigation, UIA_ButtonControlTypeId, true);
        Com<IUIAutomationInvokePattern> pattern; uia.guard();
        check(button->GetCurrentPatternAs(UIA_InvokePatternId, __uuidof(IUIAutomationInvokePattern), reinterpret_cast<void**>(pattern.out())), "navigation_pattern");
        need(pattern.p != nullptr, "navigation_pattern_present");
        state = preflight(uia, snapshot);
        if (state.navigation == Navigation::Next) {
            need(nextCalls < 3, "next_action_bound"); ++nextCalls; ++actionSequence;
            const std::string beforeSignature = state.signature();
            writer.line("{\"event\":\"action_intent\",\"sequence\":" + std::to_string(actionSequence)
                + ",\"action\":\"Next\",\"name\":\"Next, tab through all privacy settings to continue\",\"automationId\":\"OobeSettingsAcceptButton\",\"runtimeId\":"
                + array(pinnedId(button.p)) + ",\"automaticReplayAllowed\":false}");
            state = preflight(uia, snapshot); need(state.navigation == Navigation::Next && state.signature() == beforeSignature, "immediate_next_guard");
            uia.guard(); const HRESULT hr = pattern->Invoke(); actionResult(writer, actionSequence, "Next", hr); check(hr, "next_outcome_no_replay");
            pendingProgress = state.progressSignature(); pendingStates = state.states; pendingReads = 0;
            Sleep(250); continue;
        }
        need(state.navigation == Navigation::Accept && state.allOff(), "accept_requires_every_optional_off");
        ++actionSequence;
        writer.line("{\"event\":\"action_intent\",\"sequence\":" + std::to_string(actionSequence)
            + ",\"action\":\"Accept\",\"name\":\"Accept these privacy settings\",\"automationId\":\"OobeSettingsAcceptButton\",\"allOptionalOff\":true,\"runtimeId\":"
            + array(pinnedId(button.p)) + ",\"automaticReplayAllowed\":false}");
        state = preflight(uia, snapshot); need(state.navigation == Navigation::Accept && state.allOff(), "immediate_accept_all_off_guard");
        uia.guard(); const HRESULT hr = pattern->Invoke(); actionResult(writer, actionSequence, "Accept", hr); check(hr, "accept_outcome_no_replay");
        // Accept is the last UIA operation. Only observe retirement of this exact
        // HWND; a changed foreground never authorizes acting on another window.
        const char* retired = nullptr; bool focusLossObserved = false;
        for (unsigned read = 0; read < 100; ++read) {
            need(GetTickCount64() - start < DeadlineMs, "accept_transition_deadline"); ordinaryDesktop();
            DWORD selfSession = 0; need(ProcessIdToSessionId(GetCurrentProcessId(), &selfSession) && selfSession == identity.session, "transition_session_guard");
            if (!IsWindow(identity.window)) retired = "destroyed";
            else if (!IsWindowVisible(identity.window)) retired = "hidden";
            else {
                DWORD owner = 0; need(GetWindowThreadProcessId(identity.window, &owner) != 0, "transition_owner_read");
                if (owner != identity.pid) retired = "original_owner_retired";
                else if (GetForegroundWindow() != identity.window && !focusLossObserved) {
                    focusLossObserved = true;
                    writer.line("{\"event\":\"accept_focus_loss_observed\",\"completionProved\":false}");
                }
            }
            if (retired) break;
            Sleep(100);
        }
        need(retired != nullptr, "accept_window_transition_not_observed");
        writer.line("{\"event\":\"complete\",\"releaseAcceptance\":false,\"readOnly\":false,\"privacyAccepted\":true,\"originalWindowRetired\":true,\"retirementReason\":\""
            + std::string(retired) + "\",\"toggleCalls\":" + std::to_string(toggleCalls) + ",\"nextCalls\":" + std::to_string(nextCalls)
            + ",\"acceptCalls\":1,\"elapsedMs\":" + std::to_string(GetTickCount64() - start) + "}"); return;
    }
    throw Failure{"snapshot_bound", E_BOUNDS};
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
            writer.line("{\"event\":\"admitted\",\"schema\":\"bez.windows.native-privacy-ab.v1\",\"releaseAcceptance\":false,\"readOnly\":false,\"maxNodes\":128,\"maxDepth\":12,\"elapsedLimitMs\":60000,\"identity\":" + identity.json() + "}");
            check(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "COM_MTA_initialize"); initialized = true;
            apply(writer, identity, start);
        } catch (const Failure& failure) {
            writer.line(std::string("{\"event\":\"aborted\",\"releaseAcceptance\":false,\"readOnly\":false,\"stage\":\"") + failure.stage
                + "\",\"hresult\":" + std::to_string(static_cast<int32_t>(failure.code)) + ",\"elapsedMs\":" + std::to_string(GetTickCount64() - start) + "}");
            if (initialized) CoUninitialize(); return 2;
        } catch (...) {
            writer.line("{\"event\":\"aborted\",\"releaseAcceptance\":false,\"readOnly\":false,\"stage\":\"native_exception\"}");
            if (initialized) CoUninitialize(); return 3;
        }
        if (initialized) CoUninitialize(); return 0;
    } catch (...) { if (initialized) CoUninitialize(); return 4; }
}
