import os, re, struct

def scan_obj_symbols(obj_path):
    """Find all _W2K_...@N (and _W2K_...) symbols in a compiled COFF .obj file."""
    data = open(obj_path, 'rb').read()
    sym_map = {}
    for m in re.finditer(rb'_(W2K_[A-Za-z0-9_]+)(@\d+)?\x00', data):
        base = m.group(1).decode('ascii')
        at = m.group(2).decode('ascii') if m.group(2) else ''
        # Prefer decorated @N if present
        if base not in sym_map or at:
            sym_map[base] = base + at
    return sym_map

def extract_exports_for_def(dll_path):
    """Return list of (name_or_None, ordinal) for all exported functions in a Win2000 DLL."""
    data = open(dll_path, 'rb').read()
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    opt = pe + 24
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    optsz = struct.unpack_from('<H', data, pe + 20)[0]
    exp_rva = struct.unpack_from('<I', data, opt + 96)[0]
    secs = []
    for i in range(nsec):
        s = opt + optsz + i * 40
        vsz, va, rsz, raw = struct.unpack_from('<IIII', data, s + 8)
        secs.append((va, max(vsz, rsz), raw))
    def r2o(r):
        for va, sp, raw in secs:
            if va <= r < va + sp:
                return raw + (r - va)
        return -1
    eo = r2o(exp_rva)
    ord_base, num_funcs, num_names = struct.unpack_from('<III', data, eo + 16)
    funcs_rva, names_rva, ords_rva = struct.unpack_from('<III', data, eo + 28)
    fo = r2o(funcs_rva)
    no = r2o(names_rva)
    oo = r2o(ords_rva)

    ord_to_name = {}
    for i in range(num_names):
        nr = struct.unpack_from('<I', data, no + i * 4)[0]
        ord_idx = struct.unpack_from('<H', data, oo + i * 2)[0]
        o = r2o(nr)
        end = data.find(b'\x00', o)
        ord_to_name[ord_idx] = data[o:end].decode('ascii', errors='replace')

    res = []
    for i in range(num_funcs):
        fn_rva = struct.unpack_from('<I', data, fo + i * 4)[0]
        if fn_rva == 0:
            continue
        ordinal = ord_base + i
        res.append((ord_to_name.get(i), ordinal))
    return res

def gen_def(orig_dll_name, shim_name, custom_exports, out_def_path):
    """Generate a single .def for lib.exe /DEF: containing all forwarded + custom exports."""
    orig_path = os.path.join(r"G:\2000Reborn\win2k_orig_sys32", orig_dll_name)
    obj_path = os.path.join(r"G:\2000Reborn\tools\shim\out", f"{shim_name}.obj")
    sym_map = scan_obj_symbols(obj_path)
    exps = extract_exports_for_def(orig_path)
    base_mod = os.path.splitext(orig_dll_name)[0]
    custom_map = {k.lower(): (k, v) for k, v in custom_exports.items()}
    used_custom = set()

    def_lines = [f"LIBRARY {shim_name}", "EXPORTS"]
    fwd_count = 0
    for name, ordinal in exps:
        if name:
            nl = name.lower()
            if nl in custom_map:
                cname, impl = custom_map[nl]
                dec = sym_map.get(impl, impl)
                def_lines.append(f"    {cname}={dec} @{ordinal}")
                used_custom.add(nl)
            else:
                if all(c.isalnum() or c in '_@?$' for c in name):
                    def_lines.append(f"    {name}={base_mod}.{name} @{ordinal}")
                    fwd_count += 1
        else:
            def_lines.append(f"    ord_{ordinal}={base_mod}.#{ordinal} @{ordinal} NONAME")
            fwd_count += 1

    for nl, (cname, impl) in sorted(custom_map.items()):
        if nl not in used_custom:
            dec = sym_map.get(impl, impl)
            def_lines.append(f"    {cname}={dec}")

    with open(out_def_path, 'w', encoding='ascii') as f:
        f.write('\n'.join(def_lines) + '\n')
    print(f"Generated {shim_name}.def: {fwd_count} forwarded + {len(custom_exports)} custom")

os.makedirs(r"G:\2000Reborn\tools\shim", exist_ok=True)

gen_def("kernel32.dll", "w2k_k32", {
    "EncodePointer": "W2K_EncodePointer",
    "DecodePointer": "W2K_DecodePointer",
    "GetModuleHandleExA": "W2K_GetModuleHandleExA",
    "GetModuleHandleExW": "W2K_GetModuleHandleExW",
    "GetNativeSystemInfo": "W2K_GetNativeSystemInfo",
    "GetProcessId": "W2K_GetProcessId",
    "GetProcessHandleCount": "W2K_GetProcessHandleCount",
    "GetLogicalProcessorInformation": "W2K_GetLogicalProcessorInformation",
    "GetNumaHighestNodeNumber": "W2K_GetNumaHighestNodeNumber",
    "InitializeSListHead": "W2K_InitializeSListHead",
    "InterlockedPushEntrySList": "W2K_InterlockedPushEntrySList",
    "InterlockedPopEntrySList": "W2K_InterlockedPopEntrySList",
    "InterlockedFlushSList": "W2K_InterlockedFlushSList",
    "QueryDepthSList": "W2K_QueryDepthSList",
    "RtlCaptureStackBackTrace": "W2K_RtlCaptureStackBackTrace",
    "ConvertFiberToThread": "W2K_ConvertFiberToThread",
    "GetDllDirectoryW": "W2K_GetDllDirectoryW",
    "SetDllDirectoryW": "W2K_SetDllDirectoryW",
    "AddVectoredExceptionHandler": "W2K_AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler": "W2K_RemoveVectoredExceptionHandler",
    "GetSystemTimes": "W2K_GetSystemTimes",
    "WTSGetActiveConsoleSessionId": "W2K_WTSGetActiveConsoleSessionId",
    "SetFileValidData": "W2K_SetFileValidData",
    "FindActCtxSectionGuid": "W2K_FindActCtxSectionGuid",
    "InitializeCriticalSectionEx": "W2K_InitializeCriticalSectionEx",
    "InitializeSRWLock": "W2K_InitializeSRWLock",
    "AcquireSRWLockExclusive": "W2K_AcquireSRWLockExclusive",
    "ReleaseSRWLockExclusive": "W2K_ReleaseSRWLockExclusive",
    "TryAcquireSRWLockExclusive": "W2K_TryAcquireSRWLockExclusive",
    "AcquireSRWLockShared": "W2K_AcquireSRWLockShared",
    "ReleaseSRWLockShared": "W2K_ReleaseSRWLockShared",
    "TryAcquireSRWLockShared": "W2K_TryAcquireSRWLockShared",
    "InitializeConditionVariable": "W2K_InitializeConditionVariable",
    "SleepConditionVariableSRW": "W2K_SleepConditionVariableSRW",
    "SleepConditionVariableCS": "W2K_SleepConditionVariableCS",
    "WakeConditionVariable": "W2K_WakeConditionVariable",
    "WakeAllConditionVariable": "W2K_WakeAllConditionVariable",
    "InitOnceBeginInitialize": "W2K_InitOnceBeginInitialize",
    "InitOnceComplete": "W2K_InitOnceComplete",
    "InitOnceExecuteOnce": "W2K_InitOnceExecuteOnce",
    "GetTickCount64": "W2K_GetTickCount64",
    "IsWow64Process": "W2K_IsWow64Process",
    "GetUserGeoID": "W2K_GetUserGeoID",
    "GetGeoInfoW": "W2K_GetGeoInfoW",
    "GetGeoInfoA": "W2K_GetGeoInfoA",
    "GetVolumePathNamesForVolumeNameW": "W2K_GetVolumePathNamesForVolumeNameW",
    "TzSpecificLocalTimeToSystemTime": "W2K_TzSpecificLocalTimeToSystemTime",
    "GetLocaleInfoEx": "W2K_GetLocaleInfoEx",
    "GetDateFormatEx": "W2K_GetDateFormatEx",
    "GetTimeFormatEx": "W2K_GetTimeFormatEx",
    "GetNumberFormatEx": "W2K_GetNumberFormatEx",
    "GetCurrencyFormatEx": "W2K_GetCurrencyFormatEx",
    "LCMapStringEx": "W2K_LCMapStringEx",
    "ResolveLocaleName": "W2K_ResolveLocaleName",
    "AttachConsole": "W2K_AttachConsole",
    "IsProcessInJob": "W2K_IsProcessInJob",
    "SetThreadErrorMode": "W2K_SetThreadErrorMode",
    "GetThreadId": "W2K_GetThreadId",
    "GetProductInfo": "W2K_GetProductInfo",
    "RtlCaptureContext": "W2K_RtlCaptureContext",
    "QueryThreadCycleTime": "W2K_QueryThreadCycleTime",
    "K32QueryWorkingSetEx": "W2K_K32QueryWorkingSetEx",
    "InitializeProcThreadAttributeList": "W2K_InitializeProcThreadAttributeList",
    "UpdateProcThreadAttribute": "W2K_UpdateProcThreadAttribute",
    "DeleteProcThreadAttributeList": "W2K_DeleteProcThreadAttributeList",
    "GetProcAddress": "W2K_GetProcAddress",
    "CreateIoCompletionPort": "W2K_CreateIoCompletionPort",
    "W2K_LookupSockIocp": "W2K_LookupSockIocp",
    "W2K_ForgetSockIocp": "W2K_ForgetSockIocp",
    "CompareStringEx": "W2K_CompareStringEx",
    "CreateEventExW": "W2K_CreateEventExW",
    "CreateSemaphoreExW": "W2K_CreateSemaphoreExW",
    "CreateWaitableTimerExW": "W2K_CreateWaitableTimerExW",
    "SetWaitableTimerEx": "W2K_SetWaitableTimerEx",
    "GetErrorMode": "W2K_GetErrorMode",
    "DebugActiveProcessStop": "W2K_DebugActiveProcessStop",
    "CheckRemoteDebuggerPresent": "W2K_CheckRemoteDebuggerPresent",
    "CancelIoEx": "W2K_CancelIoEx",
    "ConvertThreadToFiberEx": "W2K_ConvertThreadToFiberEx",
    "CreateRemoteThreadEx": "W2K_CreateRemoteThreadEx",
    "CreateSymbolicLinkW": "W2K_CreateSymbolicLinkW",
    "FlushProcessWriteBuffers": "W2K_FlushProcessWriteBuffers",
    "GetCurrentProcessorNumber": "W2K_GetCurrentProcessorNumber",
    "GetDynamicTimeZoneInformation": "W2K_GetDynamicTimeZoneInformation",
    "GetFileInformationByHandleEx": "W2K_GetFileInformationByHandleEx",
    "SetFileInformationByHandle": "W2K_SetFileInformationByHandle",
    "GetFinalPathNameByHandleW": "W2K_GetFinalPathNameByHandleW",
    "GetLogicalProcessorInformationEx": "W2K_GetLogicalProcessorInformationEx",
    "EnumSystemLocalesEx": "W2K_EnumSystemLocalesEx",
    "GetThreadPreferredUILanguages": "W2K_GetThreadPreferredUILanguages",
    "GetUserDefaultLocaleName": "W2K_GetUserDefaultLocaleName",
    "LCIDToLocaleName": "W2K_LCIDToLocaleName",
    "LocaleNameToLCID": "W2K_LocaleNameToLCID",
    "PowerCreateRequest": "W2K_PowerCreateRequest",
    "PowerSetRequest": "W2K_PowerSetRequest",
    "PowerClearRequest": "W2K_PowerClearRequest",
    "QueryFullProcessImageNameW": "W2K_QueryFullProcessImageNameW",
    "QueryUnbiasedInterruptTime": "W2K_QueryUnbiasedInterruptTime",
    "RaiseFailFastException": "W2K_RaiseFailFastException",
    "SetProcessDEPPolicy": "W2K_SetProcessDEPPolicy",
    "FlsAlloc": "W2K_FlsAlloc",
    "FlsSetValue": "W2K_FlsSetValue",
    "FlsGetValue": "W2K_FlsGetValue",
    "FlsFree": "W2K_FlsFree",
    "K32EmptyWorkingSet": "W2K_K32EmptyWorkingSet",
    "K32EnumProcessModules": "W2K_K32EnumProcessModules",
    "K32GetMappedFileNameW": "W2K_K32GetMappedFileNameW",
    "K32GetModuleFileNameExW": "W2K_K32GetModuleFileNameExW",
    "K32GetModuleInformation": "W2K_K32GetModuleInformation",
    "K32GetPerformanceInfo": "W2K_K32GetPerformanceInfo",
    "K32GetProcessMemoryInfo": "W2K_K32GetProcessMemoryInfo",
    "CreateThreadpool": "W2K_CreateThreadpool",
    "CloseThreadpool": "W2K_CloseThreadpool",
    "SetThreadpoolThreadMaximum": "W2K_SetThreadpoolThreadMaximum",
    "SetThreadpoolThreadMinimum": "W2K_SetThreadpoolThreadMinimum",
    "CallbackMayRunLong": "W2K_CallbackMayRunLong",
    "FreeLibraryWhenCallbackReturns": "W2K_FreeLibraryWhenCallbackReturns",
    "CreateThreadpoolWork": "W2K_CreateThreadpoolWork",
    "SubmitThreadpoolWork": "W2K_SubmitThreadpoolWork",
    "WaitForThreadpoolWorkCallbacks": "W2K_WaitForThreadpoolWorkCallbacks",
    "CloseThreadpoolWork": "W2K_CloseThreadpoolWork",
    "CreateThreadpoolTimer": "W2K_CreateThreadpoolTimer",
    "SetThreadpoolTimer": "W2K_SetThreadpoolTimer",
    "WaitForThreadpoolTimerCallbacks": "W2K_WaitForThreadpoolTimerCallbacks",
    "CloseThreadpoolTimer": "W2K_CloseThreadpoolTimer",
    "CreateThreadpoolWait": "W2K_CreateThreadpoolWait",
    "SetThreadpoolWait": "W2K_SetThreadpoolWait",
    "CloseThreadpoolWait": "W2K_CloseThreadpoolWait",
    "VerifyVersionInfoW": "W2K_VerifyVersionInfoW",
    "VerifyVersionInfoA": "W2K_VerifyVersionInfoA",
    "CreateNamedPipeW": "W2K_CreateNamedPipeW",
    "CreateNamedPipeA": "W2K_CreateNamedPipeA",
    "CreateMutexW": "W2K_CreateMutexW",
    "CreateMutexA": "W2K_CreateMutexA",
    "CreateMutexExW": "W2K_CreateMutexExW",
    "CreateEventW": "W2K_CreateEventW",
    "CreateEventA": "W2K_CreateEventA",
    "CreateFileMappingW": "W2K_CreateFileMappingW",
    "CreateFileMappingA": "W2K_CreateFileMappingA",
    "CreateProcessW": "W2K_CreateProcessW",
    "CreateProcessA": "W2K_CreateProcessA",
    "SetInformationJobObject": "W2K_SetInformationJobObject",
}, r"G:\2000Reborn\tools\shim\w2k_k32.def")

gen_def("ws2_32.dll", "w2kws2", {
    "closesocket": "W2K_closesocket",
    "setsockopt": "W2K_setsockopt",
    "WSASocketA": "W2K_WSASocketA",
    "WSASocketW": "W2K_WSASocketW",
    "WSAIoctl": "W2K_WSAIoctl",
    "GetAddrInfoW": "W2K_GetAddrInfoW",
    "FreeAddrInfoW": "W2K_FreeAddrInfoW",
    "GetNameInfoW": "W2K_GetNameInfoW",
    "getaddrinfo": "W2K_getaddrinfo",
    "freeaddrinfo": "W2K_freeaddrinfo",
    "getnameinfo": "W2K_getnameinfo",
    "inet_pton": "W2K_inet_pton",
    "inet_ntop": "W2K_inet_ntop",
    "WSASendMsg": "W2K_WSASendMsg",
}, r"G:\2000Reborn\tools\shim\w2kws2.def")

gen_def("advapi32.dll", "w2k_adv", {
    "SystemFunction036": "W2K_SystemFunction036",
    "RegGetValueW": "W2K_RegGetValueW",
    "EventRegister": "W2K_EventRegister",
    "EventUnregister": "W2K_EventUnregister",
    "EventWrite": "W2K_EventWrite",
    "EventWriteTransfer": "W2K_EventWriteTransfer",
    "EventSetInformation": "W2K_EventSetInformation",
    "StopTraceA": "W2K_StopTraceA",
    "TraceMessage": "W2K_TraceMessage",
    "RegDisableReflectionKey": "W2K_RegDisableReflectionKey",
    "ConvertStringSecurityDescriptorToSecurityDescriptorW": "W2K_ConvertStringSecurityDescriptorToSecurityDescriptorW",
    "ConvertStringSecurityDescriptorToSecurityDescriptorA": "W2K_ConvertStringSecurityDescriptorToSecurityDescriptorA",
    "GetKernelObjectSecurity": "W2K_GetKernelObjectSecurity",
    "CreateProcessAsUserW": "W2K_CreateProcessAsUserW",
    "CreateProcessAsUserA": "W2K_CreateProcessAsUserA",
    "SetTokenInformation": "W2K_SetTokenInformation",
    "CreateRestrictedToken": "W2K_CreateRestrictedToken",
}, r"G:\2000Reborn\tools\shim\w2k_adv.def")

gen_def("user32.dll", "w2ku32", {
    "PrintWindow": "W2K_PrintWindow",
    "RegisterRawInputDevices": "W2K_RegisterRawInputDevices",
    "GetRawInputDeviceList": "W2K_GetRawInputDeviceList",
    "GetRawInputDeviceInfoA": "W2K_GetRawInputDeviceInfoA",
    "GetRawInputData": "W2K_GetRawInputData",
    "GetRawInputDeviceInfoW": "W2K_GetRawInputDeviceInfoW",
    "DefRawInputProc": "W2K_DefRawInputProc",
    "SetProcessDPIAware": "W2K_SetProcessDPIAware",
    "GetLayeredWindowAttributes": "W2K_GetLayeredWindowAttributes",
    "RegisterTouchWindow": "W2K_RegisterTouchWindow",
    "CloseTouchInputHandle": "W2K_CloseTouchInputHandle",
    "RegisterPowerSettingNotification": "W2K_RegisterPowerSettingNotification",
    "UnregisterPowerSettingNotification": "W2K_UnregisterPowerSettingNotification",
    "GetDisplayConfigBufferSizes": "W2K_GetDisplayConfigBufferSizes",
    "QueryDisplayConfig": "W2K_QueryDisplayConfig",
    "DisplayConfigGetDeviceInfo": "W2K_DisplayConfigGetDeviceInfo",
}, r"G:\2000Reborn\tools\shim\w2ku32.def")

gen_def("iphlpapi.dll", "w2k_iph", {
    "GetAdaptersAddresses": "W2K_GetAdaptersAddresses",
    "CancelIPChangeNotify": "W2K_CancelIPChangeNotify",
    "GetExtendedTcpTable": "W2K_GetExtendedTcpTable",
    "GetIfTable2": "W2K_GetIfTable2",
    "FreeMibTable": "W2K_FreeMibTable",
    "ConvertInterfaceGuidToLuid": "W2K_ConvertInterfaceGuidToLuid",
    "GetIfEntry2": "W2K_GetIfEntry2",
}, r"G:\2000Reborn\tools\shim\w2k_iph.def")

gen_def("psapi.dll", "w2kps", {
    "GetPerformanceInfo": "W2K_GetPerformanceInfo",
    "GetProcessImageFileNameW": "W2K_GetProcessImageFileNameW",
}, r"G:\2000Reborn\tools\shim\w2kps.def")

gen_def("shell32.dll", "w2k_shl", {
    "SHCreateShellItem": "W2K_SHCreateShellItem",
    "SHGetKnownFolderPath": "W2K_SHGetKnownFolderPath",
    "SHCreateItemFromParsingName": "W2K_SHCreateItemFromParsingName",
    "SHGetPropertyStoreForWindow": "W2K_SHGetPropertyStoreForWindow",
    "SHGetStockIconInfo": "W2K_SHGetStockIconInfo",
    "SHOpenFolderAndSelectItems": "W2K_SHOpenFolderAndSelectItems",
    "SHOpenWithDialog": "W2K_SHOpenWithDialog",
    "SHQueryUserNotificationState": "W2K_SHQueryUserNotificationState",
}, r"G:\2000Reborn\tools\shim\w2k_shl.def")

gen_def("imm32.dll", "w2kim", {
    "ImmDisableTextFrameService": "W2K_ImmDisableTextFrameService",
}, r"G:\2000Reborn\tools\shim\w2kim.def")

gen_def("wtsapi32.dll", "w2kwts", {
    "WTSRegisterSessionNotification": "W2K_WTSRegisterSessionNotification",
    "WTSUnRegisterSessionNotification": "W2K_WTSUnRegisterSessionNotification",
}, r"G:\2000Reborn\tools\shim\w2kwts.def")

gen_def("ole32.dll", "w2ko3", {
    "CoRegisterInitializeSpy": "W2K_CoRegisterInitializeSpy",
    "CoRevokeInitializeSpy": "W2K_CoRevokeInitializeSpy",
    "CoGetApartmentType": "W2K_CoGetApartmentType",
}, r"G:\2000Reborn\tools\shim\w2ko3.def")

gen_def("wininet.dll", "w2kinet", {
    "InternetOpenA": "W2K_InternetOpenA",
    "InternetOpenW": "W2K_InternetOpenW",
    "InternetConnectA": "W2K_InternetConnectA",
    "InternetConnectW": "W2K_InternetConnectW",
    "HttpOpenRequestA": "W2K_HttpOpenRequestA",
    "HttpOpenRequestW": "W2K_HttpOpenRequestW",
    "HttpAddRequestHeadersA": "W2K_HttpAddRequestHeadersA",
    "HttpAddRequestHeadersW": "W2K_HttpAddRequestHeadersW",
    "HttpSendRequestA": "W2K_HttpSendRequestA",
    "HttpSendRequestW": "W2K_HttpSendRequestW",
    "InternetOpenUrlW": "W2K_InternetOpenUrlW",
    "HttpQueryInfoA": "W2K_HttpQueryInfoA",
    "HttpQueryInfoW": "W2K_HttpQueryInfoW",
    "InternetReadFile": "W2K_InternetReadFile",
    "InternetQueryDataAvailable": "W2K_InternetQueryDataAvailable",
    "InternetSetOptionW": "W2K_InternetSetOptionW",
    "InternetQueryOptionW": "W2K_InternetQueryOptionW",
    "InternetCloseHandle": "W2K_InternetCloseHandle",
}, r"G:\2000Reborn\tools\shim\w2kinet.def")

gen_def("crypt32.dll", "w2kcry", {
    "CryptFindOIDInfo": "W2K_CryptFindOIDInfo",
    "CertGetCertificateChain": "W2K_CertGetCertificateChain",
    "CertVerifyCertificateChainPolicy": "W2K_CertVerifyCertificateChainPolicy",
    "CryptStringToBinaryA": "W2K_CryptStringToBinaryA",
}, r"G:\2000Reborn\tools\shim\w2kcry.def")
