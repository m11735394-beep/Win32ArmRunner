using System;
using System.Diagnostics;
using System.Text;
using Win32ArmRunner.Core;

namespace Win32ArmRunner.Core
{
    public enum HleApiId
    {
        Unknown = 0,
        CreateWindowExA,
        MessageBoxA,
        GetMessageA,
        PeekMessageA,
        TranslateMessage,
        DispatchMessageA,
        DefWindowProcA,
        RegisterClassA,
        ShowWindow,
        UpdateWindow,
        BitBlt,
        TextOutA,
        TextOutW,
        GetDC,
        ReleaseDC,
        BeginPaint,
        EndPaint,
        ExitProcess,
        VirtualAlloc,
        VirtualFree,
        GetTickCount,
        Sleep,
        PostQuitMessage,
        DestroyWindow,
        CreateWindowExW, RegisterClassW, GetMessageW, PeekMessageW,
        DispatchMessageW, DefWindowProcW, MessageBoxW,
        FillRect, Rectangle, DrawTextA, DrawTextW,
        InvalidateRect, GetClientRect, SetWindowTextA, SetWindowTextW,
        GetWindowTextA, GetWindowTextW, GetDlgItem, IsWindow, EnableWindow, SetFocus,
        SetTimer, KillTimer, CreateSolidBrush, DeleteObject, GetStockObject,
        GetSystemMetrics, LoadCursorA, LoadCursorW, LoadIconA, LoadIconW,
        PostMessageA, PostMessageW, SendMessageA, SendMessageW,
        GetParent, SetParent, GetWindowLongA, GetWindowLongW, SetWindowLongA, SetWindowLongW,
        RegisterClassExA, RegisterClassExW,

        GetSystemTimeAsFileTime,
        GetSystemTimePreciseAsFileTime,
        GetCurrentThreadId,
        GetCurrentProcessId,
        GetCurrentProcess,
        GetCurrentThread,
        QueryPerformanceCounter,
        QueryPerformanceFrequency,
        GetProcessHeap,
        HeapAlloc,
        HeapReAlloc,
        HeapFree,
        HeapSize,
        HeapCreate,
        HeapDestroy,
        GetVersion,
        GetVersionExA,
        GetVersionExW,
        GetModuleHandleA,
        GetModuleHandleW,
        GetProcAddress,
        GetCommandLineA,
        GetCommandLineW,
        GetEnvironmentStringsA,
        GetEnvironmentStringsW,
        FreeEnvironmentStringsA,
        FreeEnvironmentStringsW,
        GetStdHandle,
        GetFileType,
        SetHandleCount,
        IsProcessorFeaturePresent,
        GetStartupInfoA,
        GetStartupInfoW,
        GetModuleFileNameA,
        GetModuleFileNameW,
        InitializeCriticalSection,
        InitializeCriticalSectionAndSpinCount,
        InitializeCriticalSectionEx,
        EnterCriticalSection,
        LeaveCriticalSection,
        DeleteCriticalSection,
        TryEnterCriticalSection,
        TlsAlloc,
        TlsGetValue,
        TlsSetValue,
        TlsFree,
        EncodePointer,
        DecodePointer,
        GetLastError,
        SetLastError,
        GetSystemTime,
        GetLocalTime,
        GetSystemInfo,
        GetNativeSystemInfo,
        GlobalMemoryStatusEx,
        GetLogicalDrives,
        GetDriveTypeA,
        GetDriveTypeW,
        GetVolumeInformationA,
        GetVolumeInformationW,
        GetDiskFreeSpaceExA,
        GetDiskFreeSpaceExW,
        GetFileAttributesA,
        GetFileAttributesW,
        GetWindowsDirectoryA,
        GetWindowsDirectoryW,
        GetSystemDirectoryA,
        GetSystemDirectoryW,
        GetTempPathA,
        GetTempPathW,
        GetCurrentDirectoryA,
        GetCurrentDirectoryW,
        RegOpenKeyExA,
        RegOpenKeyExW,
        RegQueryValueExA,
        RegQueryValueExW,
        RegCloseKey,
        GetACP,
        GetOEMCP,
        GetCPInfo,
        IsValidCodePage,
        MultiByteToWideChar,
        WideCharToMultiByte,
        GetStringTypeW,
        LCMapStringW,
        GetLocaleInfoW,
        GetUserDefaultLCID,
        IsDebuggerPresent,
        InterlockedIncrement,
        InterlockedDecrement,
        InterlockedExchange,
        InterlockedCompareExchange,
        InterlockedExchangeAdd,
        FlsAlloc,
        FlsGetValue,
        FlsSetValue,
        FlsFree,
        SetUnhandledExceptionFilter,
        UnhandledExceptionFilter,
        TerminateProcess,
        CreateFileA,
        CreateFileW,
        ReadFile,
        WriteFile,
        CloseHandle,
        SetFilePointer,
        GetFileSize
    }

    public sealed class X86Thunk
    {
        public HleApiId Api;
        public string DllName;
        public string FuncName;
        public uint ArgumentBytes;
        public bool IsStdcall;
        public bool HasCompatibilityFallback;
        public uint CompatibilityReturnValue;
    }

    /// <summary>
    /// Managed High-Level Emulation for a deliberately small Win32 API subset.
    /// Handles and pointers returned here belong to the guest address space only;
    /// they are never native Windows handles.
    /// </summary>
    public static class HleDispatcher
    {
        private const uint DefaultProcessHeap = 0x50000001u;
        private const uint KernelModule = 0x76000000u;
        private const uint UserModule = 0x76010000u;
        private const uint GdiModule = 0x76020000u;
        private const uint AdvapiModule = 0x76030000u;
        private const uint NtdllModule = 0x76040000u;
        private const uint MsvcrtModule = 0x76050000u;
        private const uint UcrtModule = 0x76060000u;
        private const uint GuestThreadId = 0x1235u;
        private const uint GuestProcessId = 0x1234u;
        private const uint PointerCookie = 0xA5C39E71u;
        private const uint ErrorInvalidFunction = 1u;
        private const uint ErrorInvalidHandle = 6u;
        private const uint ErrorNotEnoughMemory = 8u;
        private const uint ErrorInvalidParameter = 87u;
        private const uint ErrorInsufficientBuffer = 122u;
        private const uint ErrorModuleNotFound = 126u;
        private const uint ErrorProcNotFound = 127u;
        private const uint ErrorInvalidAddress = 487u;

        // The Surface RT target reports the actual target's preview build. This is
        // a compatibility profile, not a claim about the host process version.
        private const uint GuestWindowsMajor = VirtualPcProfile.WindowsMajor;
        private const uint GuestWindowsMinor = VirtualPcProfile.WindowsMinor;
        private const uint GuestWindowsBuild = VirtualPcProfile.WindowsBuild;
        private const uint ErrorFileNotFound = 2u;
        private const uint ErrorMoreData = 234u;
        private const uint ErrorInvalidRoot = 1015u;
        private const uint ErrorNoMoreItems = 259u;
        private const uint ErrorTooManyOpenFiles = 4u;
        private const uint HkeyClassesRoot = 0x80000000u;
        private const uint HkeyCurrentUser = 0x80000001u;
        private const uint HkeyLocalMachine = 0x80000002u;
        private const uint HkeyUsers = 0x80000003u;
        private const uint RegSz = 1u;
        private const uint RegDword = 4u;
        private const uint DriveFixed = 3u;
        private const uint FileAttributeDirectory = 0x10u;
        private const uint FileAttributeNormal = 0x80u;

        public static HleApiId Resolve(string dllName, string functionName, out int argumentCount)
        {
            argumentCount = 0;
            string function = NormalizeImportName(functionName);
            if (function == "REGISTERCLASSEXW") { argumentCount = 1; return HleApiId.RegisterClassExW; }
            if (function == "REGISTERCLASSEXA") { argumentCount = 1; return HleApiId.RegisterClassExA; }
            string module = NormalizeModuleName(dllName);

            bool isUserApi = IsUserApi(function);
            bool isGdiApi = IsGdiApi(function);
            bool isAdvapiApi = IsAdvapiApi(function);
            if (isUserApi && !IsUserModule(module)) return HleApiId.Unknown;
            if (isGdiApi && !IsGdiModule(module)) return HleApiId.Unknown;
            if (isAdvapiApi && !IsAdvapiModule(module)) return HleApiId.Unknown;
            if (!isUserApi && !isGdiApi && !isAdvapiApi && !IsKernelModule(module)) return HleApiId.Unknown;
            switch (function)
            {
                case "CREATEWINDOWEXW": argumentCount = 12; return HleApiId.CreateWindowExW;
                case "REGISTERCLASSW": argumentCount = 1; return HleApiId.RegisterClassW;
                case "MESSAGEBOXW": argumentCount = 4; return HleApiId.MessageBoxW;
                case "GETMESSAGEW": argumentCount = 4; return HleApiId.GetMessageW;
                case "PEEKMESSAGEW": argumentCount = 5; return HleApiId.PeekMessageW;
                case "DISPATCHMESSAGEW": argumentCount = 1; return HleApiId.DispatchMessageW;
                case "DEFWINDOWPROCW": argumentCount = 4; return HleApiId.DefWindowProcW;
                case "FILLRECT": argumentCount = 3; return HleApiId.FillRect;
                case "RECTANGLE": argumentCount = 5; return HleApiId.Rectangle;
                case "DRAWTEXTA": argumentCount = 5; return HleApiId.DrawTextA;
                case "DRAWTEXTW": argumentCount = 5; return HleApiId.DrawTextW;
                case "INVALIDATERECT": argumentCount = 3; return HleApiId.InvalidateRect;
                case "GETCLIENTRECT": argumentCount = 2; return HleApiId.GetClientRect;
                case "SETWINDOWTEXTA": argumentCount = 2; return HleApiId.SetWindowTextA;
                case "SETWINDOWTEXTW": argumentCount = 2; return HleApiId.SetWindowTextW;
                case "GETWINDOWTEXTA": argumentCount = 3; return HleApiId.GetWindowTextA;
                case "GETWINDOWTEXTW": argumentCount = 3; return HleApiId.GetWindowTextW;
                case "GETDLGITEM": argumentCount = 2; return HleApiId.GetDlgItem;
                case "ISWINDOW": argumentCount = 1; return HleApiId.IsWindow;
                case "ENABLEWINDOW": argumentCount = 2; return HleApiId.EnableWindow;
                case "SETFOCUS": argumentCount = 1; return HleApiId.SetFocus;
                case "SETTIMER": argumentCount = 4; return HleApiId.SetTimer;
                case "KILLTIMER": argumentCount = 2; return HleApiId.KillTimer;
                case "CREATESOLIDBRUSH": argumentCount = 1; return HleApiId.CreateSolidBrush;
                case "DELETEOBJECT": argumentCount = 1; return HleApiId.DeleteObject;
                case "GETSTOCKOBJECT": argumentCount = 1; return HleApiId.GetStockObject;
                case "GETSYSTEMMETRICS": argumentCount = 1; return HleApiId.GetSystemMetrics;
                case "LOADCURSORA": argumentCount = 2; return HleApiId.LoadCursorA;
                case "LOADCURSORW": argumentCount = 2; return HleApiId.LoadCursorW;
                case "LOADICONA": argumentCount = 2; return HleApiId.LoadIconA;
                case "LOADICONW": argumentCount = 2; return HleApiId.LoadIconW;
                case "POSTMESSAGEA": argumentCount = 4; return HleApiId.PostMessageA;
                case "POSTMESSAGEW": argumentCount = 4; return HleApiId.PostMessageW;
                case "SENDMESSAGEA": argumentCount = 4; return HleApiId.SendMessageA;
                case "SENDMESSAGEW": argumentCount = 4; return HleApiId.SendMessageW;
                case "GETPARENT": argumentCount = 1; return HleApiId.GetParent;
                case "SETPARENT": argumentCount = 2; return HleApiId.SetParent;
                case "GETWINDOWLONGA": case "GETWINDOWLONGPTRA": argumentCount = 2; return HleApiId.GetWindowLongA;
                case "GETWINDOWLONGW": case "GETWINDOWLONGPTRW": argumentCount = 2; return HleApiId.GetWindowLongW;
                case "SETWINDOWLONGA": case "SETWINDOWLONGPTRA": argumentCount = 3; return HleApiId.SetWindowLongA;
                case "SETWINDOWLONGW": case "SETWINDOWLONGPTRW": argumentCount = 3; return HleApiId.SetWindowLongW;
                case "REGISTERCLASSEXA": argumentCount = 1; return HleApiId.RegisterClassExA;
                case "REGISTERCLASSEXW": argumentCount = 1; return HleApiId.RegisterClassExW;
                case "MESSAGEBOXA": argumentCount = 4; return HleApiId.MessageBoxA;
                case "CREATEWINDOWEXA": argumentCount = 12; return HleApiId.CreateWindowExA;
                case "GETMESSAGEA": argumentCount = 4; return HleApiId.GetMessageA;
                case "PEEKMESSAGEA": argumentCount = 5; return HleApiId.PeekMessageA;
                case "TRANSLATEMESSAGE": argumentCount = 1; return HleApiId.TranslateMessage;
                case "DISPATCHMESSAGEA": argumentCount = 1; return HleApiId.DispatchMessageA;
                case "DEFWINDOWPROCA": argumentCount = 4; return HleApiId.DefWindowProcA;
                case "REGISTERCLASSA": argumentCount = 1; return HleApiId.RegisterClassA;
                case "SHOWWINDOW": argumentCount = 2; return HleApiId.ShowWindow;
                case "UPDATEWINDOW": argumentCount = 1; return HleApiId.UpdateWindow;
                case "DESTROYWINDOW": argumentCount = 1; return HleApiId.DestroyWindow;
                case "GETDC": argumentCount = 1; return HleApiId.GetDC;
                case "RELEASEDC": argumentCount = 2; return HleApiId.ReleaseDC;
                case "BEGINPAINT": argumentCount = 2; return HleApiId.BeginPaint;
                case "ENDPAINT": argumentCount = 2; return HleApiId.EndPaint;
                case "TEXTOUTA": argumentCount = 5; return HleApiId.TextOutA;
                case "TEXTOUTW": argumentCount = 5; return HleApiId.TextOutW;
                case "BITBLT": argumentCount = 9; return HleApiId.BitBlt;
                case "EXITPROCESS": argumentCount = 1; return HleApiId.ExitProcess;
                case "VIRTUALALLOC": argumentCount = 4; return HleApiId.VirtualAlloc;
                case "VIRTUALFREE": argumentCount = 3; return HleApiId.VirtualFree;
                case "GETTICKCOUNT": argumentCount = 0; return HleApiId.GetTickCount;
                case "SLEEP": argumentCount = 1; return HleApiId.Sleep;
                case "POSTQUITMESSAGE": argumentCount = 1; return HleApiId.PostQuitMessage;

                case "GETSYSTEMTIMEASFILETIME": argumentCount = 1; return HleApiId.GetSystemTimeAsFileTime;
                case "GETSYSTEMTIMEPRECISEASFILETIME": argumentCount = 1; return HleApiId.GetSystemTimePreciseAsFileTime;
                case "GETCURRENTTHREADID": argumentCount = 0; return HleApiId.GetCurrentThreadId;
                case "GETCURRENTPROCESSID": argumentCount = 0; return HleApiId.GetCurrentProcessId;
                case "GETCURRENTPROCESS": argumentCount = 0; return HleApiId.GetCurrentProcess;
                case "GETCURRENTTHREAD": argumentCount = 0; return HleApiId.GetCurrentThread;
                case "QUERYPERFORMANCECOUNTER": argumentCount = 1; return HleApiId.QueryPerformanceCounter;
                case "QUERYPERFORMANCEFREQUENCY": argumentCount = 1; return HleApiId.QueryPerformanceFrequency;
                case "GETPROCESSHEAP": argumentCount = 0; return HleApiId.GetProcessHeap;
                case "HEAPALLOC": argumentCount = 3; return HleApiId.HeapAlloc;
                case "HEAPREALLOC": argumentCount = 4; return HleApiId.HeapReAlloc;
                case "HEAPFREE": argumentCount = 3; return HleApiId.HeapFree;
                case "HEAPSIZE": argumentCount = 3; return HleApiId.HeapSize;
                case "HEAPCREATE": argumentCount = 3; return HleApiId.HeapCreate;
                case "HEAPDESTROY": argumentCount = 1; return HleApiId.HeapDestroy;
                case "GETVERSION": argumentCount = 0; return HleApiId.GetVersion;
                case "GETVERSIONEXA": argumentCount = 1; return HleApiId.GetVersionExA;
                case "GETVERSIONEXW": argumentCount = 1; return HleApiId.GetVersionExW;
                case "GETMODULEHANDLEA": argumentCount = 1; return HleApiId.GetModuleHandleA;
                case "GETMODULEHANDLEW": argumentCount = 1; return HleApiId.GetModuleHandleW;
                case "GETPROCADDRESS": argumentCount = 2; return HleApiId.GetProcAddress;
                case "GETCOMMANDLINEA": argumentCount = 0; return HleApiId.GetCommandLineA;
                case "GETCOMMANDLINEW": argumentCount = 0; return HleApiId.GetCommandLineW;
                case "GETENVIRONMENTSTRINGSA": argumentCount = 0; return HleApiId.GetEnvironmentStringsA;
                case "GETENVIRONMENTSTRINGSW": argumentCount = 0; return HleApiId.GetEnvironmentStringsW;
                case "FREEENVIRONMENTSTRINGSA": argumentCount = 1; return HleApiId.FreeEnvironmentStringsA;
                case "FREEENVIRONMENTSTRINGSW": argumentCount = 1; return HleApiId.FreeEnvironmentStringsW;
                case "GETSTDHANDLE": argumentCount = 1; return HleApiId.GetStdHandle;
                case "GETFILETYPE": argumentCount = 1; return HleApiId.GetFileType;
                case "SETHANDLECOUNT": argumentCount = 1; return HleApiId.SetHandleCount;
                case "ISPROCESSORFEATUREPRESENT": argumentCount = 1; return HleApiId.IsProcessorFeaturePresent;
                case "GETSTARTUPINFOA": argumentCount = 1; return HleApiId.GetStartupInfoA;
                case "GETSTARTUPINFOW": argumentCount = 1; return HleApiId.GetStartupInfoW;
                case "GETMODULEFILENAMEA": argumentCount = 3; return HleApiId.GetModuleFileNameA;
                case "GETMODULEFILENAMEW": argumentCount = 3; return HleApiId.GetModuleFileNameW;
                case "INITIALIZECRITICALSECTION": argumentCount = 1; return HleApiId.InitializeCriticalSection;
                case "INITIALIZECRITICALSECTIONANDSPINCOUNT": argumentCount = 2; return HleApiId.InitializeCriticalSectionAndSpinCount;
                case "INITIALIZECRITICALSECTIONEX": argumentCount = 3; return HleApiId.InitializeCriticalSectionEx;
                case "ENTERCRITICALSECTION": argumentCount = 1; return HleApiId.EnterCriticalSection;
                case "LEAVECRITICALSECTION": argumentCount = 1; return HleApiId.LeaveCriticalSection;
                case "DELETECRITICALSECTION": argumentCount = 1; return HleApiId.DeleteCriticalSection;
                case "TRYENTERCRITICALSECTION": argumentCount = 1; return HleApiId.TryEnterCriticalSection;
                case "TLSALLOC": argumentCount = 0; return HleApiId.TlsAlloc;
                case "TLSGETVALUE": argumentCount = 1; return HleApiId.TlsGetValue;
                case "TLSSETVALUE": argumentCount = 2; return HleApiId.TlsSetValue;
                case "TLSFREE": argumentCount = 1; return HleApiId.TlsFree;
                case "ENCODEPOINTER": argumentCount = 1; return HleApiId.EncodePointer;
                case "DECODEPOINTER": argumentCount = 1; return HleApiId.DecodePointer;
                case "GETLASTERROR": argumentCount = 0; return HleApiId.GetLastError;
                case "SETLASTERROR": argumentCount = 1; return HleApiId.SetLastError;
                case "GETCPINFO": argumentCount = 2; return HleApiId.GetCPInfo;
                case "ISVALIDCODEPAGE": argumentCount = 1; return HleApiId.IsValidCodePage;
                case "MULTIBYTETOWIDECHAR": argumentCount = 6; return HleApiId.MultiByteToWideChar;
                case "WIDECHARTOMULTIBYTE": argumentCount = 8; return HleApiId.WideCharToMultiByte;
                case "GETSTRINGTYPEW": argumentCount = 4; return HleApiId.GetStringTypeW;
                case "LCMAPSTRINGW": argumentCount = 6; return HleApiId.LCMapStringW;
                case "GETLOCALEINFOW": argumentCount = 4; return HleApiId.GetLocaleInfoW;
                case "INTERLOCKEDINCREMENT": argumentCount = 1; return HleApiId.InterlockedIncrement;
                case "INTERLOCKEDDECREMENT": argumentCount = 1; return HleApiId.InterlockedDecrement;
                case "INTERLOCKEDEXCHANGE": argumentCount = 2; return HleApiId.InterlockedExchange;
                case "INTERLOCKEDCOMPAREEXCHANGE": argumentCount = 3; return HleApiId.InterlockedCompareExchange;
                case "INTERLOCKEDEXCHANGEADD": argumentCount = 2; return HleApiId.InterlockedExchangeAdd;
                case "FLSALLOC": argumentCount = 0; return HleApiId.FlsAlloc;
                case "FLSGETVALUE": argumentCount = 1; return HleApiId.FlsGetValue;
                case "FLSSETVALUE": argumentCount = 2; return HleApiId.FlsSetValue;
                case "FLSFREE": argumentCount = 1; return HleApiId.FlsFree;
                case "UNHANDLEDEXCEPTIONFILTER": argumentCount = 1; return HleApiId.UnhandledExceptionFilter;
                case "TERMINATEPROCESS": argumentCount = 2; return HleApiId.TerminateProcess;
                case "CREATEFILEA": argumentCount = 7; return HleApiId.CreateFileA;
                case "CREATEFILEW": argumentCount = 7; return HleApiId.CreateFileW;
                case "READFILE": argumentCount = 5; return HleApiId.ReadFile;
                case "WRITEFILE": argumentCount = 5; return HleApiId.WriteFile;
                case "CLOSEHANDLE": argumentCount = 1; return HleApiId.CloseHandle;
                case "SETFILEPOINTER": argumentCount = 4; return HleApiId.SetFilePointer;
                case "GETFILESIZE": argumentCount = 2; return HleApiId.GetFileSize;
                case "GETSYSTEMTIME": argumentCount = 1; return HleApiId.GetSystemTime;
                case "GETLOCALTIME": argumentCount = 1; return HleApiId.GetLocalTime;
                case "GETSYSTEMINFO": argumentCount = 1; return HleApiId.GetSystemInfo;
                case "GETNATIVESYSTEMINFO": argumentCount = 1; return HleApiId.GetNativeSystemInfo;
                case "GETACP": argumentCount = 0; return HleApiId.GetACP;
                case "GETOEMCP": argumentCount = 0; return HleApiId.GetOEMCP;
                case "GLOBALMEMORYSTATUSEX": argumentCount = 1; return HleApiId.GlobalMemoryStatusEx;
                case "GETLOGICALDRIVES": argumentCount = 0; return HleApiId.GetLogicalDrives;
                case "GETDRIVETYPEA": argumentCount = 1; return HleApiId.GetDriveTypeA;
                case "GETDRIVETYPEW": argumentCount = 1; return HleApiId.GetDriveTypeW;
                case "GETVOLUMEINFORMATIONA": argumentCount = 8; return HleApiId.GetVolumeInformationA;
                case "GETVOLUMEINFORMATIONW": argumentCount = 8; return HleApiId.GetVolumeInformationW;
                case "GETDISKFREESPACEEXA": argumentCount = 4; return HleApiId.GetDiskFreeSpaceExA;
                case "GETDISKFREESPACEEXW": argumentCount = 4; return HleApiId.GetDiskFreeSpaceExW;
                case "GETFILEATTRIBUTESA": argumentCount = 1; return HleApiId.GetFileAttributesA;
                case "GETFILEATTRIBUTESW": argumentCount = 1; return HleApiId.GetFileAttributesW;
                case "GETWINDOWSDIRECTORYA": argumentCount = 2; return HleApiId.GetWindowsDirectoryA;
                case "GETWINDOWSDIRECTORYW": argumentCount = 2; return HleApiId.GetWindowsDirectoryW;
                case "GETSYSTEMDIRECTORYA": argumentCount = 2; return HleApiId.GetSystemDirectoryA;
                case "GETSYSTEMDIRECTORYW": argumentCount = 2; return HleApiId.GetSystemDirectoryW;
                case "GETTEMPPATHA": argumentCount = 2; return HleApiId.GetTempPathA;
                case "GETTEMPPATHW": argumentCount = 2; return HleApiId.GetTempPathW;
                case "GETCURRENTDIRECTORYA": argumentCount = 2; return HleApiId.GetCurrentDirectoryA;
                case "GETCURRENTDIRECTORYW": argumentCount = 2; return HleApiId.GetCurrentDirectoryW;
                case "REGOPENKEYEXA": argumentCount = 5; return HleApiId.RegOpenKeyExA;
                case "REGOPENKEYEXW": argumentCount = 5; return HleApiId.RegOpenKeyExW;
                case "REGQUERYVALUEEXA": argumentCount = 6; return HleApiId.RegQueryValueExA;
                case "REGQUERYVALUEEXW": argumentCount = 6; return HleApiId.RegQueryValueExW;
                case "REGCLOSEKEY": argumentCount = 1; return HleApiId.RegCloseKey;
                case "GETUSERDEFAULTLCID": argumentCount = 0; return HleApiId.GetUserDefaultLCID;
                case "ISDEBUGGERPRESENT": argumentCount = 0; return HleApiId.IsDebuggerPresent;
                case "SETUNHANDLEDEXCEPTIONFILTER": argumentCount = 1; return HleApiId.SetUnhandledExceptionFilter;
                default: return HleApiId.Unknown;
            }
        }

        private static bool IsUserApi(string function)
        {
            switch (function)
            {
                case "CREATEWINDOWEXA": case "CREATEWINDOWEXW": case "MESSAGEBOXA": case "MESSAGEBOXW":
                case "GETMESSAGEA": case "GETMESSAGEW": case "PEEKMESSAGEA": case "PEEKMESSAGEW":
                case "TRANSLATEMESSAGE": case "DISPATCHMESSAGEA": case "DISPATCHMESSAGEW":
                case "DEFWINDOWPROCA": case "DEFWINDOWPROCW": case "REGISTERCLASSA": case "REGISTERCLASSW":
                case "SHOWWINDOW": case "UPDATEWINDOW": case "DESTROYWINDOW": case "GETDC":
                case "RELEASEDC": case "BEGINPAINT": case "ENDPAINT": case "POSTQUITMESSAGE":
                case "INVALIDATERECT": case "GETCLIENTRECT": case "SETWINDOWTEXTA": case "SETWINDOWTEXTW":
                case "GETWINDOWTEXTA": case "GETWINDOWTEXTW": case "GETDLGITEM": case "ISWINDOW":
                case "ENABLEWINDOW": case "SETFOCUS": case "SETTIMER": case "KILLTIMER":
                case "GETSYSTEMMETRICS": case "LOADCURSORA": case "LOADCURSORW": case "LOADICONA": case "LOADICONW":
                case "POSTMESSAGEA": case "POSTMESSAGEW": case "SENDMESSAGEA": case "SENDMESSAGEW":
                case "GETPARENT": case "SETPARENT": case "GETWINDOWLONGA": case "GETWINDOWLONGW":
                case "GETWINDOWLONGPTRA": case "GETWINDOWLONGPTRW": case "SETWINDOWLONGA": case "SETWINDOWLONGW":
                case "SETWINDOWLONGPTRA": case "SETWINDOWLONGPTRW": case "REGISTERCLASSEXA": case "REGISTERCLASSEXW":
                    return true;
                default: return false;
            }
        }

        private static bool IsGdiApi(string function)
        {
            switch (function)
            {
                case "BITBLT": case "TEXTOUTA": case "TEXTOUTW": case "FILLRECT":
                case "RECTANGLE": case "DRAWTEXTA": case "DRAWTEXTW":
                case "CREATESOLIDBRUSH": case "DELETEOBJECT": case "GETSTOCKOBJECT":
                    return true;
                default: return false;
            }
        }

        private static bool IsAdvapiApi(string function)
        {
            return function.StartsWith("REG", StringComparison.Ordinal);
        }

        private static bool IsAdvapiModule(string module)
        {
            return module == "ADVAPI32" || module.StartsWith("API-MS-WIN-CORE-REGISTRY-", StringComparison.Ordinal) ||
                module.StartsWith("EXT-MS-WIN-ADVAPI32-", StringComparison.Ordinal);
        }

        private static bool IsKernelModule(string module)
        {
            return module == "KERNEL32" || module == "KERNELBASE" ||
                module.StartsWith("API-MS-WIN-CORE-", StringComparison.Ordinal);
        }

        private static bool IsUserModule(string module)
        {
            return module == "USER32" || module.StartsWith("API-MS-WIN-NTUSER-", StringComparison.Ordinal) ||
                module.StartsWith("EXT-MS-WIN-NTUSER-", StringComparison.Ordinal);
        }

        private static bool IsGdiModule(string module)
        {
            return module == "GDI32" || module.StartsWith("API-MS-WIN-GDI-", StringComparison.Ordinal);
        }

        public static uint Invoke(
            HleApiId id,
            X86Machine machine,
            VirtualGdi gdi,
            uint[] args,
            Action<string, string> showMessageBox,
            Action<uint> onExit)
        {
            switch (id)
            {
                case HleApiId.MessageBoxA:
                case HleApiId.MessageBoxW:
                {
                    bool unicode = id == HleApiId.MessageBoxW;
                    string text = ReadGuestString(machine, Arg(args, 1), unicode, 4096);
                    string caption = ReadGuestString(machine, Arg(args, 2), unicode, 512);
                    if (showMessageBox != null) showMessageBox(caption, text);
                    return 1;
                }
                case HleApiId.CreateWindowExA:
                case HleApiId.CreateWindowExW:
                    return machine.Windows.CreateWindow(machine, args, id == HleApiId.CreateWindowExW);
                case HleApiId.RegisterClassA:
                case HleApiId.RegisterClassW:
                    return machine.Windows.RegisterClass(machine, Arg(args, 0), id == HleApiId.RegisterClassW);
                case HleApiId.RegisterClassExA:
                case HleApiId.RegisterClassExW:
                    return machine.Windows.RegisterClassEx(machine, Arg(args, 0), id == HleApiId.RegisterClassExW);
                case HleApiId.ShowWindow:
                    return machine.Windows.ShowWindow(Arg(args, 0), Arg(args, 1));
                case HleApiId.UpdateWindow:
                    return machine.Windows.UpdateWindow(Arg(args, 0)) ? 1u : 0u;
                case HleApiId.TranslateMessage:
                    return machine.Windows.TranslateMessage(machine, Arg(args, 0)) ? 1u : 0u;
                case HleApiId.DispatchMessageA:
                case HleApiId.DispatchMessageW:
                    return machine.Windows.DispatchMessage(machine, Arg(args, 0));
                case HleApiId.DefWindowProcA:
                case HleApiId.DefWindowProcW:
                    return machine.Windows.DefaultWindowProc(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2), Arg(args, 3));
                case HleApiId.DestroyWindow:
                    return machine.Windows.DestroyWindow(Arg(args, 0)) ? 1u : 0u;
                case HleApiId.GetMessageA:
                case HleApiId.GetMessageW:
                    return unchecked((uint)machine.Windows.GetMessage(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2), Arg(args, 3), false, true));
                case HleApiId.PeekMessageA:
                case HleApiId.PeekMessageW:
                    return unchecked((uint)machine.Windows.GetMessage(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2), Arg(args, 3), true, (Arg(args, 4) & 1u) != 0));
                case HleApiId.PostQuitMessage:
                    machine.Windows.PostQuitMessage(unchecked((int)Arg(args, 0)));
                    return 0;
                case HleApiId.PostMessageA:
                case HleApiId.PostMessageW:
                    return machine.Windows.PostMessage(Arg(args, 0), Arg(args, 1), Arg(args, 2), Arg(args, 3)) ? 1u : 0u;
                case HleApiId.SendMessageA:
                case HleApiId.SendMessageW:
                    return machine.Windows.SendMessage(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2), Arg(args, 3));
                case HleApiId.GetDC:
                    return 0x2001u;
                case HleApiId.BeginPaint:
                {
                    uint paintStruct = Arg(args, 1);
                    if (paintStruct != 0)
                    {
                        byte[] zeros = new byte[64];
                        machine.Memory.WriteBytes(paintStruct, zeros, 0, zeros.Length);
                        machine.Memory.Write32(paintStruct, 0x2001u);
                    }
                    return 0x2001u;
                }
                case HleApiId.ReleaseDC:
                case HleApiId.EndPaint:
                    return 1;
                case HleApiId.TextOutA:
                case HleApiId.TextOutW:
                {
                    int x = unchecked((int)Arg(args, 1));
                    int y = unchecked((int)Arg(args, 2));
                    uint length = Arg(args, 4);
                    bool unicode = id == HleApiId.TextOutW;
                    string text = ReadGuestString(machine, Arg(args, 3), unicode,
                        length == 0 ? 2048 : (int)Math.Min(length, 2048u));
                    if (gdi != null) gdi.TextOut(x, y, text, 0xFF17212Bu);
                    return 1;
                }
                case HleApiId.BitBlt:
                    return gdi != null && gdi.BitBlt(
                        unchecked((int)Arg(args, 1)), unchecked((int)Arg(args, 2)),
                        unchecked((int)Arg(args, 3)), unchecked((int)Arg(args, 4)),
                        unchecked((int)Arg(args, 6)), unchecked((int)Arg(args, 7)), Arg(args, 8)) ? 1u : 0u;
                case HleApiId.FillRect:
                    return FillRect(machine, gdi, Arg(args, 1), Arg(args, 2));
                case HleApiId.Rectangle:
                    if (gdi != null) gdi.Rectangle(unchecked((int)Arg(args, 1)), unchecked((int)Arg(args, 2)),
                        unchecked((int)(Arg(args, 3) - Arg(args, 1))), unchecked((int)(Arg(args, 4) - Arg(args, 2))), 0xFF17212Bu);
                    return 1;
                case HleApiId.DrawTextA:
                case HleApiId.DrawTextW:
                    return DrawText(machine, gdi, args, id == HleApiId.DrawTextW);
                case HleApiId.InvalidateRect:
                    machine.Windows.UpdateWindow(Arg(args, 0));
                    return 1;
                case HleApiId.GetClientRect:
                    return machine.Windows.GetClientRect(Arg(args, 0), machine, Arg(args, 1)) ? 1u : 0u;
                case HleApiId.SetWindowTextA:
                case HleApiId.SetWindowTextW:
                    return machine.Windows.SetWindowText(machine, Arg(args, 0), ReadGuestString(machine, Arg(args, 1), id == HleApiId.SetWindowTextW, 4096)) ? 1u : 0u;
                case HleApiId.GetWindowTextA:
                case HleApiId.GetWindowTextW:
                    return WriteWindowText(machine, machine.Windows.GetWindowText(Arg(args, 0)), Arg(args, 1), Arg(args, 2), id == HleApiId.GetWindowTextW);
                case HleApiId.GetDlgItem:
                    return machine.Windows.GetDlgItem(Arg(args, 0), Arg(args, 1));
                case HleApiId.IsWindow:
                    return machine.Windows.IsWindow(Arg(args, 0)) ? 1u : 0u;
                case HleApiId.EnableWindow:
                    return machine.Windows.SetWindowEnabled(Arg(args, 0), Arg(args, 1) != 0) ? 1u : 0u;
                case HleApiId.SetFocus:
                    return machine.Windows.SetFocus(Arg(args, 0));
                case HleApiId.SetTimer:
                    return machine.Windows.SetTimer(Arg(args, 0), Arg(args, 1), Arg(args, 2), Arg(args, 3));
                case HleApiId.KillTimer:
                    return machine.Windows.KillTimer(Arg(args, 0), Arg(args, 1)) ? 1u : 0u;
                case HleApiId.CreateSolidBrush:
                    return 0x60000000u | (Arg(args, 0) & 0x00FFFFFFu);
                case HleApiId.GetStockObject:
                    return CreateStockBrush(Arg(args, 0));
                case HleApiId.DeleteObject:
                    return 1;
                case HleApiId.GetSystemMetrics:
                    return machine.Windows.GetSystemMetric(Arg(args, 0));
                case HleApiId.LoadCursorA:
                case HleApiId.LoadCursorW:
                    return 0x30000001u; // virtual IDC_ARROW cursor handle
                case HleApiId.LoadIconA:
                case HleApiId.LoadIconW:
                    return 0x30000002u; // virtual application icon handle
                case HleApiId.GetParent:
                    return machine.Windows.GetParent(Arg(args, 0));
                case HleApiId.SetParent:
                    return machine.Windows.SetParent(Arg(args, 0), Arg(args, 1));
                case HleApiId.GetWindowLongA:
                case HleApiId.GetWindowLongW:
                    return machine.Windows.GetWindowLong(Arg(args, 0), unchecked((int)Arg(args, 1)));
                case HleApiId.SetWindowLongA:
                case HleApiId.SetWindowLongW:
                    return machine.Windows.SetWindowLong(machine, Arg(args, 0), unchecked((int)Arg(args, 1)), Arg(args, 2));
                case HleApiId.GetTickCount:
                    return unchecked((uint)Environment.TickCount);
                case HleApiId.Sleep:
                    System.Threading.Tasks.Task.Delay(16).Wait();
                    return 0;
                case HleApiId.ExitProcess:
                    if (onExit != null) onExit(Arg(args, 0));
                    return 0;
                case HleApiId.VirtualAlloc:
                {
                    if (Arg(args, 0) != 0)
                    {
                        machine.SetGuestLastError(ErrorInvalidAddress);
                        return 0;
                    }
                    if (Arg(args, 1) == 0)
                    {
                        machine.SetGuestLastError(ErrorInvalidParameter);
                        return 0;
                    }
                    uint address = machine.Memory.VirtualAlloc(Arg(args, 1));
                    if (address == 0) machine.SetGuestLastError(ErrorNotEnoughMemory);
                    else machine.SetGuestLastError(0);
                    return address;
                }
                case HleApiId.VirtualFree:
                    return FreeHeap(machine, Arg(args, 0));

                // CRT startup: time and performance counters.
                case HleApiId.GetSystemTimeAsFileTime:
                case HleApiId.GetSystemTimePreciseAsFileTime:
                    return WriteFileTime(machine, Arg(args, 0));
                case HleApiId.GetCurrentThreadId:
                    return GuestThreadId;
                case HleApiId.GetCurrentProcessId:
                    return GuestProcessId;
                case HleApiId.GetCurrentProcess:
                    return 0xFFFFFFFFu; // pseudo-handle valid only to guest HLE.
                case HleApiId.GetCurrentThread:
                    return 0xFFFFFFFEu;
                case HleApiId.QueryPerformanceCounter:
                    return WriteInt64(machine, Arg(args, 0), unchecked((ulong)Stopwatch.GetTimestamp()));
                case HleApiId.QueryPerformanceFrequency:
                    return WriteInt64(machine, Arg(args, 0), unchecked((ulong)Stopwatch.Frequency));
                case HleApiId.GetProcessHeap:
                    return DefaultProcessHeap;

                // Process heap: allocations are guest virtual addresses, backed by
                // the sparse 64-KB page store and tracked by X86Memory.
                case HleApiId.HeapAlloc:
                {
                    if (!machine.IsGuestHeapHandle(Arg(args, 0))) return InvalidHandle(machine);
                    uint address = machine.Memory.HeapAlloc(Arg(args, 2), (Arg(args, 1) & 0x8u) != 0);
                    if (address == 0) machine.SetGuestLastError(ErrorNotEnoughMemory);
                    else machine.SetGuestLastError(0);
                    return address;
                }
                case HleApiId.HeapReAlloc:
                {
                    if (!machine.IsGuestHeapHandle(Arg(args, 0))) return InvalidHandle(machine);
                    uint flags = Arg(args, 1);
                    uint oldAddress = Arg(args, 2);
                    if (oldAddress != 0 && machine.Memory.HeapSize(oldAddress) == 0xFFFFFFFFu)
                    {
                        machine.SetGuestLastError(ErrorInvalidParameter);
                        return 0;
                    }
                    uint address = machine.Memory.HeapReAlloc(oldAddress, Arg(args, 3),
                        (flags & 0x8u) != 0, (flags & 0x10u) != 0);
                    if (address == 0) machine.SetGuestLastError(ErrorNotEnoughMemory);
                    else machine.SetGuestLastError(0);
                    return address;
                }
                case HleApiId.HeapFree:
                    if (!machine.IsGuestHeapHandle(Arg(args, 0))) return InvalidHandle(machine);
                    if (!machine.Memory.HeapFree(Arg(args, 2)))
                    {
                        machine.SetGuestLastError(ErrorInvalidParameter);
                        return 0;
                    }
                    machine.SetGuestLastError(0);
                    return 1;
                case HleApiId.HeapSize:
                    if (!machine.IsGuestHeapHandle(Arg(args, 0))) return InvalidHandle(machine);
                    {
                        uint size = machine.Memory.HeapSize(Arg(args, 2));
                        if (size == 0xFFFFFFFFu) machine.SetGuestLastError(ErrorInvalidParameter);
                        else machine.SetGuestLastError(0);
                        return size;
                    }
                case HleApiId.HeapCreate:
                {
                    uint heapHandle = machine.CreateGuestHeapHandle();
                    if (heapHandle == 0) machine.SetGuestLastError(ErrorNotEnoughMemory);
                    else machine.SetGuestLastError(0);
                    return heapHandle;
                }
                case HleApiId.HeapDestroy:
                {
                    bool destroyed = machine.DestroyGuestHeapHandle(Arg(args, 0));
                    machine.SetGuestLastError(destroyed ? 0u : ErrorInvalidHandle);
                    return destroyed ? 1u : 0u;
                }

                case HleApiId.GetVersion:
                    return (GuestWindowsBuild << 16) | (GuestWindowsMinor << 8) | GuestWindowsMajor;
                case HleApiId.GetVersionExA:
                    return WriteOsVersion(machine, Arg(args, 0), false);
                case HleApiId.GetVersionExW:
                    return WriteOsVersion(machine, Arg(args, 0), true);
                case HleApiId.GetModuleHandleA:
                    return GetModuleHandle(machine, machine.Memory.ReadCString(Arg(args, 0), 260));
                case HleApiId.GetModuleHandleW:
                    return GetModuleHandle(machine, ReadUnicodeString(machine, Arg(args, 0), 260));
                case HleApiId.GetProcAddress:
                    return GetProcAddress(machine, Arg(args, 0), Arg(args, 1));
                case HleApiId.GetCommandLineA:
                {
                    uint commandLine = machine.GetCommandLinePointer(false);
                    machine.SetGuestLastError(commandLine == 0 ? ErrorNotEnoughMemory : 0u);
                    return commandLine;
                }
                case HleApiId.GetCommandLineW:
                {
                    uint commandLine = machine.GetCommandLinePointer(true);
                    machine.SetGuestLastError(commandLine == 0 ? ErrorNotEnoughMemory : 0u);
                    return commandLine;
                }
                case HleApiId.GetEnvironmentStringsA:
                case HleApiId.GetEnvironmentStringsW:
                {
                    bool unicode = id == HleApiId.GetEnvironmentStringsW;
                    uint environment = machine.GetEnvironmentStringsPointer(unicode);
                    machine.SetGuestLastError(environment == 0 ? ErrorNotEnoughMemory : 0u);
                    return environment;
                }
                case HleApiId.FreeEnvironmentStringsA:
                case HleApiId.FreeEnvironmentStringsW:
                    return machine.FreeEnvironmentStringsPointer(id == HleApiId.FreeEnvironmentStringsW, Arg(args, 0)) ? 1u : 0u;
                case HleApiId.GetStdHandle:
                {
                    uint requested = Arg(args, 0);
                    if (requested == 0xFFFFFFF6u) return 0x10u; // STD_INPUT_HANDLE
                    if (requested == 0xFFFFFFF5u) return 0x11u; // STD_OUTPUT_HANDLE
                    if (requested == 0xFFFFFFF4u) return 0x12u; // STD_ERROR_HANDLE
                    machine.SetGuestLastError(ErrorInvalidHandle);
                    return 0xFFFFFFFFu;
                }
                case HleApiId.GetFileType:
                {
                    uint handle = Arg(args, 0);
                    return (handle == 0x10u || handle == 0x11u || handle == 0x12u) ? 2u : 0u; // FILE_TYPE_CHAR
                }
                case HleApiId.SetHandleCount:
                    return Arg(args, 0);
                case HleApiId.IsProcessorFeaturePresent:
                    return 0;
                case HleApiId.GetStartupInfoA:
                    return WriteStartupInfo(machine, Arg(args, 0));
                case HleApiId.GetStartupInfoW:
                    return WriteStartupInfo(machine, Arg(args, 0));
                case HleApiId.GetModuleFileNameA:
                    return WriteModuleFileName(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2), false);
                case HleApiId.GetModuleFileNameW:
                    return WriteModuleFileName(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2), true);

                // Single-guest-thread TLS and critical-section compatibility.
                case HleApiId.TlsAlloc:
                case HleApiId.FlsAlloc:
                {
                    uint slot = machine.AllocateTlsSlot();
                    if (slot == 0xFFFFFFFFu) machine.SetGuestLastError(8);
                    else machine.SetGuestLastError(0);
                    return slot;
                }
                case HleApiId.TlsGetValue:
                case HleApiId.FlsGetValue:
                {
                    uint index = Arg(args, 0);
                    uint value = machine.GetTlsValue(index);
                    machine.SetGuestLastError(machine.IsTlsSlotAllocated(index) ? 0u : ErrorInvalidParameter);
                    return value;
                }
                case HleApiId.TlsSetValue:
                case HleApiId.FlsSetValue:
                {
                    bool ok = machine.SetTlsValue(Arg(args, 0), Arg(args, 1));
                    machine.SetGuestLastError(ok ? 0u : ErrorInvalidParameter);
                    return ok ? 1u : 0u;
                }
                case HleApiId.TlsFree:
                case HleApiId.FlsFree:
                {
                    bool ok = machine.FreeTlsSlot(Arg(args, 0));
                    machine.SetGuestLastError(ok ? 0u : ErrorInvalidParameter);
                    return ok ? 1u : 0u;
                }
                case HleApiId.InitializeCriticalSection:
                    InitializeCriticalSection(machine, Arg(args, 0), 0);
                    return 0;
                case HleApiId.InitializeCriticalSectionAndSpinCount:
                    return InitializeCriticalSection(machine, Arg(args, 0), Arg(args, 1)) ? 1u : 0u;
                case HleApiId.InitializeCriticalSectionEx:
                    return InitializeCriticalSection(machine, Arg(args, 0), Arg(args, 1)) ? 1u : 0u;
                case HleApiId.EnterCriticalSection:
                    EnterCriticalSection(machine, Arg(args, 0));
                    return 0;
                case HleApiId.LeaveCriticalSection:
                    LeaveCriticalSection(machine, Arg(args, 0));
                    return 0;
                case HleApiId.DeleteCriticalSection:
                    ClearCriticalSection(machine, Arg(args, 0));
                    return 0;
                case HleApiId.TryEnterCriticalSection:
                    return EnterCriticalSection(machine, Arg(args, 0)) ? 1u : 0u;
                case HleApiId.EncodePointer:
                case HleApiId.DecodePointer:
                    return Arg(args, 0) ^ PointerCookie;
                case HleApiId.GetLastError:
                    return machine.GetGuestLastError();
                case HleApiId.SetLastError:
                    machine.SetGuestLastError(Arg(args, 0));
                    return 0;
                case HleApiId.GetSystemTime:
                    return WriteSystemTime(machine, Arg(args, 0), false);
                case HleApiId.GetLocalTime:
                    return WriteSystemTime(machine, Arg(args, 0), true);
                case HleApiId.GetSystemInfo:
                case HleApiId.GetNativeSystemInfo:
                    return WriteSystemInfo(machine, Arg(args, 0));
                case HleApiId.GlobalMemoryStatusEx:
                    return WriteMemoryStatusEx(machine, Arg(args, 0));
                case HleApiId.GetLogicalDrives:
                    machine.SetGuestLastError(0);
                    return 0x00000004u; // C:\ is the only virtual fixed volume.
                case HleApiId.GetDriveTypeA:
                case HleApiId.GetDriveTypeW:
                    return IsVirtualSystemDrive(ReadGuestString(machine, Arg(args, 0), id == HleApiId.GetDriveTypeW, 260)) ? DriveFixed : 1u;
                case HleApiId.GetVolumeInformationA:
                case HleApiId.GetVolumeInformationW:
                    return WriteVolumeInformation(machine, args, id == HleApiId.GetVolumeInformationW);
                case HleApiId.GetDiskFreeSpaceExA:
                case HleApiId.GetDiskFreeSpaceExW:
                    return WriteDiskFreeSpaceEx(machine, args, id == HleApiId.GetDiskFreeSpaceExW);
                case HleApiId.GetFileAttributesA:
                case HleApiId.GetFileAttributesW:
                    return GetVirtualFileAttributes(machine, Arg(args, 0), id == HleApiId.GetFileAttributesW);
                case HleApiId.GetWindowsDirectoryA:
                case HleApiId.GetWindowsDirectoryW:
                    return WritePathBuffer(machine, "C:\\Windows", Arg(args, 0), Arg(args, 1), id == HleApiId.GetWindowsDirectoryW);
                case HleApiId.GetSystemDirectoryA:
                case HleApiId.GetSystemDirectoryW:
                    return WritePathBuffer(machine, "C:\\Windows\\System32", Arg(args, 0), Arg(args, 1), id == HleApiId.GetSystemDirectoryW);
                case HleApiId.GetTempPathA:
                case HleApiId.GetTempPathW:
                    return WritePathBuffer(machine, "C:\\Windows\\Temp\\", Arg(args, 1), Arg(args, 0), id == HleApiId.GetTempPathW);
                case HleApiId.GetCurrentDirectoryA:
                case HleApiId.GetCurrentDirectoryW:
                    return WritePathBuffer(machine, "C:\\", Arg(args, 1), Arg(args, 0), id == HleApiId.GetCurrentDirectoryW);
                case HleApiId.RegOpenKeyExA:
                case HleApiId.RegOpenKeyExW:
                    return OpenVirtualRegistryKey(machine, args, id == HleApiId.RegOpenKeyExW);
                case HleApiId.RegQueryValueExA:
                case HleApiId.RegQueryValueExW:
                    return QueryVirtualRegistryValue(machine, args, id == HleApiId.RegQueryValueExW);
                case HleApiId.RegCloseKey:
                    return machine.CloseGuestRegistryKey(Arg(args, 0)) ? 0u : ErrorInvalidHandle;

                case HleApiId.GetACP:
                    return 1251;
                case HleApiId.GetOEMCP:
                    return 866;
                case HleApiId.GetCPInfo:
                    return WriteCodePageInfo(machine, Arg(args, 0), Arg(args, 1));
                case HleApiId.IsValidCodePage:
                    return IsSupportedCodePage(Arg(args, 0)) ? 1u : 0u;
                case HleApiId.MultiByteToWideChar:
                    return MultiByteToWideChar(machine, args);
                case HleApiId.WideCharToMultiByte:
                    return WideCharToMultiByte(machine, args);
                case HleApiId.GetStringTypeW:
                    return GetStringTypeW(machine, args);
                case HleApiId.LCMapStringW:
                    return LCMapStringW(machine, args);
                case HleApiId.GetLocaleInfoW:
                    return GetLocaleInfoW(machine, args);
                case HleApiId.GetUserDefaultLCID:
                    return 0x0422u;
                case HleApiId.InterlockedIncrement:
                    return InterlockedAdd(machine, Arg(args, 0), 1, true);
                case HleApiId.InterlockedDecrement:
                    return InterlockedAdd(machine, Arg(args, 0), -1, true);
                case HleApiId.InterlockedExchange:
                    return InterlockedExchange(machine, Arg(args, 0), Arg(args, 1));
                case HleApiId.InterlockedCompareExchange:
                    return InterlockedCompareExchange(machine, Arg(args, 0), Arg(args, 1), Arg(args, 2));
                case HleApiId.InterlockedExchangeAdd:
                    return InterlockedAdd(machine, Arg(args, 0), unchecked((int)Arg(args, 1)), false);
                case HleApiId.SetUnhandledExceptionFilter:
                    return machine.SetUnhandledExceptionFilter(Arg(args, 0));
                case HleApiId.UnhandledExceptionFilter:
                    return 0;
                case HleApiId.TerminateProcess:
                    if (onExit != null) onExit(Arg(args, 1));
                    return 1;
                case HleApiId.CreateFileA:
                case HleApiId.CreateFileW:
                    return CreateVirtualFile(machine, Arg(args, 0), id == HleApiId.CreateFileW);
                case HleApiId.ReadFile:
                    return ReadVirtualFile(machine, args);
                case HleApiId.WriteFile:
                    return WriteVirtualFile(machine, args);
                case HleApiId.CloseHandle:
                    return CloseVirtualHandle(machine, Arg(args, 0));
                case HleApiId.SetFilePointer:
                    return SetVirtualFilePointer(machine, args);
                case HleApiId.GetFileSize:
                    return GetVirtualFileSize(machine, args);
                case HleApiId.IsDebuggerPresent:
                    return 0;

                default:
                    machine.SetError("Unsupported imported Win32 API: " + id.ToString());
                    return 0;
            }
        }

        private static bool IsSupportedCodePage(uint codePage)
        {
            return codePage == 1251u || codePage == 65001u || codePage == 866u || codePage == 437u || codePage == 1200u;
        }

        private static uint WriteCodePageInfo(X86Machine machine, uint codePage, uint address)
        {
            if (address == 0 || !IsSupportedCodePage(codePage))
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            byte[] info = new byte[18];
            info[0] = 1;
            info[1] = 0;
            info[2] = 0x3F;
            info[3] = 0x00;
            if (!machine.Memory.WriteBytes(address, info, 0, info.Length))
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 1;
        }

        private static Encoding GetEncodingForCodePage(uint codePage)
        {
            if (codePage == 65001u) return new UTF8Encoding(false, false);
            if (codePage == 1200u) return Encoding.Unicode;
            if (codePage == 866u) return Encoding.GetEncoding(866);
            if (codePage == 437u) return Encoding.GetEncoding(437);
            return Encoding.GetEncoding(1251);
        }

        private static uint MultiByteToWideChar(X86Machine machine, uint[] args)
        {
            uint codePage = Arg(args, 0);
            uint flags = Arg(args, 1);
            uint source = Arg(args, 2);
            int sourceLength = unchecked((int)Arg(args, 3));
            uint destination = Arg(args, 4);
            int destinationChars = unchecked((int)Arg(args, 5));
            if (!IsSupportedCodePage(codePage) || source == 0 || destinationChars < 0)
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            byte[] sourceBytes = ReadGuestAnsiBytes(machine, source, sourceLength, 1048576);
            string text = codePage == 1251u ? GuestAnsiEncoding.GetString(sourceBytes) : GetEncodingForCodePage(codePage).GetString(sourceBytes);
            if (sourceLength < 0)
            {
                int nullIndex = text.IndexOf('\0');
                if (nullIndex >= 0) text = text.Substring(0, nullIndex + 1);
            }
            byte[] wideBytes = Encoding.Unicode.GetBytes(text);
            int requiredChars = wideBytes.Length / 2;
            if (destination == 0 || destinationChars == 0)
            {
                machine.SetGuestLastError(0);
                return (uint)requiredChars;
            }
            int charCount = Math.Min(requiredChars, destinationChars);
            if (!machine.Memory.WriteBytes(destination, wideBytes, 0, charCount * 2))
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            machine.SetGuestLastError(0);
            return (uint)charCount;
        }

        private static uint WideCharToMultiByte(X86Machine machine, uint[] args)
        {
            uint codePage = Arg(args, 0);
            uint source = Arg(args, 2);
            int sourceChars = unchecked((int)Arg(args, 3));
            uint destination = Arg(args, 4);
            int destinationBytes = unchecked((int)Arg(args, 5));
            if (!IsSupportedCodePage(codePage) || source == 0 || destinationBytes < 0)
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            string text = ReadGuestString(machine, source, true, sourceChars < 0 ? 1048576 : sourceChars);
            if (sourceChars < 0)
            {
                int nullIndex = text.IndexOf('\0');
                if (nullIndex >= 0) text = text.Substring(0, nullIndex + 1);
            }
            byte[] bytes = codePage == 1251u ? GuestAnsiEncoding.GetBytes(text) : GetEncodingForCodePage(codePage).GetBytes(text);
            if (destination == 0 || destinationBytes == 0)
            {
                machine.SetGuestLastError(0);
                return (uint)bytes.Length;
            }
            int copy = Math.Min(bytes.Length, destinationBytes);
            if (!machine.Memory.WriteBytes(destination, bytes, 0, copy))
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            machine.SetGuestLastError(0);
            return (uint)copy;
        }

        private static uint GetStringTypeW(X86Machine machine, uint[] args)
        {
            uint infoType = Arg(args, 0);
            uint source = Arg(args, 1);
            int chars = unchecked((int)Arg(args, 2));
            uint destination = Arg(args, 3);
            if (infoType == 0 || source == 0 || destination == 0 || chars < 0)
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            string text = ReadGuestString(machine, source, true, Math.Min(chars, 1048576));
            for (int i = 0; i < chars && i < text.Length; i++)
            {
                char c = text[i];
                ushort category = 0;
                if (char.IsUpper(c)) category |= 0x0001;
                if (char.IsLower(c)) category |= 0x0002;
                if (char.IsDigit(c)) category |= 0x0004;
                if (char.IsWhiteSpace(c)) category |= 0x0008;
                if (!machine.Memory.Write16(destination + (uint)(i * 2), category))
                {
                    machine.SetGuestLastError(87u);
                    return 0;
                }
            }
            machine.SetGuestLastError(0);
            return 1;
        }

        private static uint LCMapStringW(X86Machine machine, uint[] args)
        {
            uint flags = Arg(args, 1);
            uint source = Arg(args, 2);
            int sourceChars = unchecked((int)Arg(args, 3));
            uint destination = Arg(args, 4);
            int destinationChars = unchecked((int)Arg(args, 5));
            if (source == 0 || destination == 0 || destinationChars < 0)
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            string text = ReadGuestString(machine, source, true, sourceChars < 0 ? 1048576 : sourceChars);
            if ((flags & 0x00000100u) != 0) text = text.ToLowerInvariant();
            if ((flags & 0x00000200u) != 0) text = text.ToUpperInvariant();
            byte[] bytes = Encoding.Unicode.GetBytes(text);
            int copy = Math.Min(bytes.Length, destinationChars * 2);
            if (!machine.Memory.WriteBytes(destination, bytes, 0, copy))
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            machine.SetGuestLastError(0);
            return (uint)(copy / 2);
        }

        private static uint GetLocaleInfoW(X86Machine machine, uint[] args)
        {
            uint locale = Arg(args, 0);
            uint type = Arg(args, 1);
            uint destination = Arg(args, 2);
            int chars = unchecked((int)Arg(args, 3));
            if (destination == 0 || chars <= 0)
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            string value;
            switch (type)
            {
                case 0x00000002u: value = "Ukrainian (Ukraine)"; break;
                case 0x0000000Eu: value = "Ukraine"; break;
                case 0x0000006Fu: value = "uk-UA"; break;
                case 0x00000055u: value = "uk"; break;
                default: value = locale == 0x0422u ? "Ukrainian" : "English"; break;
            }
            byte[] bytes = Encoding.Unicode.GetBytes(value + "\0");
            if (bytes.Length > chars * 2)
            {
                machine.SetGuestLastError(ErrorInsufficientBuffer);
                return 0;
            }
            if (!machine.Memory.WriteBytes(destination, bytes, 0, bytes.Length))
            {
                machine.SetGuestLastError(87u);
                return 0;
            }
            machine.SetGuestLastError(0);
            return (uint)(bytes.Length / 2);
        }

        private static uint InterlockedAdd(X86Machine machine, uint address, int delta, bool returnNewValue)
        {
            uint oldValue;
            if (!machine.Memory.Read32(address, out oldValue))
            {
                machine.SetGuestLastError(487u);
                return 0;
            }
            uint next = unchecked(oldValue + (uint)delta);
            if (!machine.Memory.Write32(address, next))
            {
                machine.SetGuestLastError(487u);
                return 0;
            }
            return returnNewValue ? next : oldValue;
        }

        private static uint InterlockedExchange(X86Machine machine, uint address, uint value)
        {
            uint oldValue;
            if (!machine.Memory.Read32(address, out oldValue) || !machine.Memory.Write32(address, value))
            {
                machine.SetGuestLastError(487u);
                return 0;
            }
            return oldValue;
        }

        private static uint InterlockedCompareExchange(X86Machine machine, uint address, uint exchange, uint compare)
        {
            uint oldValue;
            if (!machine.Memory.Read32(address, out oldValue))
            {
                machine.SetGuestLastError(487u);
                return 0;
            }
            if (oldValue == compare && !machine.Memory.Write32(address, exchange))
            {
                machine.SetGuestLastError(487u);
                return 0;
            }
            return oldValue;
        }

        private static byte[] ReadGuestAnsiBytes(X86Machine machine, uint address, int length, int maxLength)
        {
            if (length < 0) length = maxLength;
            length = Math.Min(length, maxLength);
            byte[] bytes = new byte[length];
            int i;
            for (i = 0; i < length; i++)
            {
                byte b;
                if (!machine.Memory.Read8(address + (uint)i, out b)) break;
                bytes[i] = b;
                if (length == maxLength && b == 0) { i++; break; }
            }
            if (i == length) return bytes;
            byte[] result = new byte[i];
            Array.Copy(bytes, result, i);
            return result;
        }

        private static uint CreateVirtualFile(X86Machine machine, uint pathAddress, bool unicode)
        {
            string path = ReadGuestString(machine, pathAddress, unicode, 1024);
            if (string.IsNullOrEmpty(path))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0xFFFFFFFFu;
            }
            uint handle = machine.CreateGuestFileHandle(path);
            machine.SetGuestLastError(handle == 0 ? ErrorTooManyOpenFiles : 0u);
            return handle == 0 ? 0xFFFFFFFFu : handle;
        }

        private static uint ReadVirtualFile(X86Machine machine, uint[] args)
        {
            uint handle = Arg(args, 0);
            uint buffer = Arg(args, 1);
            uint count = Arg(args, 2);
            uint transferred = Arg(args, 4);
            int actual;
            if (!machine.ReadGuestFile(handle, buffer, count, out actual))
            {
                machine.SetGuestLastError(ErrorInvalidHandle);
                return 0;
            }
            if (transferred != 0) machine.Memory.Write32(transferred, (uint)actual);
            machine.SetGuestLastError(0);
            return 1;
        }

        private static uint WriteVirtualFile(X86Machine machine, uint[] args)
        {
            uint handle = Arg(args, 0);
            uint buffer = Arg(args, 1);
            uint count = Arg(args, 2);
            uint transferred = Arg(args, 4);
            int actual;
            if (!machine.WriteGuestFile(handle, buffer, count, out actual))
            {
                machine.SetGuestLastError(ErrorInvalidHandle);
                return 0;
            }
            if (transferred != 0) machine.Memory.Write32(transferred, (uint)actual);
            machine.SetGuestLastError(0);
            return 1;
        }

        private static uint CloseVirtualHandle(X86Machine machine, uint handle)
        {
            if (handle == 0x10u || handle == 0x11u || handle == 0x12u) return 1;
            bool ok = machine.CloseGuestFileHandle(handle);
            machine.SetGuestLastError(ok ? 0u : ErrorInvalidHandle);
            return ok ? 1u : 0u;
        }

        private static uint SetVirtualFilePointer(X86Machine machine, uint[] args)
        {
            uint handle = Arg(args, 0);
            int distance = unchecked((int)Arg(args, 1));
            uint method = Arg(args, 3);
            uint value;
            if (!machine.SetGuestFilePointer(handle, distance, method, out value))
            {
                machine.SetGuestLastError(ErrorInvalidHandle);
                return 0xFFFFFFFFu;
            }
            machine.SetGuestLastError(0);
            return value;
        }

        private static uint GetVirtualFileSize(X86Machine machine, uint[] args)
        {
            uint size;
            if (!machine.GetGuestFileSize(Arg(args, 0), out size))
            {
                machine.SetGuestLastError(ErrorInvalidHandle);
                return 0xFFFFFFFFu;
            }
            if (Arg(args, 1) != 0) machine.Memory.Write32(Arg(args, 1), 0);
            machine.SetGuestLastError(0);
            return size;
        }

        private static uint FillRect(X86Machine machine, VirtualGdi gdi, uint rectAddress, uint brush)
        {
            if (gdi == null || rectAddress == 0) return 0;
            uint left, top, right, bottom;
            if (!machine.Memory.Read32(rectAddress, out left) || !machine.Memory.Read32(rectAddress + 4u, out top) ||
                !machine.Memory.Read32(rectAddress + 8u, out right) || !machine.Memory.Read32(rectAddress + 12u, out bottom)) return 0;
            uint color = ResolveBrushColor(brush);
            gdi.FillRect(unchecked((int)left), unchecked((int)top), unchecked((int)(right - left)), unchecked((int)(bottom - top)), color);
            return 1;
        }

        private static uint DrawText(X86Machine machine, VirtualGdi gdi, uint[] args, bool unicode)
        {
            if (gdi == null || Arg(args, 3) == 0) return 0;
            string text = ReadGuestString(machine, Arg(args, 1), unicode, 4096);
            uint count = Arg(args, 2);
            if (count != 0xFFFFFFFFu && count < (uint)text.Length) text = text.Substring(0, (int)count);
            uint rect = Arg(args, 3);
            uint l, t, r, b;
            if (!machine.Memory.Read32(rect, out l) || !machine.Memory.Read32(rect + 4u, out t) ||
                !machine.Memory.Read32(rect + 8u, out r) || !machine.Memory.Read32(rect + 12u, out b)) return 0;
            int x = unchecked((int)l), y = unchecked((int)t), width = Math.Max(1, unchecked((int)(r - l)));
            string[] lines = text.Replace("\r", string.Empty).Split('\n');
            int lineY = y;
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                int maxChars = Math.Max(1, width / 6);
                for (int offset = 0; offset < line.Length; offset += maxChars)
                {
                    string part = line.Substring(offset, Math.Min(maxChars, line.Length - offset));
                    gdi.TextOut(x, lineY, part, 0xFF17212Bu);
                    lineY += 9;
                }
                lineY += 1;
            }
            return (uint)Math.Max(0, (lineY - y) / 9);
        }

        private static uint WriteWindowText(X86Machine machine, string text, uint destination, uint maxCount, bool unicode)
        {
            if (destination == 0 || maxCount == 0) return 0;
            int chars = Math.Min(text.Length, (int)Math.Min(maxCount - 1, 2048u));
            byte[] data = unicode
                ? Encoding.Unicode.GetBytes(text.Substring(0, chars) + "\0")
                : GuestAnsiEncoding.GetBytes(text.Substring(0, chars) + "\0");
            if (!machine.Memory.WriteBytes(destination, data, 0, data.Length)) return 0;
            return (uint)chars;
        }

        private static string ReadGuestString(X86Machine machine, uint address, bool unicode, int maxChars)
        {
            if (!unicode) return machine.Memory.ReadCString(address, maxChars);
            if (address == 0) return string.Empty;
            var bytes = new byte[maxChars * 2];
            int count = 0;
            for (int i = 0; i < maxChars; i++)
            {
                byte lo, hi;
                uint p = address + (uint)(i * 2);
                if (p < address || !machine.Memory.Read8(p, out lo) || !machine.Memory.Read8(p + 1u, out hi)) break;
                if (lo == 0 && hi == 0) break;
                bytes[count++] = lo; bytes[count++] = hi;
            }
            return Encoding.Unicode.GetString(bytes, 0, count);
        }

        private static uint CreateStockBrush(uint stockObject)
        {
            // Win32 STOCK_BRUSH identifiers, represented as virtual HBRUSH values.
            uint color;
            switch (stockObject)
            {
                case 0: color = 0x00FFFFFFu; break; // WHITE_BRUSH
                case 1: color = 0x00C0C0C0u; break; // LTGRAY_BRUSH
                case 2: color = 0x00808080u; break; // GRAY_BRUSH
                case 3: color = 0x00404040u; break; // DKGRAY_BRUSH
                case 4: color = 0x00000000u; break; // BLACK_BRUSH
                case 5: color = 0x00000000u; break; // NULL_BRUSH/HOLLOW_BRUSH
                default: color = 0x00FFFFFFu; break;
            }
            return 0x60000000u | color;
        }

        private static uint ResolveBrushColor(uint brush)
        {
            if ((brush & 0xFF000000u) == 0x60000000u)
            {
                uint c = brush & 0x00FFFFFFu;
                uint r = c & 0xFFu, g = (c >> 8) & 0xFFu, b = (c >> 16) & 0xFFu;
                return 0xFF000000u | (r << 16) | (g << 8) | b;
            }
            return 0xFFE5E7EBu;
        }

        private static uint WriteFileTime(X86Machine machine, uint address)
        {
            if (address == 0 || address > uint.MaxValue - 7u) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
            long fileTime = DateTime.UtcNow.ToFileTimeUtc();
            if (!machine.Memory.Write32(address, unchecked((uint)fileTime)) ||
                !machine.Memory.Write32(address + 4u, unchecked((uint)((ulong)fileTime >> 32))))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 0;
        }

        private static uint WriteInt64(X86Machine machine, uint address, ulong value)
        {
            if (address == 0 || address > uint.MaxValue - 7u || !machine.Memory.Write32(address, (uint)value) ||
                !machine.Memory.Write32(address + 4u, (uint)(value >> 32)))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 1;
        }

        private static uint WriteOsVersion(X86Machine machine, uint address, bool unicode)
        {
            if (address == 0) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
            uint structureSize;
            if (!machine.Memory.Read32(address, out structureSize))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            uint basicSize = unicode ? 276u : 148u;
            uint exSize = unicode ? 284u : 156u;
            if (structureSize < basicSize)
            {
                machine.SetGuestLastError(ErrorInsufficientBuffer);
                return 0;
            }

            int bufferSize = (int)Math.Min(structureSize, exSize);
            byte[] buffer = new byte[bufferSize];
            PutU32(buffer, 0, structureSize);
            PutU32(buffer, 4, GuestWindowsMajor);
            PutU32(buffer, 8, GuestWindowsMinor);
            PutU32(buffer, 12, GuestWindowsBuild);
            PutU32(buffer, 16, 2u); // VER_PLATFORM_WIN32_NT
            if (unicode)
            {
                byte[] servicePack = Encoding.Unicode.GetBytes(VirtualPcProfile.ServicePackText + "\0");
                Array.Copy(servicePack, 0, buffer, 20, Math.Min(servicePack.Length, 256));
                if (structureSize >= exSize)
                {
                    PutU16(buffer, 276, VirtualPcProfile.ServicePackMajor);
                    buffer[282] = 1; // VER_NT_WORKSTATION
                }
            }
            else
            {
                byte[] servicePack = Encoding.ASCII.GetBytes(VirtualPcProfile.ServicePackText + "\0");
                Array.Copy(servicePack, 0, buffer, 20, Math.Min(servicePack.Length, 128));
                if (structureSize >= exSize)
                {
                    PutU16(buffer, 148, VirtualPcProfile.ServicePackMajor);
                    buffer[154] = 1; // VER_NT_WORKSTATION
                }
            }
            if (!machine.Memory.WriteBytes(address, buffer, 0, buffer.Length))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 1;
        }

        private static uint WriteStartupInfo(X86Machine machine, uint address)
        {
            if (address == 0) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
            byte[] startup = new byte[68];
            PutU32(startup, 0, 68u); // sizeof(STARTUPINFOA/W) on x86
            if (!machine.Memory.WriteBytes(address, startup, 0, startup.Length))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 0; // API return type is void.
        }

        private static uint WriteSystemTime(X86Machine machine, uint address, bool localTime)
        {
            if (address == 0 || address > uint.MaxValue - 15u) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
            DateTime value = localTime ? DateTime.Now : DateTime.UtcNow;
            bool ok = WriteU16(machine, address, (ushort)value.Year) &&
                WriteU16(machine, address + 2u, (ushort)value.Month) &&
                WriteU16(machine, address + 4u, (ushort)value.DayOfWeek) &&
                WriteU16(machine, address + 6u, (ushort)value.Day) &&
                WriteU16(machine, address + 8u, (ushort)value.Hour) &&
                WriteU16(machine, address + 10u, (ushort)value.Minute) &&
                WriteU16(machine, address + 12u, (ushort)value.Second) &&
                WriteU16(machine, address + 14u, (ushort)value.Millisecond);
            machine.SetGuestLastError(ok ? 0u : ErrorInvalidParameter);
            return 0;
        }

        private static uint WriteSystemInfo(X86Machine machine, uint address)
        {
            if (address == 0) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
            byte[] info = new byte[36];
            PutU16(info, 0, 0); // PROCESSOR_ARCHITECTURE_INTEL (guest architecture)
            PutU32(info, 4, VirtualPcProfile.PageSize);
            PutU32(info, 8, 0x00010000u);
            PutU32(info, 12, 0x7FFEFFFFu);
            PutU32(info, 16, (1u << (int)VirtualPcProfile.ProcessorCount) - 1u);
            PutU32(info, 20, VirtualPcProfile.ProcessorCount);
            PutU32(info, 24, 586); // legacy PROCESSOR_INTEL_PENTIUM identifier
            PutU32(info, 28, VirtualPcProfile.AllocationGranularity);
            PutU16(info, 32, (ushort)VirtualPcProfile.ProcessorLevel);
            PutU16(info, 34, VirtualPcProfile.ProcessorRevision);
            if (!machine.Memory.WriteBytes(address, info, 0, info.Length))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 0;
        }

        private static uint WriteMemoryStatusEx(X86Machine machine, uint address)
        {
            if (address == 0 || address > uint.MaxValue - 63u) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
            uint size;
            if (!machine.Memory.Read32(address, out size) || size < 64u)
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            ulong total = VirtualPcProfile.TotalPhysicalBytes;
            ulong available = VirtualPcProfile.AvailablePhysicalBytes;
            uint load = total == 0 ? 0u : (uint)Math.Min(100UL, ((total - available) * 100UL) / total);
            bool ok = machine.Memory.Write32(address, 64u) &&
                machine.Memory.Write32(address + 4u, load) &&
                WriteUInt64(machine, address + 8u, total) &&
                WriteUInt64(machine, address + 16u, available) &&
                WriteUInt64(machine, address + 24u, VirtualPcProfile.TotalPageFileBytes) &&
                WriteUInt64(machine, address + 32u, VirtualPcProfile.AvailablePageFileBytes) &&
                WriteUInt64(machine, address + 40u, VirtualPcProfile.TotalVirtualBytes) &&
                WriteUInt64(machine, address + 48u, VirtualPcProfile.AvailableVirtualBytes) &&
                WriteUInt64(machine, address + 56u, 0UL);
            machine.SetGuestLastError(ok ? 0u : ErrorInvalidParameter);
            return ok ? 1u : 0u;
        }

        private static bool WriteUInt64(X86Machine machine, uint address, ulong value)
        {
            if (address > uint.MaxValue - 7u) return false;
            return machine.Memory.Write32(address, (uint)value) &&
                machine.Memory.Write32(address + 4u, (uint)(value >> 32));
        }

        private static bool IsVirtualSystemDrive(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            string normalized = path.Replace('/', '\\').Trim().ToUpperInvariant();
            return normalized == "C:" || normalized == "C:\\" || normalized.StartsWith("C:\\", StringComparison.Ordinal);
        }

        private static uint WriteVolumeInformation(X86Machine machine, uint[] args, bool unicode)
        {
            string root = ReadGuestString(machine, Arg(args, 0), unicode, 260);
            if (!IsVirtualSystemDrive(root)) { machine.SetGuestLastError(15u); return 0; }
            if (!WriteGuestString(machine, Arg(args, 1), Arg(args, 2), VirtualPcProfile.VolumeLabel, unicode) ||
                !WriteGuestString(machine, Arg(args, 6), Arg(args, 7), VirtualPcProfile.FileSystemName, unicode))
            { machine.SetGuestLastError(ErrorMoreData); return 0; }
            if (Arg(args, 3) != 0 && !machine.Memory.Write32(Arg(args, 3), VirtualPcProfile.VolumeSerialNumber)) return 0;
            if (Arg(args, 4) != 0 && !machine.Memory.Write32(Arg(args, 4), VirtualPcProfile.MaximumComponentLength)) return 0;
            if (Arg(args, 5) != 0 && !machine.Memory.Write32(Arg(args, 5), VirtualPcProfile.FileSystemFlags)) return 0;
            machine.SetGuestLastError(0);
            return 1;
        }

        private static bool WriteGuestString(X86Machine machine, uint address, uint capacity, string value, bool unicode)
        {
            if (address == 0) return true;
            if (capacity == 0) return false;
            int maxChars = (int)Math.Min(capacity - 1u, 4096u);
            string text = value ?? string.Empty;
            if (text.Length > maxChars) return false;
            byte[] data = unicode ? Encoding.Unicode.GetBytes(text + "\0") : GuestAnsiEncoding.GetBytes(text + "\0");
            return machine.Memory.WriteBytes(address, data, 0, data.Length);
        }

        private static uint WriteDiskFreeSpaceEx(X86Machine machine, uint[] args, bool unicode)
        {
            string path = ReadGuestString(machine, Arg(args, 0), unicode, 260);
            if (!IsVirtualSystemDrive(path)) { machine.SetGuestLastError(15u); return 0; }
            bool ok = true;
            if (Arg(args, 1) != 0) ok &= WriteUInt64(machine, Arg(args, 1), VirtualPcProfile.AvailableDiskBytes);
            if (Arg(args, 2) != 0) ok &= WriteUInt64(machine, Arg(args, 2), VirtualPcProfile.TotalDiskBytes);
            if (Arg(args, 3) != 0) ok &= WriteUInt64(machine, Arg(args, 3), VirtualPcProfile.FreeDiskBytes);
            machine.SetGuestLastError(ok ? 0u : ErrorInvalidParameter);
            return ok ? 1u : 0u;
        }

        private static uint WritePathBuffer(X86Machine machine, string path, uint buffer, uint capacity, bool unicode)
        {
            if (buffer == 0 || capacity == 0)
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            uint required = (uint)path.Length + 1u;
            if (capacity < required)
            {
                machine.SetGuestLastError(ErrorInsufficientBuffer);
                return required;
            }
            if (!WriteGuestString(machine, buffer, capacity, path, unicode))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return (uint)path.Length;
        }

        private static uint GetVirtualFileAttributes(X86Machine machine, uint pathAddress, bool unicode)
        {
            string path = ReadGuestString(machine, pathAddress, unicode, 520);
            if (VirtualPcProfile.IsKnownDirectory(path)) { machine.SetGuestLastError(0); return FileAttributeDirectory; }
            if (VirtualPcProfile.IsKnownSystemFile(path)) { machine.SetGuestLastError(0); return FileAttributeNormal; }
            machine.SetGuestLastError(ErrorFileNotFound);
            return 0xFFFFFFFFu;
        }

        private static bool ResolveVirtualRegistryPath(X86Machine machine, uint root, string subKey, out string path)
        {
            path = null;
            string rootPath;
            switch (root)
            {
                case HkeyLocalMachine: rootPath = "HKEY_LOCAL_MACHINE"; break;
                case HkeyCurrentUser: rootPath = "HKEY_CURRENT_USER"; break;
                case HkeyClassesRoot: rootPath = "HKEY_CLASSES_ROOT"; break;
                case HkeyUsers: rootPath = "HKEY_USERS"; break;
                default:
                    if (!machine.TryGetGuestRegistryKey(root, out rootPath)) return false;
                    break;
            }
            string suffix = (subKey ?? string.Empty).Trim('\\', '/');
            path = suffix.Length == 0 ? rootPath : rootPath + "\\" + suffix;
            path = path.Replace('/', '\\').ToUpperInvariant();
            return path == "HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\SYSTEM\\CENTRALPROCESSOR\\0" ||
                path == "HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS";
        }

        private static uint OpenVirtualRegistryKey(X86Machine machine, uint[] args, bool unicode)
        {
            string subKey = ReadGuestString(machine, Arg(args, 1), unicode, 512);
            string path;
            if (!ResolveVirtualRegistryPath(machine, Arg(args, 0), subKey, out path))
                return ErrorFileNotFound;
            uint handle = machine.OpenGuestRegistryKey(path);
            if (handle == 0 || Arg(args, 4) == 0 || !machine.Memory.Write32(Arg(args, 4), handle))
                return ErrorInvalidParameter;
            return 0; // LSTATUS: ERROR_SUCCESS
        }

        private static uint QueryVirtualRegistryValue(X86Machine machine, uint[] args, bool unicode)
        {
            string keyPath;
            if (!machine.TryGetGuestRegistryKey(Arg(args, 0), out keyPath)) return ErrorInvalidHandle;
            string valueName = ReadGuestString(machine, Arg(args, 1), unicode, 256).ToUpperInvariant();
            byte[] data;
            uint type;
            if (!TryGetVirtualRegistryValue(keyPath, valueName, unicode, out type, out data)) return ErrorFileNotFound;
            if (Arg(args, 3) != 0 && !machine.Memory.Write32(Arg(args, 3), type)) return ErrorInvalidParameter;
            uint sizePointer = Arg(args, 5);
            uint dataPointer = Arg(args, 4);
            if (sizePointer == 0)
            {
                if (dataPointer != 0) return ErrorInvalidParameter;
                return 0;
            }
            uint supplied;
            if (!machine.Memory.Read32(sizePointer, out supplied)) return ErrorInvalidParameter;
            if (dataPointer == 0)
            {
                machine.Memory.Write32(sizePointer, (uint)data.Length);
                return 0;
            }
            if (supplied < data.Length)
            {
                machine.Memory.Write32(sizePointer, (uint)data.Length);
                return ErrorMoreData;
            }
            if (!machine.Memory.WriteBytes(dataPointer, data, 0, data.Length)) return ErrorInvalidParameter;
            machine.Memory.Write32(sizePointer, (uint)data.Length);
            return 0;
        }

        private static bool TryGetVirtualRegistryValue(string keyPath, string valueName, bool unicode, out uint type, out byte[] data)
        {
            string value = null;
            uint number = 0;
            bool isDword = false;
            if (keyPath.EndsWith("\\CENTRALPROCESSOR\\0", StringComparison.Ordinal))
            {
                switch (valueName)
                {
                    case "PROCESSORNAMESTRING": value = VirtualPcProfile.CpuBrand; break;
                    case "VENDORIDENTIFIER": value = VirtualPcProfile.CpuVendor; break;
                    case "IDENTIFIER": value = VirtualPcProfile.CpuIdentifier; break;
                    case "~MHZ": number = VirtualPcProfile.CpuMHz; isDword = true; break;
                    case "FEATURESET": number = VirtualPcProfile.CpuidLeaf1Edx; isDword = true; break;
                    default: type = 0; data = null; return false;
                }
            }
            else if (keyPath.EndsWith("\\BIOS", StringComparison.Ordinal))
            {
                switch (valueName)
                {
                    case "SYSTEMMANUFACTURER": value = "Win32ArmRunner Virtual Platform"; break;
                    case "SYSTEMPRODUCTNAME": value = "Virtual Desktop x86"; break;
                    case "BASEBOARDMANUFACTURER": value = "Win32ArmRunner"; break;
                    case "BASEBOARDPRODUCT": value = "Virtual Mainboard"; break;
                    case "BIOSVENDOR": value = "Win32ArmRunner Virtual BIOS"; break;
                    case "BIOSVERSION": value = "1.0"; break;
                    case "VIDEOCONTROLLER": value = "NVIDIA GeForce GTX 660 (virtual profile)"; break;
                    case "VIDEOMEMORY": number = 2048u; isDword = true; break;
                    default: type = 0; data = null; return false;
                }
            }
            else { type = 0; data = null; return false; }

            if (isDword)
            {
                type = RegDword;
                data = new byte[4];
                data[0] = (byte)number; data[1] = (byte)(number >> 8);
                data[2] = (byte)(number >> 16); data[3] = (byte)(number >> 24);
            }
            else
            {
                type = RegSz;
                data = unicode ? Encoding.Unicode.GetBytes(value + "\0") : GuestAnsiEncoding.GetBytes(value + "\0");
            }
            return true;
        }

        private static uint WriteModuleFileName(X86Machine machine, uint module, uint buffer, uint capacity, bool unicode)
        {
            if (buffer == 0 || capacity == 0)
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            string name;
            if (module == 0 || module == machine.MainImageBase)
            {
                name = string.IsNullOrEmpty(machine.GuestModuleName) ? "guest.exe" : machine.GuestModuleName;
            }
            else
            {
                string moduleName = ModuleNameFromHandle(module);
                if (moduleName == null)
                {
                    machine.SetGuestLastError(ErrorInvalidHandle);
                    return 0;
                }
                name = moduleName + ".dll";
            }
            if (!unicode)
            {
                byte[] bytes = GuestAnsiEncoding.GetBytes(name);
                uint count = Math.Min((uint)bytes.Length, capacity - 1u);
                if (buffer > uint.MaxValue - count) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
                if (count > 0 && !machine.Memory.WriteBytes(buffer, bytes, 0, (int)count))
                {
                    machine.SetGuestLastError(ErrorInvalidParameter);
                    return 0;
                }
                if (!machine.Memory.Write8(buffer + count, 0))
                {
                    machine.SetGuestLastError(ErrorInvalidParameter);
                    return 0;
                }
                if (count < bytes.Length) machine.SetGuestLastError(ErrorInsufficientBuffer);
                else machine.SetGuestLastError(0);
                return count;
            }
            else
            {
                byte[] bytes = Encoding.Unicode.GetBytes(name);
                uint charCapacity = capacity;
                uint countChars = Math.Min((uint)(bytes.Length / 2), charCapacity - 1u);
                int countBytes = (int)(countChars * 2u);
                if (buffer > uint.MaxValue - (uint)countBytes - 1u) { machine.SetGuestLastError(ErrorInvalidParameter); return 0; }
                if (countBytes > 0 && !machine.Memory.WriteBytes(buffer, bytes, 0, countBytes))
                {
                    machine.SetGuestLastError(ErrorInvalidParameter);
                    return 0;
                }
                if (!WriteU16(machine, buffer + (countChars * 2u), 0))
                {
                    machine.SetGuestLastError(ErrorInvalidParameter);
                    return 0;
                }
                if (countChars < (uint)(bytes.Length / 2)) machine.SetGuestLastError(ErrorInsufficientBuffer);
                else machine.SetGuestLastError(0);
                return countChars;
            }
        }

        private static uint GetModuleHandle(X86Machine machine, string name)
        {
            if (string.IsNullOrEmpty(name)) return machine.MainImageBase;
            string module = NormalizeModuleName(name);
            if (module.StartsWith("API-MS-WIN-CORE-REGISTRY-", StringComparison.Ordinal))
                return AdvapiModule;
            if (module.StartsWith("API-MS-WIN-CORE-", StringComparison.Ordinal))
                return KernelModule;
            if (module.StartsWith("API-MS-WIN-NTUSER-", StringComparison.Ordinal) ||
                module.StartsWith("EXT-MS-WIN-NTUSER-", StringComparison.Ordinal))
                return UserModule;
            if (module.StartsWith("API-MS-WIN-GDI-", StringComparison.Ordinal))
                return GdiModule;
            switch (module)
            {
                case "KERNEL32": case "KERNELBASE": return KernelModule;
                case "USER32": return UserModule;
                case "GDI32": return GdiModule;
                case "ADVAPI32": return AdvapiModule;
                case "NTDLL": return NtdllModule;
                case "MSVCRT": return MsvcrtModule;
                case "UCRTBASE": return UcrtModule;
                default:
                    machine.SetGuestLastError(ErrorModuleNotFound);
                    return 0;
            }
        }

        private static uint GetProcAddress(X86Machine machine, uint moduleHandle, uint namePointer)
        {
            string module = ModuleNameFromHandle(moduleHandle);
            if (module == null)
            {
                machine.SetGuestLastError(ErrorInvalidHandle);
                return 0;
            }
            if (namePointer <= 0xFFFFu)
            {
                machine.SetGuestLastError(ErrorProcNotFound); // ordinal exports are not implemented yet
                return 0;
            }
            string function = machine.Memory.ReadCString(namePointer, 256);
            if (string.IsNullOrEmpty(function))
            {
                machine.SetGuestLastError(ErrorProcNotFound);
                return 0;
            }
            uint address = machine.GetOrCreateApiThunk(module + ".dll", function);
            if (address == 0)
            {
                machine.SetGuestLastError(ErrorProcNotFound);
                machine.LogDiagnostic("[GETPROC] " + module + "!" + function + " -> NOT FOUND");
                return 0;
            }
            machine.SetGuestLastError(0);
            machine.LogDiagnostic("[GETPROC] " + module + "!" + function + " -> 0x" + address.ToString("X8"));
            return address;
        }

        private static string ModuleNameFromHandle(uint handle)
        {
            switch (handle)
            {
                case KernelModule: return "KERNEL32";
                case UserModule: return "USER32";
                case GdiModule: return "GDI32";
                case AdvapiModule: return "ADVAPI32";
                case NtdllModule: return "NTDLL";
                case MsvcrtModule: return "MSVCRT";
                case UcrtModule: return "UCRTBASE";
                default: return null;
            }
        }

        private static string NormalizeImportName(string name)
        {
            string value = (name ?? string.Empty).Trim();
            value = value.TrimEnd('\0', ' ', '\t', '\r', '\n');
            return value.ToUpperInvariant();
        }

        private static string NormalizeModuleName(string name)
        {
            string value = NormalizeImportName(name);
            if (value.EndsWith(".DLL", StringComparison.Ordinal))
                value = value.Substring(0, value.Length - 4);
            return value;
        }

        private static string ReadUnicodeString(X86Machine machine, uint address, int maxChars)
        {
            if (address == 0) return string.Empty;
            var bytes = new byte[maxChars * 2];
            int count = 0;
            for (int i = 0; i < maxChars; i++)
            {
                byte lo, hi;
                uint offset = (uint)(i * 2);
                if (address > uint.MaxValue - offset - 1u ||
                    !machine.Memory.Read8(address + offset, out lo) ||
                    !machine.Memory.Read8(address + offset + 1u, out hi)) break;
                if (lo == 0 && hi == 0) break;
                bytes[count++] = lo;
                bytes[count++] = hi;
            }
            return Encoding.Unicode.GetString(bytes, 0, count);
        }

        private static bool InitializeCriticalSection(X86Machine machine, uint address, uint spinCount)
        {
            if (address == 0 || address > uint.MaxValue - 23u)
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return false;
            }
            bool ok = machine.Memory.Write32(address, 0) &&
                machine.Memory.Write32(address + 4u, 0xFFFFFFFFu) && // LockCount = -1 (unlocked)
                machine.Memory.Write32(address + 8u, 0) &&
                machine.Memory.Write32(address + 12u, 0) &&
                machine.Memory.Write32(address + 16u, 0) &&
                machine.Memory.Write32(address + 20u, spinCount);
            machine.SetGuestLastError(ok ? 0u : ErrorInvalidParameter);
            if (!ok) machine.SetError("Invalid guest CRITICAL_SECTION address.");
            return ok;
        }

        private static bool EnterCriticalSection(X86Machine machine, uint address)
        {
            uint lockCount, recursion, owner;
            if (address == 0 || address > uint.MaxValue - 15u || !machine.Memory.Read32(address + 4u, out lockCount) ||
                !machine.Memory.Read32(address + 8u, out recursion) ||
                !machine.Memory.Read32(address + 12u, out owner))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                machine.SetError("Invalid guest CRITICAL_SECTION passed to Enter/TryEnter.");
                return false;
            }
            if (owner != 0 && owner != GuestThreadId)
            {
                // The emulator currently has one guest thread. A second owner
                // cannot make progress until guest thread scheduling is added.
                return false;
            }
            if (owner == GuestThreadId)
                recursion++;
            else
            {
                owner = GuestThreadId;
                recursion = 1;
            }
            lockCount++;
            bool ok = machine.Memory.Write32(address + 4u, lockCount) &&
                machine.Memory.Write32(address + 8u, recursion) &&
                machine.Memory.Write32(address + 12u, owner);
            if (!ok)
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                machine.SetError("Failed to update guest CRITICAL_SECTION.");
                return false;
            }
            machine.SetGuestLastError(0);
            return true;
        }

        private static void LeaveCriticalSection(X86Machine machine, uint address)
        {
            uint lockCount, recursion, owner;
            if (address == 0 || address > uint.MaxValue - 15u || !machine.Memory.Read32(address + 4u, out lockCount) ||
                !machine.Memory.Read32(address + 8u, out recursion) ||
                !machine.Memory.Read32(address + 12u, out owner) || owner != GuestThreadId || recursion == 0)
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                machine.SetError("Invalid guest CRITICAL_SECTION passed to Leave.");
                return;
            }
            recursion--;
            if (lockCount > 0) lockCount--; else lockCount = 0xFFFFFFFFu;
            if (recursion == 0) owner = 0;
            if (!machine.Memory.Write32(address + 4u, lockCount) ||
                !machine.Memory.Write32(address + 8u, recursion) ||
                !machine.Memory.Write32(address + 12u, owner))
                machine.SetError("Failed to update guest CRITICAL_SECTION during Leave.");
        }

        private static void ClearCriticalSection(X86Machine machine, uint address)
        {
            if (address == 0) return;
            if (address > uint.MaxValue - 23u) { machine.SetError("Invalid guest CRITICAL_SECTION address passed to Delete."); return; }
            for (uint offset = 0; offset < 24u; offset += 4u)
                if (!machine.Memory.Write32(address + offset, 0))
                {
                    machine.SetError("Invalid guest CRITICAL_SECTION passed to Delete.");
                    return;
                }
        }

        private static uint FreeHeap(X86Machine machine, uint address)
        {
            if (!machine.Memory.HeapFree(address))
            {
                machine.SetGuestLastError(ErrorInvalidParameter);
                return 0;
            }
            machine.SetGuestLastError(0);
            return 1;
        }

        private static uint InvalidHandle(X86Machine machine)
        {
            machine.SetGuestLastError(ErrorInvalidHandle);
            return 0;
        }

        private static uint Arg(uint[] args, int index)
        {
            return args != null && index >= 0 && index < args.Length ? args[index] : 0;
        }

        private static bool WriteU16(X86Machine machine, uint address, ushort value)
        {
            if (address == uint.MaxValue) return false;
            return machine.Memory.Write8(address, (byte)(value & 0xFF)) &&
                machine.Memory.Write8(address + 1u, (byte)(value >> 8));
        }

        private static void PutU16(byte[] buffer, int offset, ushort value)
        {
            buffer[offset] = (byte)(value & 0xFF);
            buffer[offset + 1] = (byte)(value >> 8);
        }

        private static void PutU32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value & 0xFF);
            buffer[offset + 1] = (byte)((value >> 8) & 0xFF);
            buffer[offset + 2] = (byte)((value >> 16) & 0xFF);
            buffer[offset + 3] = (byte)((value >> 24) & 0xFF);
        }
    }
}
