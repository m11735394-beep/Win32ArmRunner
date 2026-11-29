/*
    Win32ArmRunner - x86 Win32 GUI test
    No Windows.h
    No stddef.h
    No MSVC CRT
*/

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;

typedef unsigned int UINT;
typedef unsigned int UINT_PTR;
typedef unsigned long DWORD;
typedef unsigned long ULONG_PTR;

typedef long LONG;
typedef long LONG_PTR;
typedef long INT_PTR;

typedef int BOOL;
typedef void VOID;

typedef void* HANDLE;
typedef HANDLE HWND;
typedef HANDLE HINSTANCE;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;
typedef HANDLE HMENU;
typedef HANDLE HDC;

#define WINAPI __stdcall
#define CALLBACK __stdcall

/*
    Win32ArmRunner - minimal x86 Win32 GUI test
    Architecture: x86 (32-bit)
    No Windows.h
    No MSVC CRT startup
*/

/* =========================================================
   BASIC TYPES
   ========================================================= */

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned long DWORD;
typedef unsigned int UINT;
typedef unsigned int UINT_PTR;
typedef unsigned long ULONG_PTR;
typedef long LONG;
typedef long LONG_PTR;
typedef long INT_PTR;
typedef int BOOL;
typedef void VOID;

typedef void* HANDLE;
typedef HANDLE HWND;
typedef HANDLE HINSTANCE;
typedef HANDLE HICON;
typedef HANDLE HCURSOR;
typedef HANDLE HBRUSH;
typedef HANDLE HMENU;
typedef HANDLE HDC;
typedef unsigned short ATOM;

typedef const WCHAR* LPCWSTR;
typedef WCHAR* LPWSTR;
typedef void* LPVOID;

typedef UINT_PTR WPARAM;
typedef LONG_PTR LPARAM;
typedef LONG_PTR LRESULT;

/* =========================================================
   CALLING CONVENTIONS
   ========================================================= */

#define WINAPI __stdcall
#define CALLBACK __stdcall

/* =========================================================
   STRUCTURES
   ========================================================= */

typedef struct
{
    LONG x;
    LONG y;
} POINT;

typedef struct
{
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct
{
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct
{
    HDC hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    BYTE rgbReserved[32];
} PAINTSTRUCT;

typedef LRESULT (CALLBACK *WNDPROC)(
    HWND,
    UINT,
    WPARAM,
    LPARAM
);

typedef struct
{
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    LPCWSTR lpszMenuName;
    LPCWSTR lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

/* =========================================================
   CONSTANTS
   ========================================================= */

#define WM_CREATE       0x0001
#define WM_DESTROY      0x0002
#define WM_PAINT        0x000F
#define WM_QUIT         0x0012
#define WM_COMMAND      0x0111

#define WS_CHILD        0x40000000L
#define WS_VISIBLE      0x10000000L
#define WS_OVERLAPPEDWINDOW 0x00CF0000L

#define BS_PUSHBUTTON   0x00000000L

#define CW_USEDEFAULT   ((int)0x80000000)

#define SW_SHOW         5

#define COLOR_WINDOW    5

#define BN_CLICKED      0

#define MB_OK           0x00000000L
#define MB_ICONINFORMATION 0x00000040L

#define IDC_HELLO_BUTTON 1001

#define LOWORD(v) ((WORD)((ULONG_PTR)(v) & 0xFFFF))
#define HIWORD(v) ((WORD)(((ULONG_PTR)(v) >> 16) & 0xFFFF))

/* =========================================================
   WIN32 API IMPORTS
   ========================================================= */

/* KERNEL32 */

__declspec(dllimport)
HINSTANCE WINAPI GetModuleHandleW(LPCWSTR);

__declspec(dllimport)
VOID WINAPI ExitProcess(UINT);

/* USER32 */

__declspec(dllimport)
ATOM WINAPI RegisterClassExW(const WNDCLASSEXW*);

__declspec(dllimport)
HWND WINAPI CreateWindowExW(
    DWORD,
    LPCWSTR,
    LPCWSTR,
    DWORD,
    int,
    int,
    int,
    int,
    HWND,
    HMENU,
    HINSTANCE,
    LPVOID
);

__declspec(dllimport)
BOOL WINAPI ShowWindow(HWND, int);

__declspec(dllimport)
BOOL WINAPI UpdateWindow(HWND);

__declspec(dllimport)
BOOL WINAPI GetMessageW(
    MSG*,
    HWND,
    UINT,
    UINT
);

__declspec(dllimport)
BOOL WINAPI TranslateMessage(const MSG*);

__declspec(dllimport)
LRESULT WINAPI DispatchMessageW(const MSG*);

__declspec(dllimport)
LRESULT WINAPI DefWindowProcW(
    HWND,
    UINT,
    WPARAM,
    LPARAM
);

__declspec(dllimport)
int WINAPI MessageBoxW(
    HWND,
    LPCWSTR,
    LPCWSTR,
    UINT
);

__declspec(dllimport)
VOID WINAPI PostQuitMessage(int);

/* GDI32 */

__declspec(dllimport)
HDC WINAPI BeginPaint(HWND, PAINTSTRUCT*);

__declspec(dllimport)
BOOL WINAPI EndPaint(HWND, const PAINTSTRUCT*);

__declspec(dllimport)
BOOL WINAPI TextOutW(
    HDC,
    int,
    int,
    LPCWSTR,
    int
);

/* =========================================================
   WINDOW STRINGS
   ========================================================= */

static const WCHAR kWindowClass[] =
    L"Win32ArmRunnerTestWindow";

static const WCHAR kWindowTitle[] =
    L"Win32ArmRunner x86 test";

static const WCHAR kButtonText[] =
    L"Press this button";

static const WCHAR kPaintText[] =
    L"Hello from a 32-bit x86 Win32 guest program.";

static const WCHAR kDialogText[] =
    L"The virtual button click reached WM_COMMAND.";

static const WCHAR kDialogTitle[] =
    L"Win32ArmRunner test";

/* =========================================================
   WINDOW PROCEDURE
   ========================================================= */

static LRESULT CALLBACK TestWindowProc(
    HWND window,
    UINT message,
    WPARAM wParam,
    LPARAM lParam)
{
    switch (message)
    {
        case WM_CREATE:
        {
            HWND button = CreateWindowExW(
                0,
                L"BUTTON",
                kButtonText,
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                18,
                62,
                176,
                34,
                window,
                (HMENU)(ULONG_PTR)IDC_HELLO_BUTTON,
                GetModuleHandleW(0),
                0
            );

            if (button == 0)
                return -1;

            return 0;
        }

        case WM_COMMAND:
        {
            if (LOWORD(wParam) == IDC_HELLO_BUTTON &&
                HIWORD(wParam) == BN_CLICKED)
            {
                MessageBoxW(
                    window,
                    kDialogText,
                    kDialogTitle,
                    MB_OK | MB_ICONINFORMATION
                );

                return 0;
            }

            break;
        }

        case WM_PAINT:
        {
            PAINTSTRUCT paint;

            HDC dc = BeginPaint(window, &paint);

            if (dc != 0)
            {
                TextOutW(
                    dc,
                    18,
                    34,
                    kPaintText,
                    44
                );
            }

            EndPaint(window, &paint);

            return 0;
        }

        case WM_DESTROY:
        {
            PostQuitMessage(0);
            return 0;
        }

        default:
        {
            return DefWindowProcW(
                window,
                message,
                wParam,
                lParam
            );
        }
    }

    return DefWindowProcW(
        window,
        message,
        wParam,
        lParam
    );
}

/* =========================================================
   NO-CRT ENTRY POINT
   ========================================================= */

void WINAPI WinMainCRTStartup(void)
{
    HINSTANCE instance;
    WNDCLASSEXW wc;
    HWND window;
    MSG message;

    instance = GetModuleHandleW(0);

    /* Register window class */

    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = 0;
    wc.lpfnWndProc = TestWindowProc;

    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;

    wc.hInstance = instance;

    wc.hIcon = 0;
    wc.hCursor = 0;

    /* Standard Windows background */

    wc.hbrBackground =
        (HBRUSH)(ULONG_PTR)(COLOR_WINDOW + 1);

    wc.lpszMenuName = 0;
    wc.lpszClassName = kWindowClass;
    wc.hIconSm = 0;

    if (!RegisterClassExW(&wc))
    {
        ExitProcess(10);
        return;
    }

    /* Create main window */

    window = CreateWindowExW(
        0,
        kWindowClass,
        kWindowTitle,
        WS_OVERLAPPEDWINDOW,

        CW_USEDEFAULT,
        CW_USEDEFAULT,

        500,
        260,

        0,
        0,
        instance,
        0
    );

    if (window == 0)
    {
        ExitProcess(11);
        return;
    }

    /* Display window */

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);

    /* Message loop */

    for (;;)
    {
        int result = GetMessageW(
            &message,
            0,
            0,
            0
        );

        if (result == -1)
        {
            ExitProcess(12);
            return;
        }

        if (result == 0)
            break;

        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    ExitProcess((UINT)message.wParam);
}
