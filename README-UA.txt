Win32ArmRunner 1.0.8.0 — зведене оновлення чистого C# / UWP ARM32

ЦЕ ОДИН ЗВЕДЕНИЙ SOURCE-ПАКЕТ
У ньому об'єднані попередні CPU/CRT/HLE/діагностика та заплановані розширення x86, віртуального USER32/GDI32 і онлайн-служб. Версія пакета залишається 1.0.8.0, як було запрошено; це замінний зведений варіант попереднього 1.0.8.0, а не новий номер версії.

ЩО Є ВСЕРЕДИНІ
- Чистий C# UWP ARM32: C++/CX X86EmuCore.dll і VCLibs-залежність відсутні.
- PE32 x86 loader/parser, sparse virtual address space з 64-КБ сторінками, guest heap, stack і IAT thunk table.
- CPU subset: MOV/LEA, stack/control flow, ADD/ADC/SUB/SBB/CMP, OR/AND/XOR/TEST, NOT/NEG, INC/DEC, MUL/IMUL/DIV/IDIV subset, ROL/ROR/RCL/RCR/SHL/SAL/SHR/SAR, MOVS/STOS/CMPS/SCAS з F2/F3, MOVZX/MOVSX, CDQ, SETcc/CMOVcc/Jcc, CPUID/RDTSC profile behavior. Це не повний набір x86.
- Віртуальні USER32 вікна, HWND, кнопки/STATIC/EDIT в обмеженій моделі, черга MSG, WndProc callbacks, GetMessage/PeekMessage/DispatchMessage та базовий GDI framebuffer.
- Діагностичний API log і trace останніх інструкцій, пакетне оновлення панелі.
- Безпечний режим unknown API за замовчуванням вимкнений; він працює лише з точними правилами compat.json для конкретного EXE/DLL/функції і лише з safe=true.
- HTTPS compat.json, HTTPS каталог EXE з перевіркою SHA-256 та необов'язкове надсилання журналу через GitHub Contents API.
- Зразки онлайн JSON і приклад тестової Win32 програми в папці examples.

ЗБІРКА НА ПК
1. Відкрий Win32ArmRunner.sln у Visual Studio 2017 15.9.
2. Обери конфігурацію Release і платформу ARM (не ARM64, не x86).
3. Переконайся, що встановлений Windows 10 SDK 10.0.19041.0 та ARM32 UWP toolchain для проєкту C#.
4. Віднови NuGet:
   msbuild Win32ArmRunner.sln /t:Restore /p:Configuration=Release /p:Platform=ARM
5. Збери:
   msbuild Win32ArmRunner.sln /t:Rebuild /p:Configuration=Release /p:Platform=ARM
6. Створи ARM APPX і підпиши сертифікатом із Publisher CN=RetroTube.

ТЕСТОВА ПРОГРАМА
- Відкрий x86 Native Tools Command Prompt for VS2017.
- Перейди у папку examples.
- Запусти BUILD-TEST-X86.cmd. Скрипт створює PE32 x86 test_x86.exe без CRT startup.
- Перенеси test_x86.exe на планшет і вибери його в Win32ArmRunner.
- Очікувана тестова траса: RegisterClassExW -> CreateWindowExW -> CreateWindowExW("BUTTON") -> ShowWindow/UpdateWindow -> GetMessageW/DispatchMessageW -> WndProc -> BeginPaint/TextOutW/EndPaint; після натискання віртуальної кнопки має прийти WM_COMMAND і викликатися MessageBoxW.
- Якщо виконання зупиниться, скопіюй лог — це діагностична ціль тесту, а не підстава очікувати універсальну сумісність.

ОНЛАЙН НАЛАШТУВАННЯ
- compat.json: див. COMPATIBILITY-DATABASE-EXAMPLE.json. Ключ `programs` використовує малими літерами basename програми, наприклад `test_x86.exe`; API ключ має формат `DLL.dll!FunctionName`. Кожне правило мусить мати `args`, `return`, `stdcall`, `safe:true`. Не додавай safe=true для функцій, що впливають на пам'ять, handles, безпеку або керування виконанням, якщо не розумієш їх семантику.
- Каталог: див. PROGRAM-CATALOG-EXAMPLE.json. URL має бути HTTPS, файл — .exe, SHA-256 має бути точним 64-значним hex digest. Перевірка хешу гарантує відповідність вказаному digest, але не засвідчує видавця або довіру до каталогу.
- GitHub upload: введи OWNER/REPO і PAT із мінімальними Contents write правами. Токен передається у пам'яті сесії та не записується в конфіг-файл проєкту. Перед відправленням перевір журнал на приватні шляхи/назви файлів.

ОБМЕЖЕННЯ
- Це обмежений інтерпретатор x86 + HLE, не повна Windows x86 сумісність.
- Немає повного набору x86 (FPU/MMX/SSE/AVX, усі 16-bit/address-size варіанти тощо), повного CRT, DLL loader, native process, kernel mode, .sys driver support або direct hardware access.
- USER32/GDI32 — програмна модель. Реальна Windows window manager, всі повідомлення, стандартні controls, повне редагування EDIT, повна GDI/шрифти/Unicode shaping не реалізовані.
- TLS/critical sections моделюються для одного гостьового потоку; справжній guest threading/synchronization не реалізовано.
- CPU-Z може перевіряти драйвери/привілейовані можливості й не є очікувано сумісною програмою.

ПЕРЕВІРКА
XML/XAML, включення C# файлів у csproj, структуру та ZIP перевіряють статичні тести. Фактичну ARM32-компіляцію MSBuild, підписання APPX і запуск на Surface RT у цьому середовищі не виконано; це потрібно зробити на ПК із VS2017 і планшеті.


ВІРТУАЛЬНИЙ ПРОФІЛЬ ПК

Збірка має guest-facing профіль: GenuineIntel / Intel Core i5-3570K, Windows 7 SP1 (6.1.7601), x86 SYSTEM_INFO, 4 повідомлені процесори, 4 ГБ повідомленої guest RAM та C: NTFS 250 GB. Це значення повертаються лише з емулятора через CPUID/HLE API/віртуальний реєстр. Вони не змінюють ARM-хост і не створюють реальний диск або 4 ядра. CPUID зараз рекламує лише TSC; MMX/SSE/x87 не рекламуються, бо відповідні інструкції ще не реалізовані. Guest-пам'ять фактично обмежена повзунком 16–256 MB і sparse page store.

Реалізовані канали: CPUID brand/vendor leafs; GetSystemInfo/GetNativeSystemInfo; GlobalMemoryStatusEx; GetVersion/GetVersionExA/W (Windows 7 SP1); вибрані RegOpenKeyExA/W, RegQueryValueExA/W, RegCloseKey для HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 та віртуальної BIOS-гілки; GetLogicalDrives, GetDriveTypeA/W, GetVolumeInformationA/W, GetDiskFreeSpaceExA/W і GetFileAttributesA/W для кількох відомих системних шляхів. Інші реєстрові ключі, реальний файловий I/O та драйвери не емулюються.

Також є базові GetWindowsDirectory/GetSystemDirectory/GetTempPath/GetCurrentDirectory та віртуальні BIOS values для імені плати/відеоадаптера. Ці відповіді не створюють фізичну файлову систему або реальний GPU.


ОНОВЛЕННЯ 1.0.9.0
- Додано мінімальні гостьові структури TEB/PEB (x86) за адресами 0x7FFDF000 та 0x7FFDE000.
- Додано префікс FS: (0x64) для ModR/M та moffs доступу до пам'яті; інші сегментні префікси поки працюють із плоскою базою 0.
- CPU Trace тепер показує FS: перед інструкцією.
- Це дозволяє виконувати звичайні читання/записи TEB під час налаштування SEH, але не реалізує повний диспетчер SEH Windows.


ОНОВЛЕННЯ 1.0.9.0 — TEB/PEB ТА FS:
- Додано мінімальні гостьові структури TEB/PEB (x86) за адресами 0x7FFDF000 та 0x7FFDE000.
- Ініціалізовано TEB.ExceptionList, StackBase, StackLimit, Self та ProcessEnvironmentBlock.
- Ініціалізовано PEB.BeingDebugged=0 і PEB.ImageBaseAddress.
- Додано префікс FS: (0x64) для ModR/M та moffs доступу до пам’яті; ES/CS/SS/DS/GS поки використовують пласку базу 0.
- FS: підтримано для джерельних читань MOVS/CMPS. CPU Trace показує сегментний префікс.
- Це мінімальна модель структур процесу/потоку, а не повний диспетчер SEH Windows.


КОДУВАННЯ ТА УКРАЇНСЬКИЙ ТЕКСТ
- Усі .cs та .xaml вихідні файли збережені в UTF-8 з BOM.
- Guest Win32 ANSI (A) рядки декодуються/кодуються як Windows-1251 через GuestAnsiEncoding.cs.
- Unicode W API (суфікс W) продовжують використовувати UTF-16LE.
- На вузьких екранах панелі інструментів прокручуються горизонтально замість накладання елементів.
