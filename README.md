<img width="620" height="300" alt="SplashScreen" src="https://github.com/user-attachments/assets/1335d65f-4d4a-4d9f-b1f3-b639975fb064" />

# Win32ArmRunner

Експериментальний UWP-контейнер та інтерпретатор інструкцій **x86 (32-bit) → ARM32** для планшетів **Microsoft Surface RT** (NVIDIA Tegra 3, Windows 10 Build 15035, SDK `10.0.10240.0`).

## Основні можливості

* **Завантажувач PE32-файлів (`PeImage`)**: розбір заголовків `MZ` / `PE`, завантаження секцій у віртуальну пам'ять, побудова таблиці імпортів (IAT) та трамплінів для перехоплення DLL.
* **Інтерпретатор процесора x86 (`X86Machine` & `X86EmuSession`)**: виконання 32-розрядних інструкцій x86, ініціалізація структур процесу/потоку (`PEB`, `TEB`, `SEH`) та підміна системних викликів Windows (`HleDispatcher`) у межах пісочниці UWP `AppContainer`.
* **Віртуальна пам'ять (`X86Memory`)**: сторінковий адресний простір 4 ГБ із контролем прав доступу та керуванням купою (`VirtualAlloc`, `HeapAlloc`).
* **Віртуальні вікна та 2D-графіка (`VirtualWindowManager` & `VirtualGdi`)**: окреме ігрове/програмне вікно UWP з програмним рендерингом GDI, обробкою черги повідомлень (`WndProc`), таймерами та підтримкою сенсорного екрана, миші й клавіатури.
* **База сумісності та онлайн-каталог**: завантаження профілів сумісності (`compat.json`) і списку перевірених програм (`catalog.json`) без перезбірки додатка.

## Вимоги та сумісність

* **Пристрій**: Microsoft Surface RT (1-го покоління) або інші пристрої на базі ARMv7 / ARM32.
* **ОС**: Windows 10 ARM32 (Build 10240 – 15035+).
* **Формат пакета**: `.appx` (ARM32, без `.NET Native`).

## Збірка з вихідного коду (MSBuild)

Для компіляції проєкту використовується **Developer Command Prompt for VS 2017**:

```cmd
msbuild Win32ArmRunner\Win32ArmRunner.csproj /t:Restore,Rebuild /p:Configuration=Release /p:Platform=ARM /p:PlatformTarget=ARM /p:TargetPlatformVersion=10.0.19041.0 /p:AppxBundle=Never /p:UapAppxPackageBuildMode=SideloadOnly /p:AppxPackageSigningEnabled=false /p:UseDotNetNativeToolchain=false
```

## Статус проєкту

Активна розробка чистої C# реалізації ядра емуляції під ARM32 (оптимізація під класичні 32-розрядні утиліти та ретро-ігри епохи Windows 95/98/XP).
