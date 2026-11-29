<img width="620" height="300" alt="SplashScreen" src="https://github.com/user-attachments/assets/1335d65f-4d4a-4d9f-b1f3-b639975fb064" />


# Win32ArmRunner

Експериментальний UWP-контейнер та транслятор інструкцій **x86 (32-bit) → ARM32** для планшетів **Microsoft Surface RT** (NVIDIA Tegra 3, Windows 10 Build 15035, SDK `10.0.10240.0`).

## Основні можливості

* **Аналізатор PE32-файлів (`PeParser`)**: перевірка сигнатур `MZ` / `PE`, визначення архітектури (`x86 32-bit`), точки входу (`EntryPoint`) та імпортованих бібліотек (`kernel32.dll`, `user32.dll`, `gdi32.dll`).
* **Інтерпретатор процесора x86 (`X86Emulator`)**: трансляція базових 32-розрядних інструкцій та підміна системних викликів Windows (HLE) у межах пісочниці UWP `AppContainer`.
* **Сторінкова віртуальна пам'ять (`VirtualMemoryManager`)**: динамічне виділення сторінок по 64 КБ із підтримкою файлу підкачки (Swap) та жорстким контролем лімітів `VirtualAlloc` під 2 ГБ ОЗП.
* **Багатовіконний режим (Multi-View UWP)**: відкриття запущеної програми в окремому незалежному вікні з сенсорним керуванням.

## Вимоги та сумісність

* **Пристрій**: Microsoft Surface RT (1-го покоління) або інші пристрої на базі ARMv7 / ARM32.
* **ОС**: Windows 10 ARM32 (Build 10240 – 15035+).
* **Формат пакета**: `.appx` (ARM32, без `.NET Native`).

## Збірка з вихідного коду (MSBuild)

Для компіляції проєкту використовується **Developer Command Prompt for VS 2017**:

```cmd
msbuild Win32ArmRunner.csproj /t:Restore,Rebuild /p:Configuration=Release /p:Platform=ARM /p:PlatformTarget=ARM /p:OutputPath=bin\ARM\Release\ /p:TargetPlatformVersion=10.0.19041.0 /p:AppxBundle=Never /p:UapAppxPackageBuildMode=SideloadOnly /p:AppxPackageSigningEnabled=false /p:UseDotNetNativeToolchain=false
```

## Статус проєкту

Проєкт перебуває на стадії активної розробки (базове ядро транслятора, аналізатор заголовків та менеджер пам'яті).
