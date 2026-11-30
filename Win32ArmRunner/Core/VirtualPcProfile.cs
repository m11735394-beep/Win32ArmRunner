using System;

namespace Win32ArmRunner.Core
{
    /// <summary>
    /// A synthetic guest-facing desktop profile. These values are returned only
    /// through emulated CPUID/Win32 APIs; they do not describe or alter the ARM host.
    /// The interpreter currently schedules one guest instruction stream, so the
    /// reported four CPUs are a compatibility profile, not SMP execution support.
    /// </summary>
    public static class VirtualPcProfile
    {
        public const string CpuVendor = "GenuineIntel";
        public const string CpuBrand = "Intel(R) Core(TM) i5-3570K CPU @ 3.40GHz";
        public const string CpuIdentifier = "x86 Family 6 Model 58 Stepping 9, GenuineIntel";
        public const uint CpuSignature = 0x000306A9u; // Ivy Bridge family/model/stepping
        public const uint CpuMHz = 3400u;
        public const uint ProcessorCount = 4u;
        public const uint ProcessorLevel = 6u;
        public const ushort ProcessorRevision = 0x3A09;
        public const uint PageSize = 4096u;
        public const uint AllocationGranularity = 65536u;

        public const uint WindowsMajor = 6u;
        public const uint WindowsMinor = 1u;
        public const uint WindowsBuild = 7601u;
        public const ushort ServicePackMajor = 1;
        public const string ServicePackText = "Service Pack 1";

        // Guest-visible figures only. Actual committed memory is bounded by the
        // emulator's MemoryLimit setting (16..256 MB) and sparse guest pages.
        public const ulong TotalPhysicalBytes = 4UL * 1024UL * 1024UL * 1024UL;
        public const ulong AvailablePhysicalBytes = 2560UL * 1024UL * 1024UL;
        public const ulong TotalPageFileBytes = 8UL * 1024UL * 1024UL * 1024UL;
        public const ulong AvailablePageFileBytes = 5UL * 1024UL * 1024UL * 1024UL;
        public const ulong TotalVirtualBytes = 2UL * 1024UL * 1024UL * 1024UL;
        public const ulong AvailableVirtualBytes = 1792UL * 1024UL * 1024UL;

        public const string SystemDrive = "C:\\";
        public const string VolumeLabel = "WIN32ARM";
        public const string FileSystemName = "NTFS";
        public const uint VolumeSerialNumber = 0x32A1B2C3u;
        public const uint MaximumComponentLength = 255u;
        public const uint FileSystemFlags = 0x0000000Au; // CASE_PRESERVED_NAMES | PERSISTENT_ACLS
        public const ulong TotalDiskBytes = 250UL * 1024UL * 1024UL * 1024UL;
        public const ulong FreeDiskBytes = 125UL * 1024UL * 1024UL * 1024UL;
        public const ulong AvailableDiskBytes = 112UL * 1024UL * 1024UL * 1024UL;

        // Deliberately conservative CPUID: only TSC is advertised because the
        // current interpreter implements RDTSC but does not yet implement x87,
        // MMX or SSE instruction sets. Do not set those feature bits prematurely.
        public const uint CpuidLeaf1Ecx = 0u;
        public const uint CpuidLeaf1Edx = 0x00000010u;

        public static bool IsKnownDirectory(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string p = path.Replace('/', '\\').TrimEnd('\\').ToUpperInvariant();
            return p == "C:" || p == "C:\\WINDOWS" || p == "C:\\WINDOWS\\SYSTEM32" ||
                p == "C:\\PROGRAM FILES" || p == "C:\\PROGRAM FILES (X86)" ||
                p == "C:\\USERS" || p == "C:\\USERS\\PUBLIC" ||
                p == "C:\\TEMP" || p == "C:\\WINDOWS\\TEMP";
        }

        public static bool IsKnownSystemFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string p = path.Replace('/', '\\').ToUpperInvariant();
            return p == "C:\\WINDOWS\\SYSTEM32\\KERNEL32.DLL" ||
                p == "C:\\WINDOWS\\SYSTEM32\\USER32.DLL" ||
                p == "C:\\WINDOWS\\SYSTEM32\\GDI32.DLL" ||
                p == "C:\\WINDOWS\\SYSTEM32\\ADVAPI32.DLL" ||
                p == "C:\\WINDOWS\\SYSTEM32\\NTDLL.DLL";
        }
    }
}
