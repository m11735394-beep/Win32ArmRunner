using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Win32ArmRunner.Core
{
    public sealed class PeImport
    {
        public string DllName { get; set; }
        public string FuncName { get; set; }
        public uint IatRva { get; set; }
    }

    public sealed class ImportReport
    {
        public string Title { get; set; }
        public string Message { get; set; }
        public bool IsValid { get; set; }
        public bool IsPe32X86 { get; set; }
        public int ImportCount { get; set; }
        public uint EntryPointRva { get; set; }
        public uint ImageBase { get; set; }
        public uint SizeOfImage { get; set; }
    }

    /// <summary>
    /// Defensive PE32 loader for the limited x86 interpreter. This does not
    /// execute the PE file as a Windows process and does not load native DLLs.
    /// </summary>
    public sealed class PeImage
    {
        private const ushort DosSignature = 0x5A4D;       // MZ
        private const uint NtSignature = 0x00004550;      // PE\0\0
        private const ushort MachineI386 = 0x014C;
        private const ushort OptionalMagicPe32 = 0x010B;
        private const int MaxSections = 96;
        private const uint MaxImageSize = 128u * 1024u * 1024u;
        private const int SectionHeaderSize = 40;
        private const int ImportDescriptorSize = 20;

        private sealed class SectionInfo
        {
            public uint VirtualAddress;
            public uint VirtualSize;
            public uint RawSize;
            public uint RawOffset;
        }

        private readonly List<SectionInfo> _sections = new List<SectionInfo>();
        private uint _sizeOfHeaders;

        public bool IsPeFile { get; private set; }
        public bool IsPe32 { get; private set; }
        public bool IsX86 { get; private set; }
        public bool IsPe32X86 { get { return IsPeFile && IsPe32 && IsX86; } }
        public string Title { get; private set; }
        public uint ImageBase { get; private set; }
        public uint EntryPointRva { get; private set; }
        public uint SizeOfImage { get; private set; }
        public byte[] ImageBytes { get; private set; }
        public IList<PeImport> Imports { get; private set; }

        internal void ReleaseImageBuffer()
        {
            ImageBytes = null;
        }

        private PeImage()
        {
            Title = "PE32 program";
            Imports = new List<PeImport>();
        }

        public static ImportReport Inspect(byte[] fileBytes)
        {
            var report = new ImportReport
            {
                Title = "Невідомий файл",
                Message = "Файл не є коректним PE32 x86.",
                IsValid = false,
                IsPe32X86 = false
            };

            try
            {
                PeImage pe = Parse(fileBytes, false);
                report.Title = pe.Title;
                report.EntryPointRva = pe.EntryPointRva;
                report.ImageBase = pe.ImageBase;
                report.SizeOfImage = pe.SizeOfImage;
                report.ImportCount = pe.Imports.Count;
                report.IsPe32X86 = pe.IsPe32X86;
                report.IsValid = pe.IsPe32X86;

                if (!pe.IsPeFile)
                    report.Message = "Не знайдено коректний PE-заголовок.";
                else if (!pe.IsPe32)
                    report.Message = "PE знайдено, але це не 32-бітний PE32.";
                else if (!pe.IsX86)
                    report.Message = "PE32 знайдено, але архітектура не x86 (I386).";
                else
                    report.Message = "Знайдено підтримуваний заголовок PE32 x86. Підтримка API та інструкцій обмежена.";
            }
            catch (Exception ex)
            {
                report.Message = ex.Message;
            }

            return report;
        }

        public static PeImage Load(byte[] fileBytes)
        {
            PeImage pe = Parse(fileBytes, true);
            if (!pe.IsPe32X86)
                throw new InvalidDataException("Файл не є PE32 x86.");
            if (pe.ImageBytes == null || pe.ImageBytes.Length == 0)
                throw new InvalidDataException("PE32 x86 не містить придатного образу для завантаження.");
            return pe;
        }

        private static PeImage Parse(byte[] fileBytes, bool buildMappedImage)
        {
            if (fileBytes == null || fileBytes.Length < 64)
                throw new InvalidDataException("Файл порожній або замалий для DOS-заголовка.");
            if (ReadU16(fileBytes, 0) != DosSignature)
                throw new InvalidDataException("Невірний DOS-сигнатурний маркер MZ.");

            uint ntOffsetU = ReadU32(fileBytes, 0x3C);
            if (ntOffsetU > int.MaxValue)
                throw new InvalidDataException("Некоректний e_lfanew у DOS-заголовку.");
            int ntOffset = (int)ntOffsetU;
            EnsureRange(fileBytes.Length, ntOffset, 24);
            if (ReadU32(fileBytes, ntOffset) != NtSignature)
                throw new InvalidDataException("Не знайдено PE\0\0 сигнатуру.");

            ushort machine = ReadU16(fileBytes, ntOffset + 4);
            ushort numberOfSections = ReadU16(fileBytes, ntOffset + 6);
            ushort optionalHeaderSize = ReadU16(fileBytes, ntOffset + 20);
            int optionalOffset = checked(ntOffset + 24);
            if (numberOfSections == 0 || numberOfSections > MaxSections)
                throw new InvalidDataException("Некоректна кількість PE-секцій.");
            if (optionalHeaderSize < 96)
                throw new InvalidDataException("Optional Header занадто короткий.");
            EnsureRange(fileBytes.Length, optionalOffset, optionalHeaderSize);

            ushort optionalMagic = ReadU16(fileBytes, optionalOffset);
            var pe = new PeImage();
            pe.IsPeFile = true;
            pe.IsPe32 = optionalMagic == OptionalMagicPe32;
            pe.IsX86 = machine == MachineI386;

            if (optionalMagic != OptionalMagicPe32)
            {
                pe.Title = optionalMagic == 0x020B ? "PE32+ program" : "PE program";
                return pe;
            }

            pe.EntryPointRva = ReadU32(fileBytes, optionalOffset + 16);
            pe.ImageBase = ReadU32(fileBytes, optionalOffset + 28);
            pe.SizeOfImage = ReadU32(fileBytes, optionalOffset + 56);
            uint sizeOfHeaders = ReadU32(fileBytes, optionalOffset + 60);
            uint numberOfRvaAndSizes = ReadU32(fileBytes, optionalOffset + 92);

            if (pe.SizeOfImage == 0 || pe.SizeOfImage > MaxImageSize)
                throw new InvalidDataException("SizeOfImage нульовий або перевищує безпечний ліміт 128 МБ.");
            if (sizeOfHeaders == 0 || sizeOfHeaders > pe.SizeOfImage || sizeOfHeaders > fileBytes.Length)
                throw new InvalidDataException("Некоректний SizeOfHeaders.");
            if (pe.ImageBase == 0 || pe.EntryPointRva >= pe.SizeOfImage)
                throw new InvalidDataException("Некоректні ImageBase або EntryPointRva.");

            pe._sizeOfHeaders = sizeOfHeaders;
            int sectionOffset = checked(optionalOffset + optionalHeaderSize);
            EnsureRange(fileBytes.Length, sectionOffset, checked(numberOfSections * SectionHeaderSize));

            // Keep section metadata even for inspection. The UI inspector does not
            // allocate the full mapped image; only a launch request builds it.
            for (int i = 0; i < numberOfSections; i++)
            {
                int s = sectionOffset + i * SectionHeaderSize;
                uint virtualSize = ReadU32(fileBytes, s + 8);
                uint virtualAddress = ReadU32(fileBytes, s + 12);
                uint rawSize = ReadU32(fileBytes, s + 16);
                uint rawOffset = ReadU32(fileBytes, s + 20);
                if (rawSize != 0)
                {
                    if (virtualAddress > pe.SizeOfImage || rawSize > pe.SizeOfImage - virtualAddress)
                        throw new InvalidDataException("PE-секція виходить за межі SizeOfImage.");
                    if (rawOffset > fileBytes.Length || rawSize > fileBytes.Length - rawOffset)
                        throw new InvalidDataException("PE-секція виходить за межі файлу.");
                }
                pe._sections.Add(new SectionInfo
                {
                    VirtualSize = virtualSize,
                    VirtualAddress = virtualAddress,
                    RawSize = rawSize,
                    RawOffset = rawOffset
                });
            }

            // A valid non-x86 PE can be reported, but it is never mapped for execution.
            if (!pe.IsX86)
                return pe;

            if (buildMappedImage)
            {
                pe.ImageBytes = new byte[checked((int)pe.SizeOfImage)];
                Buffer.BlockCopy(fileBytes, 0, pe.ImageBytes, 0, checked((int)sizeOfHeaders));
                for (int i = 0; i < pe._sections.Count; i++)
                {
                    SectionInfo section = pe._sections[i];
                    if (section.RawSize == 0) continue;
                    Buffer.BlockCopy(fileBytes, checked((int)section.RawOffset), pe.ImageBytes,
                        checked((int)section.VirtualAddress), checked((int)section.RawSize));
                }
            }

            // IMAGE_DATA_DIRECTORY[1] — Import Directory (RVA, Size).
            if (numberOfRvaAndSizes > 1 && optionalHeaderSize >= 112)
            {
                uint importRva = ReadU32(fileBytes, optionalOffset + 104);
                uint importSize = ReadU32(fileBytes, optionalOffset + 108);
                if (importRva != 0 && importSize != 0)
                {
                    if (buildMappedImage) ParseImports(pe, importRva, importSize);
                    else ParseImportsFromFile(pe, fileBytes, importRva, importSize);
                }
            }

            return pe;
        }

        private static void ParseImportsFromFile(PeImage pe, byte[] fileBytes, uint importRva, uint importSize)
        {
            ulong end = Math.Min((ulong)pe.SizeOfImage, (ulong)importRva + importSize);
            uint descriptorRva = importRva;
            int descriptorGuard = 0;
            while ((ulong)descriptorRva + ImportDescriptorSize <= end && descriptorGuard++ < 4096)
            {
                uint originalFirstThunk, nameRva, firstThunk;
                if (!TryReadRvaU32(pe, fileBytes, descriptorRva, out originalFirstThunk) ||
                    !TryReadRvaU32(pe, fileBytes, descriptorRva + 12u, out nameRva) ||
                    !TryReadRvaU32(pe, fileBytes, descriptorRva + 16u, out firstThunk))
                    throw new InvalidDataException("Import Directory виходить за межі PE-секцій.");
                if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;

                string dll = ReadRvaAsciiZ(pe, fileBytes, nameRva, 260);
                uint namesRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
                for (uint index = 0; index < 8192; index++)
                {
                    ulong thunkRva64 = (ulong)namesRva + (ulong)index * 4u;
                    ulong iatRva64 = (ulong)firstThunk + (ulong)index * 4u;
                    if (thunkRva64 + 4u > pe.SizeOfImage || iatRva64 + 4u > pe.SizeOfImage) break;
                    uint thunk;
                    if (!TryReadRvaU32(pe, fileBytes, (uint)thunkRva64, out thunk)) break;
                    if (thunk == 0) break;

                    string function;
                    if ((thunk & 0x80000000u) != 0)
                        function = "#" + (thunk & 0x7FFFFFFFu).ToString();
                    else
                    {
                        if ((ulong)thunk + 2u >= pe.SizeOfImage)
                            throw new InvalidDataException("Імпортована функція має некоректний Name RVA.");
                        function = ReadRvaAsciiZ(pe, fileBytes, thunk + 2u, 512);
                    }

                    pe.Imports.Add(new PeImport
                    {
                        DllName = dll,
                        FuncName = function,
                        IatRva = (uint)iatRva64
                    });
                }
                descriptorRva = checked(descriptorRva + ImportDescriptorSize);
            }
        }

        private static bool TryReadRvaU32(PeImage pe, byte[] fileBytes, uint rva, out uint value)
        {
            value = 0;
            uint fileOffset;
            if (!TryRvaToFileOffset(pe, rva, out fileOffset)) return false;
            if ((ulong)fileOffset + 4u > (ulong)fileBytes.Length) return false;
            value = ReadU32(fileBytes, (int)fileOffset);
            return true;
        }

        private static string ReadRvaAsciiZ(PeImage pe, byte[] fileBytes, uint rva, int maxLength)
        {
            var bytes = new List<byte>();
            for (int i = 0; i < maxLength; i++)
            {
                if ((ulong)rva + (uint)i > uint.MaxValue) break;
                uint offset;
                if (!TryRvaToFileOffset(pe, rva + (uint)i, out offset) || offset >= fileBytes.Length) break;
                byte value = fileBytes[(int)offset];
                if (value == 0) break;
                bytes.Add(value);
            }
            return Encoding.ASCII.GetString(bytes.ToArray());
        }

        private static bool TryRvaToFileOffset(PeImage pe, uint rva, out uint fileOffset)
        {
            fileOffset = 0;
            if (rva < pe._sizeOfHeaders)
            {
                fileOffset = rva;
                return true;
            }
            for (int i = 0; i < pe._sections.Count; i++)
            {
                SectionInfo section = pe._sections[i];
                if (rva < section.VirtualAddress) continue;
                uint delta = rva - section.VirtualAddress;
                if (delta >= section.RawSize) continue;
                ulong mapped = (ulong)section.RawOffset + delta;
                if (mapped > uint.MaxValue) return false;
                fileOffset = (uint)mapped;
                return true;
            }
            return false;
        }

        private static void ParseImports(PeImage pe, uint importRva, uint importSize)
        {
            byte[] image = pe.ImageBytes;
            if (image == null || importRva >= image.Length)
                throw new InvalidDataException("Import Directory має некоректний RVA.");

            ulong end = Math.Min((ulong)image.Length, (ulong)importRva + importSize);
            uint descriptorRva = importRva;
            int descriptorGuard = 0;
            while ((ulong)descriptorRva + ImportDescriptorSize <= end && descriptorGuard++ < 4096)
            {
                int d = checked((int)descriptorRva);
                uint originalFirstThunk = ReadU32(image, d);
                uint nameRva = ReadU32(image, d + 12);
                uint firstThunk = ReadU32(image, d + 16);
                if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
                    break;
                if (nameRva >= image.Length || firstThunk >= image.Length)
                    throw new InvalidDataException("Некоректний дескриптор імпорту.");

                string dll = ReadAsciiZ(image, nameRva, 260);
                uint namesRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
                if (namesRva >= image.Length)
                    throw new InvalidDataException("Некоректний OriginalFirstThunk.");

                for (uint index = 0; index < 8192; index++)
                {
                    ulong thunkAt = (ulong)namesRva + (ulong)index * 4u;
                    ulong iatAt = (ulong)firstThunk + (ulong)index * 4u;
                    if (thunkAt + 4 > (ulong)image.Length || iatAt + 4 > (ulong)image.Length)
                        break;

                    uint thunk = ReadU32(image, (int)thunkAt);
                    if (thunk == 0) break;

                    string function;
                    if ((thunk & 0x80000000u) != 0)
                        function = "#" + (thunk & 0x7FFFFFFFu).ToString();
                    else
                    {
                        if ((ulong)thunk > (ulong)image.Length - 3UL)
                            throw new InvalidDataException("Некоректний RVA назви імпортованої функції.");
                        function = ReadAsciiZ(image, thunk + 2, 512);
                    }

                    pe.Imports.Add(new PeImport
                    {
                        DllName = dll,
                        FuncName = function,
                        IatRva = checked((uint)iatAt)
                    });
                }

                descriptorRva = checked(descriptorRva + ImportDescriptorSize);
            }
        }

        private static string ReadAsciiZ(byte[] data, uint offset, int maxLength)
        {
            if (offset >= data.Length) return string.Empty;
            int start = checked((int)offset);
            int length = 0;
            int max = Math.Min(maxLength, data.Length - start);
            while (length < max && data[start + length] != 0) length++;
            return Encoding.ASCII.GetString(data, start, length);
        }

        private static ushort ReadU16(byte[] data, int offset)
        {
            EnsureRange(data.Length, offset, 2);
            return (ushort)(data[offset] | (data[offset + 1] << 8));
        }

        private static uint ReadU32(byte[] data, int offset)
        {
            EnsureRange(data.Length, offset, 4);
            return (uint)(data[offset] |
                (data[offset + 1] << 8) |
                (data[offset + 2] << 16) |
                (data[offset + 3] << 24));
        }

        private static void EnsureRange(int length, int offset, int count)
        {
            if (offset < 0 || count < 0 || offset > length || count > length - offset)
                throw new InvalidDataException("PE-заголовок або секція виходить за межі файлу.");
        }
    }
}
