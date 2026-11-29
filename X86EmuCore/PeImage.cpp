#include "PeImage.h"
#include <cstring>
#include <Windows.h>

static std::string ReadCStr(const uint8_t* base, size_t size, uint32_t rva)
{
    std::string s;
    if (rva >= size) return s;
    while (rva < size && base[rva] != 0) s.push_back((char)base[rva++]);
    return s;
}

PeInfo ParsePe(const uint8_t* data, size_t size)
{
    PeInfo info;
    if (size < sizeof(IMAGE_DOS_HEADER)) return info;

    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return info;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > size) return info;

    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return info;

    info.IsValid = true;
    info.IsPe32 = (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC);
    info.IsX86  = (nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386);
    info.ImageBase = nt->OptionalHeader.ImageBase;
    info.EntryPointRva = nt->OptionalHeader.AddressOfEntryPoint;
    info.SizeOfImage = nt->OptionalHeader.SizeOfImage;
    info.Title = "PE32 program";

    size_t imageSize = info.SizeOfImage;
    info.Image.resize(imageSize, 0);
    size_t hdrSize = (size_t)nt->OptionalHeader.SizeOfHeaders;
    if (hdrSize > size) hdrSize = size;
    memcpy(info.Image.data(), data, hdrSize);

    auto section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
    {
        if (section->SizeOfRawData == 0) continue;
        size_t dst = section->VirtualAddress;
        size_t src = section->PointerToRawData;
        if (dst + section->SizeOfRawData <= imageSize &&
            src + section->SizeOfRawData <= size)
            memcpy(info.Image.data() + dst, data + src, section->SizeOfRawData);
    }

    // Розбір Import Directory
    auto importDirRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (importDirRva != 0 && importDirRva < imageSize)
    {
        auto imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(info.Image.data() + importDirRva);
        while (imp->Name != 0 && (uint8_t*)imp < info.Image.data() + imageSize)
        {
            std::string dll = ReadCStr(info.Image.data(), imageSize, imp->Name);
            uint32_t intRva = imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk;
            uint32_t iatRva = imp->FirstThunk;

            uint32_t idx = 0;
            while (intRva + idx * 4 + 4 <= imageSize)
            {
                uint32_t thunk;
                memcpy(&thunk, info.Image.data() + intRva + idx * 4, 4);
                if (thunk == 0) break;

                PeImport pi;
                pi.DllName = dll;
                pi.IatRva = iatRva + idx * 4;
                if (thunk & 0x80000000) {
                    pi.FuncName = "#" + std::to_string(thunk & 0x7FFFFFFF);
                } else {
                    pi.FuncName = ReadCStr(info.Image.data(), imageSize, thunk + 2);
                }
                info.Imports.push_back(pi);
                ++idx;
            }
            ++imp;
        }
    }
    return info;
}
