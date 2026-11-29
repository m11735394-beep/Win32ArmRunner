#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct PeImport
{
    std::string DllName;
    std::string FuncName;
    uint32_t IatRva = 0;
};

struct PeInfo
{
    bool IsValid = false;
    bool IsPe32 = false;
    bool IsX86 = false;
    std::string Title;
    uint32_t ImageBase = 0;
    uint32_t EntryPointRva = 0;
    uint32_t SizeOfImage = 0;
    std::vector<uint8_t> Image;
    std::vector<PeImport> Imports;
};

PeInfo ParsePe(const uint8_t* data, size_t size);
