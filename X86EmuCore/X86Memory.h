#pragma once
#include <cstdint>
#include <vector>
#include <string>

class X86Memory
{
public:
    X86Memory();
    ~X86Memory();

    bool MapRegion(uint32_t base, uint32_t size,
                   bool readable = true, bool writable = true);
    bool LoadImage(uint32_t base, const std::vector<uint8_t>& data);

    bool Read8(uint32_t addr, uint8_t& out) const;
    bool Read32(uint32_t addr, uint32_t& out) const;
    bool ReadBytes(uint32_t addr, uint8_t* out, size_t len) const;
    std::string ReadCString(uint32_t addr, size_t maxLen = 1024) const;

    bool Write8(uint32_t addr, uint8_t v);
    bool Write32(uint32_t addr, uint32_t v);
    bool WriteBytes(uint32_t addr, const uint8_t* in, size_t len);

    // Heap management
    void     ConfigureHeap(uint32_t base, uint32_t limit);
    uint32_t HeapAlloc(uint32_t size);
    bool     HeapFree(uint32_t addr);
    void     SetHeapLimit(uint32_t bytes) { heapLimit_ = bytes; }
    uint32_t HeapUsed() const { return heapUsed_; }

private:
    struct Region
    {
        uint32_t Base = 0;
        uint32_t Size = 0;
        bool Readable = true;
        bool Writable = true;
        std::vector<uint8_t> Data;
    };

    Region* Find(uint32_t addr);

    std::vector<Region> regions_;

    uint32_t heapBase_  = 0x01000000;
    uint32_t heapNext_  = 0x01000000;
    uint32_t heapLimit_ = 64 * 1024 * 1024;
    uint32_t heapUsed_  = 0;
};
