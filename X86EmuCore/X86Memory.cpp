#include "X86Memory.h"
#include <cstring>
#include <algorithm>

X86Memory::X86Memory() {}
X86Memory::~X86Memory() {}

bool X86Memory::MapRegion(uint32_t base, uint32_t size, bool r, bool w)
{
    Region reg;
    reg.Base = base;
    reg.Size = size;
    reg.Readable = r;
    reg.Writable = w;
    reg.Data.assign(size, 0);
    regions_.push_back(std::move(reg));
    return true;
}

void X86Memory::ConfigureHeap(uint32_t base, uint32_t limit)
{
    heapBase_ = base;
    heapNext_ = base;
    heapLimit_ = limit;
    heapUsed_ = 0;
}

bool X86Memory::LoadImage(uint32_t base, const std::vector<uint8_t>& data)
{
    if (!MapRegion(base, (uint32_t)data.size(), true, true)) return false;
    auto& reg = regions_.back();
    memcpy(reg.Data.data(), data.data(), data.size());
    return true;
}

X86Memory::Region* X86Memory::Find(uint32_t addr)
{
    for (auto& r : regions_)
        if (addr >= r.Base && addr < r.Base + r.Size) return &r;
    return nullptr;
}

bool X86Memory::Read8(uint32_t addr, uint8_t& out) const
{
    for (auto& r : regions_)
        if (addr >= r.Base && addr < r.Base + r.Size && r.Readable)
        {
            out = r.Data[addr - r.Base];
            return true;
        }
    return false;
}

bool X86Memory::Read32(uint32_t addr, uint32_t& out) const
{
    uint8_t b[4];
    for (int i = 0; i < 4; ++i) if (!Read8(addr + i, b[i])) return false;
    out = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    return true;
}

bool X86Memory::ReadBytes(uint32_t addr, uint8_t* out, size_t len) const
{
    for (size_t i = 0; i < len; ++i) if (!Read8(addr + (uint32_t)i, out[i])) return false;
    return true;
}

std::string X86Memory::ReadCString(uint32_t addr, size_t maxLen) const
{
    std::string s;
    for (size_t i = 0; i < maxLen; ++i) {
        uint8_t b;
        if (!Read8(addr + (uint32_t)i, b) || b == 0) break;
        s.push_back((char)b);
    }
    return s;
}

bool X86Memory::Write8(uint32_t addr, uint8_t v)
{
    auto* r = Find(addr);
    if (!r || !r->Writable) return false;
    r->Data[addr - r->Base] = v;
    return true;
}

bool X86Memory::Write32(uint32_t addr, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        if (!Write8(addr + i, (uint8_t)((v >> (i * 8)) & 0xFF))) return false;
    return true;
}

bool X86Memory::WriteBytes(uint32_t addr, const uint8_t* in, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        if (!Write8(addr + (uint32_t)i, in[i])) return false;
    return true;
}

uint32_t X86Memory::HeapAlloc(uint32_t size)
{
    if (size == 0 || heapNext_ == 0) return 0;
    uint32_t aligned = (size + 0xFFFu) & ~0xFFFu;
    if (aligned > heapLimit_ - heapUsed_) return 0;
    uint32_t addr = heapNext_;
    heapNext_ += aligned;
    heapUsed_ += aligned;
    return addr;
}

bool X86Memory::HeapFree(uint32_t) { return true; } // спрощено: bump allocator, без free
