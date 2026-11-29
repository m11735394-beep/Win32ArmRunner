#pragma once
#include <cstdint>
#include <functional>
#include <vector>
#include <string>
#include "X86Memory.h"
#include "HleDispatcher.h"

struct X86Registers
{
    uint32_t EAX=0, EBX=0, ECX=0, EDX=0;
    uint32_t ESI=0, EDI=0, ESP=0, EBP=0;
    uint32_t EIP=0, EFLAGS=0;
};

struct X86Thunk
{
    HleApiId Api = HleApiId::Unknown;
    std::string DllName;
    std::string FuncName;
    uint32_t ArgBytes = 0;
    bool IsStdcall = true;
};

class X86Machine
{
public:
    using FrameCallback = std::function<void()>;

    X86Machine(X86Memory* mem, const X86Registers& start,
               std::vector<X86Thunk> thunks, HleContext hleCtx);

    bool Step();
    void Run(uint32_t maxInstructions);
    void Stop() { stopped_ = true; }

    X86Registers& Regs() { return regs_; }
    X86Memory& Memory() { return *mem_; }
    const std::string& LastError() const { return lastError_; }
    uint32_t NextWindowHandle() { return nextWindowHandle_++; }
    bool GetOF() const { return (regs_.EFLAGS & (1u << 11)) != 0; } 
private:
    // helpers
    uint8_t Fetch8();
    uint32_t Fetch32();
    int32_t  FetchI32();
    bool     IsThunkAddress(uint32_t addr, int& thunkIdx);
    bool     InvokeThunk(int idx);
    void     SetError(const std::string& msg);

    // modrm
    struct ModRM { uint8_t mod; uint8_t reg; uint8_t rm; bool isMem; uint32_t addr; };
    ModRM DecodeModRM(uint8_t byte);
    uint32_t ReadReg(int idx);
    void     WriteReg(int idx, uint32_t v);
    uint32_t ReadRm32(const ModRM& m);
    void     WriteRm32(const ModRM& m, uint32_t v);
    uint32_t ReadRm8(const ModRM& m);
    void     WriteRm8(const ModRM& m, uint8_t v);

    // flags
    void SetZF(bool v) { if (v) regs_.EFLAGS |= 0x40; else regs_.EFLAGS &= ~0x40; }
    void SetSF(bool v) { if (v) regs_.EFLAGS |= 0x80; else regs_.EFLAGS &= ~0x80; }
    void SetCF(bool v) { if (v) regs_.EFLAGS |= 0x01; else regs_.EFLAGS &= ~0x01; }
    void SetOF(bool v) { if (v) regs_.EFLAGS |= 0x800; else regs_.EFLAGS &= ~0x800; }
    bool GetZF() const { return (regs_.EFLAGS & 0x40) != 0; }
    bool GetSF() const { return (regs_.EFLAGS & 0x80) != 0;  }
    bool GetCF() const { return (regs_.EFLAGS & 0x01) != 0; }

    X86Memory* mem_;
    X86Registers regs_;
    std::vector<X86Thunk> thunks_;
    HleContext hleCtx_;
    bool stopped_ = false;
    std::string lastError_;
    uint32_t nextWindowHandle_ = 1;
};
