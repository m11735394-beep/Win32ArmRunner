#include "X86Machine.h"
#include <cstring>

X86Machine::X86Machine(X86Memory* mem, const X86Registers& start,
                       std::vector<X86Thunk> thunks, HleContext ctx)
    : mem_(mem), regs_(start), thunks_(std::move(thunks)), hleCtx_(ctx)
{
    hleCtx_.machine = this;
}

uint8_t X86Machine::Fetch8()
{
    uint8_t b;
    if (!mem_->Read8(regs_.EIP, b)) { SetError("fetch out of bounds"); return 0xCC; }
    regs_.EIP++;
    return b;
}

uint32_t X86Machine::Fetch32()
{
    uint32_t b0 = Fetch8(), b1 = Fetch8(), b2 = Fetch8(), b3 = Fetch8();
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

int32_t X86Machine::FetchI32() { return (int32_t)Fetch32(); }

void X86Machine::SetError(const std::string& msg)
{
    lastError_ = msg;
    stopped_ = true;
}

bool X86Machine::IsThunkAddress(uint32_t addr, int& thunkIdx)
{
    // Thunk-и розміщені з кроком 4, починаючи з 0x70000000
    const uint32_t kThunkBase = 0x70000000;
    if (addr < kThunkBase) return false;
    uint32_t idx = (addr - kThunkBase) / 4;
    if (idx >= thunks_.size()) return false;
    thunkIdx = (int)idx;
    return true;
}

bool X86Machine::InvokeThunk(int idx)
{
    auto& t = thunks_[idx];

    // Pop return address (CALL already pushed it)
    uint32_t ret = 0;
    if (!mem_->Read32(regs_.ESP, ret)) { SetError("thunk: stack read fail"); return false; }
    regs_.ESP += 4;

    // Read args
    uint32_t n = t.ArgBytes / 4;
    std::vector<uint32_t> args(n);
    for (uint32_t i = 0; i < n; ++i)
        if (!mem_->Read32(regs_.ESP + i * 4, args[i])) { SetError("thunk: arg read fail"); return false; }

    uint32_t result = HleDispatcher::Invoke(t.Api, hleCtx_, args.data());

    if (t.IsStdcall) regs_.ESP += t.ArgBytes;
    regs_.EAX = result;
    regs_.EIP = ret;
    return true;
}

// ----- ModR/M -----
X86Machine::ModRM X86Machine::DecodeModRM(uint8_t byte)
{
    ModRM m;
    m.mod = (byte >> 6) & 3;
    m.reg = (byte >> 3) & 7;
    m.rm  = byte & 7;
    m.isMem = false;
    m.addr = 0;

    if (m.mod == 3) return m;

    m.isMem = true;
    uint32_t base = 0;
    bool hasBase = true;
    if (m.rm == 5 && m.mod == 0) { base = Fetch32(); hasBase = false; }
    else if (m.rm == 4) {
        uint8_t sib = Fetch8();
        uint8_t scale = 1u << ((sib >> 6) & 3);
        uint8_t index = (sib >> 3) & 7;
        uint8_t baseReg = sib & 7;
        if (baseReg == 5 && m.mod == 0) { base = Fetch32(); hasBase = false; }
        else { base = ReadReg(baseReg); }
        if (index != 4) base += ReadReg(index) * scale;
    }
    else base = ReadReg(m.rm);

    int32_t disp = 0;
    if (m.mod == 1) disp = (int8_t)Fetch8();
    else if (m.mod == 2) disp = (int32_t)Fetch32();

    m.addr = base + (uint32_t)disp;
    return m;
}

uint32_t X86Machine::ReadReg(int idx)
{
    switch (idx) {
    case 0: return regs_.EAX; case 1: return regs_.ECX;
    case 2: return regs_.EDX; case 3: return regs_.EBX;
    case 4: return regs_.ESP; case 5: return regs_.EBP;
    case 6: return regs_.ESI; case 7: return regs_.EDI;
    }
    return 0;
}

void X86Machine::WriteReg(int idx, uint32_t v)
{
    switch (idx) {
    case 0: regs_.EAX = v; break; case 1: regs_.ECX = v; break;
    case 2: regs_.EDX = v; break; case 3: regs_.EBX = v; break;
    case 4: regs_.ESP = v; break; case 5: regs_.EBP = v; break;
    case 6: regs_.ESI = v; break; case 7: regs_.EDI = v; break;
    }
}

uint32_t X86Machine::ReadRm32(const ModRM& m)
{
    if (!m.isMem) return ReadReg(m.rm);
    uint32_t v = 0;
    if (!mem_->Read32(m.addr, v)) { SetError("read32 fault"); return 0; }
    return v;
}

void X86Machine::WriteRm32(const ModRM& m, uint32_t v)
{
    if (!m.isMem) { WriteReg(m.rm, v); return; }
    if (!mem_->Write32(m.addr, v)) SetError("write32 fault");
}

uint32_t X86Machine::ReadRm8(const ModRM& m)
{
    if (!m.isMem) {
        // AL/CL/DL/BL only
        return ReadReg(m.rm) & 0xFF;
    }
    uint8_t v = 0;
    if (!mem_->Read8(m.addr, v)) { SetError("read8 fault"); return 0; }
    return v;
}

void X86Machine::WriteRm8(const ModRM& m, uint8_t v)
{
    if (!m.isMem) {
        uint32_t old = ReadReg(m.rm);
        WriteReg(m.rm, (old & ~0xFFu) | v);
        return;
    }
    if (!mem_->Write8(m.addr, v)) SetError("write8 fault");
}

// ----- Main step -----
bool X86Machine::Step()
{
    if (stopped_) return false;

    // Чи потрапили ми на thunk?
    int thunkIdx;
    if (IsThunkAddress(regs_.EIP, thunkIdx))
        return InvokeThunk(thunkIdx);

    uint8_t op = Fetch8();
    switch (op)
    {
    case 0x90: return true; // NOP
    case 0xCC: SetError("INT3"); return false;

    // MOV r32, imm32
    case 0xB8: case 0xB9: case 0xBA: case 0xBB:
    case 0xBC: case 0xBD: case 0xBE: case 0xBF:
        WriteReg(op & 7, Fetch32());
        return true;

    // PUSH r32
    case 0x50: case 0x51: case 0x52: case 0x53:
    case 0x54: case 0x55: case 0x56: case 0x57:
    {
        uint32_t v = ReadReg(op & 7);
        regs_.ESP -= 4;
        mem_->Write32(regs_.ESP, v);
        return true;
    }
    // POP r32
    case 0x58: case 0x59: case 0x5A: case 0x5B:
    case 0x5C: case 0x5D: case 0x5E: case 0x5F:
    {
        uint32_t v = 0;
        mem_->Read32(regs_.ESP, v);
        regs_.ESP += 4;
        WriteReg(op & 7, v);
        return true;
    }

    // PUSH imm32 / imm8
    case 0x68: regs_.ESP -= 4; mem_->Write32(regs_.ESP, Fetch32()); return true;
    case 0x6A: regs_.ESP -= 4; mem_->Write32(regs_.ESP, (uint32_t)(int32_t)(int8_t)Fetch8()); return true;

    // MOV r/m32, r32 (0x89)
    case 0x89: { auto m = DecodeModRM(Fetch8()); WriteRm32(m, ReadReg(m.reg)); return true; }
    // MOV r32, r/m32 (0x8B)
    case 0x8B: { auto m = DecodeModRM(Fetch8()); WriteReg(m.reg, ReadRm32(m)); return true; }
    // MOV r/m8, r8 (0x88) / MOV r8, r/m8 (0x8A) — тільки для AL/CL/DL/BL
    case 0x88: { auto m = DecodeModRM(Fetch8()); WriteRm8(m, (uint8_t)(ReadReg(m.reg) & 0xFF)); return true; }
    case 0x8A: { auto m = DecodeModRM(Fetch8()); WriteReg(m.reg, ReadRm8(m)); return true; }
    // MOV r/m32, imm32 (0xC7)
    case 0xC7: { auto m = DecodeModRM(Fetch8()); WriteRm32(m, Fetch32()); return true; }

    // LEA r32, m (0x8D)
    case 0x8D:
    {
        auto m = DecodeModRM(Fetch8());
        if (!m.isMem) { SetError("LEA requires memory operand"); return false; }
        WriteReg(m.reg, m.addr);
        return true;
    }

    // CALL/JMP r/m32 (0xFF /2, /4), including IAT thunks.
    case 0xFF:
    {
        auto m = DecodeModRM(Fetch8());
        if (m.reg != 2 && m.reg != 4)
        {
            SetError("unsupported FF group: " + std::to_string(m.reg));
            return false;
        }

        uint32_t target = ReadRm32(m);
        if (stopped_) return false;

        if (m.reg == 2) // CALL r/m32
        {
            uint32_t retAddr = regs_.EIP;
            regs_.ESP -= 4;
            if (!mem_->Write32(regs_.ESP, retAddr))
            {
                SetError("indirect call stack write fault");
                return false;
            }
        }

        regs_.EIP = target;
        return true;
    }

    // ADD/SUB/CMP r/m32, imm32 (0x81) and imm8 sign-extended (0x83).
    case 0x81:
    case 0x83:
    {
        auto m = DecodeModRM(Fetch8());
        uint32_t imm = (op == 0x81)
            ? Fetch32()
            : static_cast<uint32_t>(static_cast<int32_t>(static_cast<int8_t>(Fetch8())));
        uint32_t a = ReadRm32(m);
        uint32_t r = 0;

        switch (m.reg)
        {
        case 0: // ADD
            r = a + imm;
            SetCF(r < a);
            SetOF(((a ^ r) & (imm ^ r) & 0x80000000u) != 0);
            SetZF(r == 0);
            SetSF((r & 0x80000000u) != 0);
            WriteRm32(m, r);
            return true;

        case 5: // SUB
            r = a - imm;
            SetCF(a < imm);
            SetOF(((a ^ imm) & (a ^ r) & 0x80000000u) != 0);
            SetZF(r == 0);
            SetSF((r & 0x80000000u) != 0);
            WriteRm32(m, r);
            return true;

        case 7: // CMP
            r = a - imm;
            SetCF(a < imm);
            SetOF(((a ^ imm) & (a ^ r) & 0x80000000u) != 0);
            SetZF(r == 0);
            SetSF((r & 0x80000000u) != 0);
            return true;

        default:
            SetError("unsupported 81/83 group: " + std::to_string(m.reg));
            return false;
        }
    }

    // ADD r/m32, r32 (0x01) / ADD r32, r/m32 (0x03)
    case 0x01: { auto m = DecodeModRM(Fetch8()); uint32_t a = ReadRm32(m), b = ReadReg(m.reg), r = a + b;
                 SetCF(r < a); SetZF(r == 0); SetSF(r & 0x80000000); SetOF(((a^r)&(b^r)&0x80000000)!=0);
                 WriteRm32(m, r); return true; }
    case 0x03: { auto m = DecodeModRM(Fetch8()); uint32_t a = ReadReg(m.reg), b = ReadRm32(m), r = a + b;
                 SetCF(r < a); SetZF(r == 0); SetSF(r & 0x80000000); SetOF(((a^r)&(b^r)&0x80000000)!=0);
                 WriteReg(m.reg, r); return true; }

    // SUB r/m32, r32 (0x29) / SUB r32, r/m32 (0x2B)
    case 0x29: { auto m = DecodeModRM(Fetch8()); uint32_t a = ReadRm32(m), b = ReadReg(m.reg), r = a - b;
                 SetCF(a < b); SetZF(r == 0); SetSF(r & 0x80000000); SetOF(((a^b)&(a^r)&0x80000000)!=0);
                 WriteRm32(m, r); return true; }
    case 0x2B: { auto m = DecodeModRM(Fetch8()); uint32_t a = ReadReg(m.reg), b = ReadRm32(m), r = a - b;
                 SetCF(a < b); SetZF(r == 0); SetSF(r & 0x80000000); SetOF(((a^b)&(a^r)&0x80000000)!=0);
                 WriteReg(m.reg, r); return true; }

    // CMP r/m32, r32 (0x39) / CMP r32, r/m32 (0x3B)
    case 0x39: { auto m = DecodeModRM(Fetch8()); uint32_t a = ReadRm32(m), b = ReadReg(m.reg), r = a - b;
                 SetCF(a < b); SetZF(r == 0); SetSF(r & 0x80000000); SetOF(((a^b)&(a^r)&0x80000000)!=0);
                 return true; }
    case 0x3B: { auto m = DecodeModRM(Fetch8()); uint32_t a = ReadReg(m.reg), b = ReadRm32(m), r = a - b;
                 SetCF(a < b); SetZF(r == 0); SetSF(r & 0x80000000); SetOF(((a^b)&(a^r)&0x80000000)!=0);
                 return true; }

    // TEST r/m32, r32 (0x85)
    case 0x85: { auto m = DecodeModRM(Fetch8()); uint32_t r = ReadRm32(m) & ReadReg(m.reg);
                 SetCF(false); SetOF(false); SetZF(r == 0); SetSF(r & 0x80000000); return true; }

    // AND / OR / XOR
    case 0x21: { auto m = DecodeModRM(Fetch8()); uint32_t r = ReadRm32(m) & ReadReg(m.reg);
                 SetCF(false); SetOF(false); SetZF(r == 0); SetSF(r & 0x80000000); WriteRm32(m, r); return true; }
    case 0x09: { auto m = DecodeModRM(Fetch8()); uint32_t r = ReadRm32(m) | ReadReg(m.reg);
                 SetCF(false); SetOF(false); SetZF(r == 0); SetSF(r & 0x80000000); WriteRm32(m, r); return true; }
    case 0x31: { auto m = DecodeModRM(Fetch8()); uint32_t r = ReadRm32(m) ^ ReadReg(m.reg);
                 SetCF(false); SetOF(false); SetZF(r == 0); SetSF(r & 0x80000000); WriteRm32(m, r); return true; }

    // INC / DEC r32
    case 0x40: case 0x41: case 0x42: case 0x43:
    case 0x44: case 0x45: case 0x46: case 0x47:
        { uint32_t v = ReadReg(op & 7) + 1; SetZF(v == 0); SetSF(v & 0x80000000); WriteReg(op & 7, v); return true; }
    case 0x48: case 0x49: case 0x4A: case 0x4B:
    case 0x4C: case 0x4D: case 0x4E: case 0x4F:
        { uint32_t v = ReadReg(op & 7) - 1; SetZF(v == 0); SetSF(v & 0x80000000); WriteReg(op & 7, v); return true; }

    // JMP rel8 / rel32
    case 0xEB: { int8_t rel = (int8_t)Fetch8(); regs_.EIP += rel; return true; }
    case 0xE9: { int32_t rel = FetchI32(); regs_.EIP += rel; return true; }

    // CALL rel32 (правильний sign-extend)
    case 0xE8:
    {
        int32_t rel = FetchI32();
        uint32_t retAddr = regs_.EIP;
        regs_.ESP -= 4;
        mem_->Write32(regs_.ESP, retAddr);
        regs_.EIP = (uint32_t)((int64_t)regs_.EIP + rel);
        return true;
    }

    // LEAVE (0xC9): MOV ESP, EBP; POP EBP.
    case 0xC9:
    {
        regs_.ESP = regs_.EBP;
        uint32_t oldEbp = 0;
        if (!mem_->Read32(regs_.ESP, oldEbp))
        {
            SetError("leave stack read fault");
            return false;
        }
        regs_.ESP += 4;
        regs_.EBP = oldEbp;
        return true;
    }

    // RET / RET imm16
    case 0xC3: {
        uint32_t ret = 0; mem_->Read32(regs_.ESP, ret);
        regs_.ESP += 4; regs_.EIP = ret; return true;
    }
    case 0xC2: {
        uint16_t imm = Fetch8(); imm |= (uint16_t)Fetch8() << 8;
        uint32_t ret = 0; mem_->Read32(regs_.ESP, ret);
        regs_.ESP += 4 + imm; regs_.EIP = ret; return true;
    }

    // Jcc rel8
    case 0x74: { int8_t rel = (int8_t)Fetch8(); if (GetZF()) regs_.EIP += rel; return true; }        // JE
    case 0x75: { int8_t rel = (int8_t)Fetch8(); if (!GetZF()) regs_.EIP += rel; return true; }       // JNE
    case 0x7C: { int8_t rel = (int8_t)Fetch8(); if (GetSF() != GetOF()) regs_.EIP += rel; return true; } // JL
    case 0x7E: { int8_t rel = (int8_t)Fetch8(); if (GetZF() || GetSF() != GetOF()) regs_.EIP += rel; return true; } // JLE
    case 0x7F: { int8_t rel = (int8_t)Fetch8(); if (!GetZF() && GetSF() == GetOF()) regs_.EIP += rel; return true; } // JG
    case 0x7D: { int8_t rel = (int8_t)Fetch8(); if (GetSF() == GetOF()) regs_.EIP += rel; return true; } // JGE

    // Jcc rel32 (0F 84..8F)
    case 0x0F:
    {
        uint8_t op2 = Fetch8();
        int32_t rel = FetchI32();
        bool take = false;
        switch (op2) {
        case 0x84: take = GetZF(); break;
        case 0x85: take = !GetZF(); break;
        case 0x8C: take = GetSF() != GetOF(); break;
        case 0x8D: take = GetSF() == GetOF(); break;
        case 0x8E: take = GetZF() || GetSF() != GetOF(); break;
        case 0x8F: take = !GetZF() && GetSF() == GetOF(); break;
        default: SetError("unsupported 0F opcode: " + std::to_string(op2)); return false;
        }
        if (take) regs_.EIP += rel;
        return true;
    }

    // SHL/SHR r/m32, imm8
    case 0xC1:
    {
        auto m = DecodeModRM(Fetch8());
        uint8_t imm = Fetch8();
        uint32_t v = ReadRm32(m);
        if (m.reg == 4) { uint32_t r = v << imm; SetZF(r==0); SetSF(r&0x80000000); WriteRm32(m, r); return true; }
        if (m.reg == 5) { uint32_t r = v >> imm; SetZF(r==0); SetSF(r&0x80000000); WriteRm32(m, r); return true; }
        SetError("unsupported shift reg: " + std::to_string(m.reg)); return false;
    }

    default:
        SetError("unsupported x86 opcode 0x" +
                 [](uint8_t x){ char b[8]; snprintf(b, 8, "%02X", x); return std::string(b); }(op));
        return false;
    }
}

void X86Machine::Run(uint32_t max)
{
    for (uint32_t i = 0; i < max && !stopped_; ++i)
        if (!Step()) break;
}
