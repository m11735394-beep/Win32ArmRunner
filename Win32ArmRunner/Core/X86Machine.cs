using System;
using System.Collections.Generic;
using System.Globalization;
using System.Diagnostics;
using System.Text;

namespace Win32ArmRunner.Core
{
    public sealed class X86Registers
    {
        public uint EAX, EBX, ECX, EDX;
        public uint ESI, EDI, ESP, EBP;
        public uint EIP, EFLAGS;
    }

    /// <summary>
    /// Small interpreter for a documented subset of 32-bit x86 instructions.
    /// Unknown opcodes stop the guest instead of being silently skipped.
    /// </summary>
    public sealed class X86Machine
    {
        private const uint FlagCarry = 0x00000001u;
        private const uint FlagParity = 0x00000004u;
        private const uint FlagZero = 0x00000040u;
        private const uint FlagSign = 0x00000080u;
        private const uint FlagOverflow = 0x00000800u;
        private const uint ThunkBase = 0x70000000u;
        private const uint GuestFsBase = X86Memory.GuestTebAddress;

        private struct ModRm
        {
            public int Mod;
            public int Reg;
            public int Rm;
            public bool IsMemory;
            public uint Address;
        }

        private sealed class ApiContinuation
        {
            public uint ReturnAddress;
            public uint StackBeforeArguments;
            public uint ArgumentBytes;
            public bool IsStdcall;
            public uint ApiResult;
            public bool PreserveCallbackResult;
        }

        private sealed class PendingCallback
        {
            public uint Procedure;
            public uint[] Arguments;
            public bool ReturnValueExpected;
        }

        private sealed class GuestFile
        {
            public string Path;
            public byte[] Data;
            public long Position;
            public bool Writable;
        }

        private const uint GuestCallbackReturn = 0x7FFEFFF0u;
        private uint _currentSegmentBase;
        private byte _currentSegmentPrefix;
        private ApiContinuation _apiContinuation;
        private PendingCallback _pendingCallback;

        private readonly X86Memory _memory;
        private readonly List<X86Thunk> _thunks;
        private readonly VirtualGdi _gdi;
        private readonly VirtualWindowManager _windows;
        private readonly Action<string, string> _showMessageBox;
        private readonly Action<uint> _onExit;
        private readonly Action<string> _log;
        private readonly CompatibilityProfile _compatibilityProfile;
        private readonly bool _safeUnknownApiMode;
        private readonly bool[] _tlsAllocated = new bool[64];
        private readonly Dictionary<uint, uint> _tlsValues = new Dictionary<uint, uint>();
        private readonly HashSet<uint> _guestHeaps = new HashSet<uint>();
        private readonly Dictionary<uint, string> _guestRegistryKeys = new Dictionary<uint, string>();
        private readonly Dictionary<uint, GuestFile> _guestFiles = new Dictionary<uint, GuestFile>();
        private uint _nextGuestFileHandle = 0x52000001u;
        private uint _unhandledExceptionFilter;
        private uint _nextRegistryHandle = 0x51000001u;
        private uint _nextGuestHeapHandle = 0x50000002u;
        private uint _guestLastError;
        private uint _commandLineA;
        private uint _commandLineW;
        private uint _environmentA;
        private uint _environmentW;
        private readonly uint[] _traceAddresses = new uint[50];
        private readonly byte[] _traceOpcodes = new byte[50];
        private readonly byte[] _traceSegmentPrefixes = new byte[50];
        private readonly byte[] _traceDetails = new byte[50];
        private readonly bool[] _traceHasDetails = new bool[50];
        private int _traceWriteIndex;
        private volatile int _traceTotal;
        private volatile bool _stopped;
        private string _lastError;
        private uint _nextWindowHandle = 1;
        private string _lastHleApiName = string.Empty;
        private uint _lastHleReturnAddress;
        private uint _lastHleEspBeforeArgs;
        private uint _lastHleArgumentBytes;
        private bool _lastHleStdcall;

        public X86Registers Registers { get; private set; }
        public X86Memory Memory { get { return _memory; } }
        public VirtualWindowManager Windows { get { return _windows; } }
        public string LastError { get { return _lastError ?? string.Empty; } }
        public bool IsStopped { get { return _stopped; } }
        public int TraceVersion { get { return _traceTotal; } }
        public uint MainImageBase { get; set; }
        public string GuestModuleName { get; set; }
        

        public X86Machine(
            X86Memory memory,
            X86Registers start,
            IList<X86Thunk> thunks,
            VirtualGdi gdi,
            Action<string, string> showMessageBox,
            Action<uint> onExit,
            Action<string> log,
            CompatibilityProfile compatibilityProfile,
            bool safeUnknownApiMode)
        {
            if (memory == null) throw new ArgumentNullException("memory");
            _memory = memory;
            Registers = start ?? new X86Registers();
            _thunks = thunks == null ? new List<X86Thunk>() : new List<X86Thunk>(thunks);
            _gdi = gdi;
            _windows = new VirtualWindowManager(gdi);
            _showMessageBox = showMessageBox;
            _onExit = onExit;
            _log = log;
            _compatibilityProfile = compatibilityProfile;
            _safeUnknownApiMode = safeUnknownApiMode;
        }

        public uint NextWindowHandle()
        {
            return 0x1000u + _nextWindowHandle++;
        }

        public void Stop()
        {
            _stopped = true;
        }

        public void SetError(string message)
        {
            if (string.IsNullOrEmpty(_lastError)) _lastError = message;
            _stopped = true;
        }

        // Message-loop calls repeat every ~16 ms and used to push the interesting startup lines
        // out of the 450-line log ring buffer.
        private static bool IsQuietApi(HleApiId api)
        {
            return api == HleApiId.GetMessageA || api == HleApiId.GetMessageW ||
                api == HleApiId.PeekMessageA || api == HleApiId.PeekMessageW ||
                api == HleApiId.TranslateMessage ||
                api == HleApiId.DispatchMessageA || api == HleApiId.DispatchMessageW;
        }

        public void LogDiagnostic(string message)
        {
            if (_log != null && !string.IsNullOrEmpty(message)) _log(message);
        }

        public bool ScheduleGuestCallback(uint procedure, uint[] arguments, bool returnValueExpected = false)
        {
            if (procedure == 0 || _pendingCallback != null || _apiContinuation != null) return false;
            _pendingCallback = new PendingCallback
            {
                Procedure = procedure,
                Arguments = arguments == null ? new uint[0] : (uint[])arguments.Clone(),
                ReturnValueExpected = returnValueExpected
            };
            return true;
        }

        public void HandleMouseEvent(int x, int y, uint button, uint eventType)
        {
            _windows.OnMouseEvent(this, x, y, button, eventType);
        }

        public void HandleKeyEvent(uint virtualKey, bool isDown)
        {
            _windows.OnKeyEvent(this, virtualKey, isDown);
        }

        public void SetGuestLastError(uint error)
        {
            _guestLastError = error;
        }

        public uint GetGuestLastError()
        {
            return _guestLastError;
        }

        public uint AllocateTlsSlot()
        {
            for (uint i = 0; i < _tlsAllocated.Length; i++)
            {
                if (!_tlsAllocated[(int)i])
                {
                    _tlsAllocated[(int)i] = true;
                    _tlsValues.Remove(i);
                    return i;
                }
            }
            return 0xFFFFFFFFu; // TLS_OUT_OF_INDEXES
        }

        public bool FreeTlsSlot(uint index)
        {
            if (index >= _tlsAllocated.Length || !_tlsAllocated[(int)index]) return false;
            _tlsAllocated[(int)index] = false;
            _tlsValues.Remove(index);
            return true;
        }

        public bool SetTlsValue(uint index, uint value)
        {
            if (index >= _tlsAllocated.Length || !_tlsAllocated[(int)index]) return false;
            _tlsValues[index] = value;
            return true;
        }

        public uint GetTlsValue(uint index)
        {
            if (index >= _tlsAllocated.Length || !_tlsAllocated[(int)index]) return 0;
            uint value;
            return _tlsValues.TryGetValue(index, out value) ? value : 0;
        }

        public bool IsTlsSlotAllocated(uint index)
        {
            return index < _tlsAllocated.Length && _tlsAllocated[(int)index];
        }

        public uint CreateGuestHeapHandle()
        {
            if (_nextGuestHeapHandle == 0) return 0;
            uint handle = _nextGuestHeapHandle++;
            _guestHeaps.Add(handle);
            return handle;
        }

        public bool IsGuestHeapHandle(uint handle)
        {
            return handle == 0x50000001u || _guestHeaps.Contains(handle);
        }

        public bool DestroyGuestHeapHandle(uint handle)
        {
            // GetProcessHeap returns a process-lifetime heap and cannot be destroyed.
            if (handle == 0x50000001u) return false;
            return _guestHeaps.Remove(handle);
        }

        public uint OpenGuestRegistryKey(string keyPath)
        {
            if (string.IsNullOrEmpty(keyPath) || _nextRegistryHandle < 0x51000000u) return 0;
            uint handle = _nextRegistryHandle++;
            _guestRegistryKeys[handle] = keyPath;
            return handle;
        }

        public bool TryGetGuestRegistryKey(uint handle, out string keyPath)
        {
            return _guestRegistryKeys.TryGetValue(handle, out keyPath);
        }

        public bool CloseGuestRegistryKey(uint handle)
        {
            return _guestRegistryKeys.Remove(handle);
        }

        public uint SetUnhandledExceptionFilter(uint procedure)
        {
            uint previous = _unhandledExceptionFilter;
            _unhandledExceptionFilter = procedure;
            return previous;
        }

        public uint CreateGuestFileHandle(string path)
        {
            if (_nextGuestFileHandle == 0) return 0;
            uint handle = _nextGuestFileHandle++;
            if (_nextGuestFileHandle == 0) _nextGuestFileHandle = 0x52000001u;
            _guestFiles[handle] = new GuestFile
            {
                Path = path ?? string.Empty,
                Data = new byte[0],
                Position = 0,
                Writable = true
            };
            return handle;
        }

        public bool CloseGuestFileHandle(uint handle)
        {
            return _guestFiles.Remove(handle);
        }

        public bool ReadGuestFile(uint handle, uint destination, uint count, out int actual)
        {
            actual = 0;
            GuestFile file;
            if (!_guestFiles.TryGetValue(handle, out file)) return false;
            if (destination == 0 || file.Position < 0) return false;
            long remaining = file.Data.Length - file.Position;
            if (remaining <= 0) return true;
            int toCopy = (int)Math.Min((long)count, remaining);
            if (toCopy > 0)
            {
                if (!_memory.WriteBytes(destination, file.Data, (int)file.Position, toCopy)) return false;
                file.Position += toCopy;
                actual = toCopy;
            }
            return true;
        }

        public bool WriteGuestFile(uint handle, uint source, uint count, out int actual)
        {
            actual = 0;
            GuestFile file;
            if (!_guestFiles.TryGetValue(handle, out file) || !file.Writable) return false;
            if (source == 0 || file.Position < 0) return false;
            if (count > 4u * 1024u * 1024u) return false;
            int length = (int)count;
            byte[] buffer = new byte[length];
            if (length > 0 && !_memory.ReadBytes(source, buffer, 0, length)) return false;
            long end = file.Position + length;
            if (end > int.MaxValue) return false;
            if (end > file.Data.Length)
            {
                Array.Resize(ref file.Data, (int)end);
            }
            if (length > 0) Array.Copy(buffer, 0, file.Data, (int)file.Position, length);
            file.Position = end;
            actual = length;
            return true;
        }

        public bool SetGuestFilePointer(uint handle, int distance, uint method, out uint result)
        {
            result = 0xFFFFFFFFu;
            GuestFile file;
            if (!_guestFiles.TryGetValue(handle, out file)) return false;
            long basePosition;
            switch (method)
            {
                case 0u: basePosition = 0; break;
                case 1u: basePosition = file.Position; break;
                case 2u: basePosition = file.Data.Length; break;
                default: return false;
            }
            long next = basePosition + distance;
            if (next < 0 || next > uint.MaxValue) return false;
            file.Position = next;
            result = (uint)next;
            return true;
        }

        public bool GetGuestFileSize(uint handle, out uint size)
        {
            size = 0;
            GuestFile file;
            if (!_guestFiles.TryGetValue(handle, out file)) return false;
            size = (uint)file.Data.Length;
            return true;
        }

        public uint GetOrCreateApiThunk(string dllName, string functionName)
        {
            string dll = NormalizeDllName(dllName);
            string function = functionName ?? string.Empty;
            for (int i = 0; i < _thunks.Count; i++)
            {
                X86Thunk existing = _thunks[i];
                if (string.Equals(NormalizeDllName(existing.DllName), dll, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(existing.FuncName, function, StringComparison.OrdinalIgnoreCase))
                    return ThunkBase + (uint)i * 4u;
            }

            int argumentCount;
            HleApiId api = HleDispatcher.Resolve(dll, function, out argumentCount);
            CompatibilityApiRule fallbackRule = null;
            bool hasFallback = api == HleApiId.Unknown && _safeUnknownApiMode &&
                _compatibilityProfile != null &&
                _compatibilityProfile.TryGet(dll, function, out fallbackRule) &&
                fallbackRule != null && fallbackRule.Safe;
            if (hasFallback) argumentCount = fallbackRule.ArgumentCount;
            if ((api == HleApiId.Unknown && !hasFallback) || _thunks.Count >= 0x4000) return 0;

            int index = _thunks.Count;
            _thunks.Add(new X86Thunk
            {
                Api = api,
                DllName = dll,
                FuncName = function,
                ArgumentBytes = (uint)(argumentCount * 4),
                IsStdcall = hasFallback ? fallbackRule.IsStdcall : true,
                HasCompatibilityFallback = hasFallback,
                CompatibilityReturnValue = hasFallback ? fallbackRule.ReturnValue : 0u
            });
            return ThunkBase + (uint)index * 4u;
        }

        public uint GetCommandLinePointer(bool unicode)
        {
            if (unicode && _commandLineW != 0) return _commandLineW;
            if (!unicode && _commandLineA != 0) return _commandLineA;

            string commandLine = string.IsNullOrEmpty(GuestModuleName) ? "guest.exe" : GuestModuleName;
            if (unicode)
            {
                byte[] bytes = Encoding.Unicode.GetBytes(commandLine + "\0");
                uint addressW = _memory.HeapAlloc((uint)bytes.Length, true);
                if (addressW == 0 || !_memory.WriteBytes(addressW, bytes, 0, bytes.Length)) return 0;
                _commandLineW = addressW;
                return addressW;
            }
            else
            {
                byte[] bytes = GuestAnsiEncoding.GetBytes(commandLine + "\0");
                uint addressA = _memory.HeapAlloc((uint)bytes.Length, true);
                if (addressA == 0 || !_memory.WriteBytes(addressA, bytes, 0, bytes.Length)) return 0;
                _commandLineA = addressA;
                return addressA;
            }
        }

        public uint GetEnvironmentStringsPointer(bool unicode)
        {
            uint existing = unicode ? _environmentW : _environmentA;
            if (existing != 0) return existing;

            string[] entries = new[]
            {
                "OS=Windows_NT",
                "SystemRoot=C:\\Windows",
                "WINDIR=C:\\Windows",
                "TEMP=C:\\Windows\\Temp",
                "TMP=C:\\Windows\\Temp",
                "PATH=C:\\Windows\\System32;C:\\Windows",
                "COMSPEC=C:\\Windows\\System32\\cmd.exe"
            };
            string block = string.Join("\0", entries) + "\0\0";
            byte[] bytes = unicode ? Encoding.Unicode.GetBytes(block) : GuestAnsiEncoding.GetBytes(block);
            uint address = _memory.HeapAlloc((uint)bytes.Length, true);
            if (address == 0 || !_memory.WriteBytes(address, bytes, 0, bytes.Length)) return 0;
            if (unicode) _environmentW = address; else _environmentA = address;
            return address;
        }

        public bool FreeEnvironmentStringsPointer(bool unicode, uint address)
        {
            if (address == 0) return false;
            if (unicode && _environmentW == address) { _environmentW = 0; return true; }
            if (!unicode && _environmentA == address) { _environmentA = 0; return true; }
            return false;
        }

        private static string NormalizeDllName(string dllName)
        {
            string value = (dllName ?? string.Empty).Trim();
            if (value.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                value = value.Substring(0, value.Length - 4);
            return value;
        }

        public bool Step()
        {
            if (_stopped) return false;

            if (_apiContinuation != null && Registers.EIP == GuestCallbackReturn)
                return CompleteGuestCallback();

            int thunkIndex;
            if (IsThunkAddress(Registers.EIP, out thunkIndex))
                return InvokeThunk(thunkIndex);

            uint instructionAddress = Registers.EIP;
            _currentSegmentBase = 0;
            _currentSegmentPrefix = 0;
            byte op = Fetch8();
            byte repeatPrefix = 0;
            bool operandSize16 = false;
            int prefixCount = 0;

            // Consume legacy prefixes. FS (0x64) maps to the synthetic guest TEB;
            // other segment overrides use the flat base-zero model for now.
            while (!_stopped)
            {
                bool consumedPrefix = true;
                switch (op)
                {
                    case 0xF2:
                    case 0xF3:
                        repeatPrefix = op;
                        break;
                    case 0x26: // ES:
                    case 0x2E: // CS:
                    case 0x36: // SS:
                    case 0x3E: // DS:
                    case 0x65: // GS: (not modelled; flat base zero)
                        _currentSegmentBase = 0;
                        _currentSegmentPrefix = op;
                        break;
                    case 0x64: // FS:
                        _currentSegmentBase = GuestFsBase;
                        _currentSegmentPrefix = op;
                        break;
                    case 0xF0: // LOCK: safe to ignore in this single-guest-thread interpreter
                        break;
                    case 0x66:
                        operandSize16 = true;
                        break;
                    case 0x67:
                        SetError("Address-size override prefix 0x67 is not implemented.");
                        return false;
                    default:
                        consumedPrefix = false;
                        break;
                }

                if (!consumedPrefix) break;
                prefixCount++;
                if (prefixCount > 15)
                {
                    SetError("Instruction contains more than 15 prefix bytes.");
                    return false;
                }
                op = Fetch8();
            }
            if (_stopped) return false;
            RecordTrace(instructionAddress, op, _currentSegmentPrefix);

            if (operandSize16)
            {
                int operandResult = ExecuteOperandSize16(op, repeatPrefix);
                if (operandResult != 0) return operandResult > 0;
            }

            if (op >= 0x70 && op <= 0x7F)
                return ConditionalJump8(EvaluateCondition(op & 0x0F));

            switch (op)
            {
                case 0x90: // NOP
                    return true;
                case 0xCC:
                    SetError("INT3 instruction executed (0xCC).");
                    return false;

                // MOV r32, imm32
                case 0xB8: case 0xB9: case 0xBA: case 0xBB:
                case 0xBC: case 0xBD: case 0xBE: case 0xBF:
                    WriteRegister(op & 7, Fetch32());
                    return !_stopped;

                // PUSH r32
                case 0x50: case 0x51: case 0x52: case 0x53:
                case 0x54: case 0x55: case 0x56: case 0x57:
                {
                    uint value = ReadRegister(op & 7);
                    Registers.ESP = unchecked(Registers.ESP - 4u);
                    if (!_memory.Write32(Registers.ESP, value)) SetError("Stack write failed during PUSH.");
                    return !_stopped;
                }

                // POP r32
                case 0x58: case 0x59: case 0x5A: case 0x5B:
                case 0x5C: case 0x5D: case 0x5E: case 0x5F:
                {
                    uint value;
                    if (!_memory.Read32(Registers.ESP, out value))
                    {
                        SetError("Stack read failed during POP.");
                        return false;
                    }
                    Registers.ESP = unchecked(Registers.ESP + 4u);
                    WriteRegister(op & 7, value);
                    return !_stopped;
                }

                case 0x68: // PUSH imm32
                {
                    uint value = Fetch32();
                    Registers.ESP = unchecked(Registers.ESP - 4u);
                    if (!_stopped && !_memory.Write32(Registers.ESP, value)) SetError("Stack write failed during PUSH imm32.");
                    return !_stopped;
                }
                case 0x6A: // PUSH imm8 sign-extended
                {
                    int value = (sbyte)Fetch8();
                    Registers.ESP = unchecked(Registers.ESP - 4u);
                    if (!_stopped && !_memory.Write32(Registers.ESP, unchecked((uint)value))) SetError("Stack write failed during PUSH imm8.");
                    return !_stopped;
                }

                case 0x89: // MOV r/m32, r32
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    WriteRm32(m, ReadRegister(m.Reg));
                    return !_stopped;
                }
                case 0x8B: // MOV r32, r/m32
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    WriteRegister(m.Reg, ReadRm32(m));
                    return !_stopped;
                }
                case 0x88: // MOV r/m8, r8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    WriteRm8(m, ReadRegister8(m.Reg));
                    return !_stopped;
                }
                case 0x8A: // MOV r8, r/m8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    WriteRegister8(m.Reg, ReadRm8(m));
                    return !_stopped;
                }
                case 0xC6: // MOV r/m8, imm8 (/0)
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    if (m.Reg != 0) { SetError("Unsupported MOV C6 group."); return false; }
                    byte value = Fetch8();
                    if (!_stopped) WriteRm8(m, value);
                    return !_stopped;
                }

                case 0x80: // Group 1 ALU r/m8, imm8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    byte immediate = Fetch8();
                    if (_stopped) return false;
                    byte left = ReadRm8(m);
                    if (_stopped) return false;
                    byte result;
                    switch (m.Reg)
                    {
                        case 0: result = unchecked((byte)(left + immediate)); SetAddFlags8(left, immediate, result); WriteRm8(m, result); break;
                        case 1: result = (byte)(left | immediate); SetLogicFlags8(result); WriteRm8(m, result); break;
                        case 2:
                        {
                            bool carryIn = (Registers.EFLAGS & FlagCarry) != 0;
                            result = unchecked((byte)(left + immediate + (carryIn ? 1 : 0)));
                            SetAdcFlags8(left, immediate, result, carryIn); WriteRm8(m, result); break;
                        }
                        case 3:
                        {
                            bool borrowIn = (Registers.EFLAGS & FlagCarry) != 0;
                            result = unchecked((byte)(left - immediate - (borrowIn ? 1 : 0)));
                            SetSbbFlags8(left, immediate, result, borrowIn); WriteRm8(m, result); break;
                        }
                        case 4: result = (byte)(left & immediate); SetLogicFlags8(result); WriteRm8(m, result); break;
                        case 5: result = unchecked((byte)(left - immediate)); SetSubFlags8(left, immediate, result); WriteRm8(m, result); break;
                        case 6: result = (byte)(left ^ immediate); SetLogicFlags8(result); WriteRm8(m, result); break;
                        case 7: result = unchecked((byte)(left - immediate)); SetSubFlags8(left, immediate, result); break;
                        default: SetError("Unsupported group 0x80 /" + m.Reg); return false;
                    }
                    return !_stopped;
                }

                case 0xC7: // MOV r/m32, imm32 (/0)
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    if (m.Reg != 0) { SetError("Unsupported MOV C7 group."); return false; }
                    uint value = Fetch32();
                    if (!_stopped) WriteRm32(m, value);
                    return !_stopped;
                }
                case 0x8D: // LEA r32, m
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    if (!m.IsMemory) { SetError("LEA requires a memory operand."); return false; }
                    WriteRegister(m.Reg, m.Address);
                    return true;
                }

                case 0xA0: // MOV AL, moffs8
                {
                    uint offset = Fetch32();
                    uint address;
                    byte value;
                    if (_stopped || !TryResolveSegmentAddress(offset, out address) || !_memory.Read8(address, out value))
                    { if (!_stopped) SetError("Memory read failed for MOV AL,[moffs8]."); return false; }
                    WriteRegister8(0, value);
                    return true;
                }
                case 0xA2: // MOV moffs8, AL
                {
                    uint offset = Fetch32();
                    uint address;
                    if (_stopped || !TryResolveSegmentAddress(offset, out address) || !_memory.Write8(address, ReadRegister8(0)))
                    { if (!_stopped) SetError("Memory write failed for MOV [moffs8],AL."); return false; }
                    return true;
                }
                case 0xA8: // TEST AL, imm8
                {
                    byte immediate = Fetch8();
                    if (_stopped) return false;
                    SetLogicFlags8((byte)(ReadRegister8(0) & immediate));
                    return true;
                }
                case 0x86: // XCHG r/m8, r8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    byte left = ReadRm8(m), right = ReadRegister8(m.Reg);
                    if (_stopped) return false;
                    WriteRm8(m, right); WriteRegister8(m.Reg, left);
                    return !_stopped;
                }
                case 0x87: // XCHG r/m32, r32
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    uint left = ReadRm32(m), right = ReadRegister(m.Reg);
                    if (_stopped) return false;
                    WriteRm32(m, right); WriteRegister(m.Reg, left);
                    return !_stopped;
                }

                case 0xA1: // MOV EAX, moffs32
                {
                    uint offset = Fetch32();
                    uint address, value;
                    if (_stopped || !TryResolveSegmentAddress(offset, out address) || !_memory.Read32(address, out value))
                    { if (!_stopped) SetError("Memory read failed for MOV EAX,[moffs32]."); return false; }
                    Registers.EAX = value;
                    return true;
                }
                case 0xA3: // MOV moffs32, EAX
                {
                    uint offset = Fetch32();
                    uint address;
                    if (_stopped || !TryResolveSegmentAddress(offset, out address) || !_memory.Write32(address, Registers.EAX))
                    { if (!_stopped) SetError("Memory write failed for MOV [moffs32],EAX."); return false; }
                    return true;
                }

                case 0xFF: // INC/DEC/CALL/JMP/PUSH r/m32
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    uint value = ReadRm32(m);
                    if (_stopped) return false;
                    switch (m.Reg)
                    {
                        case 0: // INC r/m32 (CF preserved)
                        {
                            uint result = unchecked(value + 1u);
                            SetIncDecFlags(result, true);
                            WriteRm32(m, result);
                            return !_stopped;
                        }
                        case 1: // DEC r/m32
                        {
                            uint result = unchecked(value - 1u);
                            SetIncDecFlags(result, false);
                            WriteRm32(m, result);
                            return !_stopped;
                        }
                        case 2: // CALL r/m32
                        {
                            if (value == 0)
                            {
                                LogDiagnostic("[WARN] Indirect CALL to NULL ignored");
                                return true;
                            }

                            uint returnAddress = Registers.EIP;
                            Registers.ESP = unchecked(Registers.ESP - 4u);
                            if (!_memory.Write32(Registers.ESP, returnAddress)) { SetError("Stack write failed during indirect CALL."); return false; }
                            Registers.EIP = value;
                            return true;
                        }
                        case 4: // JMP r/m32
                            Registers.EIP = value;
                            return true;
                        case 6: // PUSH r/m32
                            // Explicitly preserve the segment base for the critical SEH form
                            // 64 FF 35 disp32 == PUSH DWORD PTR FS:[disp32].
                            // DecodeModRm stores the raw disp32 in m.Address; ReadRm32 applies
                            // the current segment base exactly once. We keep a dedicated path
                            // here so this CRT/SEH pattern cannot accidentally become a double
                            // decrement or an unsegmented read in future decoder changes.
                            if (_currentSegmentPrefix == 0x64)
                            {
                                uint linearAddress;
                                uint segmentedValue;
                                if (!TryResolveSegmentAddress(m.Address, out linearAddress) ||
                                    !_memory.Read32(linearAddress, out segmentedValue))
                                {
                                    SetError("FS PUSH read failed at 0x" +
                                        linearAddress.ToString("X8", CultureInfo.InvariantCulture));
                                    return false;
                                }

                                Push32(segmentedValue);
                                if (_stopped) return false;
                                LogDiagnostic("[FS] PUSH DWORD PTR FS:[0x" +
                                    m.Address.ToString("X8", CultureInfo.InvariantCulture) +
                                    "] -> 0x" + segmentedValue.ToString("X8", CultureInfo.InvariantCulture) +
                                    " ESP=0x" + Registers.ESP.ToString("X8", CultureInfo.InvariantCulture));
                                return true;
                            }

                            Registers.ESP = unchecked(Registers.ESP - 4u);
                            if (!_memory.Write32(Registers.ESP, value)) { SetError("Stack write failed during PUSH r/m32."); return false; }
                            return true;
                        default:
                            SetError("Unsupported opcode group 0xFF /" + m.Reg.ToString(CultureInfo.InvariantCulture));
                            return false;
                    }
                }

                case 0x81: // Group 1 ALU r/m32, imm32
                case 0x83: // Group 1 ALU r/m32, sign-extended imm8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    uint immediate = op == 0x81
                        ? Fetch32()
                        : unchecked((uint)(int)(sbyte)Fetch8());
                    if (_stopped) return false;
                    uint left = ReadRm32(m);
                    if (_stopped) return false;
                    uint result;
                    switch (m.Reg)
                    {
                        case 0: // ADD r/m32, immediate
                            result = unchecked(left + immediate);
                            SetAddFlags(left, immediate, result);
                            WriteRm32(m, result);
                            break;
                        case 1: // OR r/m32, immediate
                            result = left | immediate;
                            SetLogicFlags(result);
                            WriteRm32(m, result);
                            break;
                        case 2: // ADC r/m32, immediate
                        {
                            bool carryIn = (Registers.EFLAGS & FlagCarry) != 0;
                            ulong sum = (ulong)left + immediate + (carryIn ? 1UL : 0UL);
                            result = unchecked((uint)sum);
                            SetAdcFlags(left, immediate, result, carryIn);
                            WriteRm32(m, result);
                            break;
                        }
                        case 3: // SBB r/m32, immediate
                        {
                            bool borrowIn = (Registers.EFLAGS & FlagCarry) != 0;
                            ulong subtrahend = (ulong)immediate + (borrowIn ? 1UL : 0UL);
                            result = unchecked(left - (uint)subtrahend);
                            SetSbbFlags(left, immediate, result, borrowIn);
                            WriteRm32(m, result);
                            break;
                        }
                        case 4: // AND r/m32, immediate
                            result = left & immediate;
                            SetLogicFlags(result);
                            WriteRm32(m, result);
                            break;
                        case 5: // SUB r/m32, immediate
                            result = unchecked(left - immediate);
                            SetSubFlags(left, immediate, result);
                            WriteRm32(m, result);
                            break;
                        case 6: // XOR r/m32, immediate
                            result = left ^ immediate;
                            SetLogicFlags(result);
                            WriteRm32(m, result);
                            break;
                        case 7: // CMP r/m32, immediate (flags only)
                            result = unchecked(left - immediate);
                            SetSubFlags(left, immediate, result);
                            break;
                        default:
                            SetError("Unsupported opcode group 0x" + op.ToString("X2", CultureInfo.InvariantCulture) +
                                " /" + m.Reg.ToString(CultureInfo.InvariantCulture));
                            break;
                    }
                    return !_stopped;
                }

                // Byte ALU operations: ADD/OR/ADC/SBB/AND/SUB/XOR/CMP.
                case 0x00: case 0x02:
                case 0x08: case 0x0A:
                case 0x10: case 0x12:
                case 0x18: case 0x1A:
                case 0x20: case 0x22:
                case 0x28: case 0x2A:
                case 0x30: case 0x32:
                case 0x38: case 0x3A:
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    bool destinationIsRm = (op & 0x02) == 0;
                    byte left = destinationIsRm ? ReadRm8(m) : ReadRegister8(m.Reg);
                    byte right = destinationIsRm ? ReadRegister8(m.Reg) : ReadRm8(m);
                    if (_stopped) return false;
                    byte result;
                    switch (op & 0xF8)
                    {
                        case 0x00: // ADD
                            result = unchecked((byte)(left + right));
                            SetAddFlags8(left, right, result);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        case 0x08: // OR
                            result = (byte)(left | right); SetLogicFlags8(result);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        case 0x10: // ADC
                            result = unchecked((byte)(left + right + ((Registers.EFLAGS & FlagCarry) != 0 ? 1 : 0)));
                            SetAdcFlags8(left, right, result, (Registers.EFLAGS & FlagCarry) != 0);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        case 0x18: // SBB
                            result = unchecked((byte)(left - right - ((Registers.EFLAGS & FlagCarry) != 0 ? 1 : 0)));
                            SetSbbFlags8(left, right, result, (Registers.EFLAGS & FlagCarry) != 0);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        case 0x20: // AND
                            result = (byte)(left & right); SetLogicFlags8(result);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        case 0x28: // SUB
                            result = unchecked((byte)(left - right)); SetSubFlags8(left, right, result);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        case 0x30: // XOR
                            result = (byte)(left ^ right); SetLogicFlags8(result);
                            if (destinationIsRm) WriteRm8(m, result); else WriteRegister8(m.Reg, result);
                            break;
                        default: // CMP (flags only)
                            result = unchecked((byte)(left - right)); SetSubFlags8(left, right, result);
                            break;
                    }
                    return !_stopped;
                }

                case 0x84: // TEST r/m8, r8 (flags only)
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    byte result = (byte)(ReadRm8(m) & ReadRegister8(m.Reg));
                    if (_stopped) return false;
                    SetLogicFlags8(result);
                    return true;
                }

                case 0x01: // ADD r/m32, r32
                case 0x03: // ADD r32, r/m32
                case 0x11: // ADC r/m32, r32
                case 0x13: // ADC r32, r/m32
                case 0x19: // SBB r/m32, r32
                case 0x1B: // SBB r32, r/m32
                case 0x29: // SUB r/m32, r32
                case 0x2B: // SUB r32, r/m32
                case 0x39: // CMP r/m32, r32
                case 0x3B: // CMP r32, r/m32
                case 0x85: // TEST r/m32, r32
                case 0x21: // AND r/m32, r32
                case 0x23: // AND r32, r/m32
                case 0x09: // OR r/m32, r32
                case 0x0B: // OR r32, r/m32
                case 0x31: // XOR r/m32, r32
                case 0x33: // XOR r32, r/m32
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    uint left, right, result;
                    bool destinationIsRm = op == 0x01 || op == 0x11 || op == 0x19 || op == 0x29 ||
                        op == 0x39 || op == 0x85 || op == 0x21 || op == 0x09 || op == 0x31;
                    left = destinationIsRm ? ReadRm32(m) : ReadRegister(m.Reg);
                    right = destinationIsRm ? ReadRegister(m.Reg) : ReadRm32(m);
                    if (_stopped) return false;

                    switch (op)
                    {
                        case 0x01: case 0x03:
                            result = unchecked(left + right);
                            SetAddFlags(left, right, result);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                        case 0x11: case 0x13:
                        {
                            bool carryIn = (Registers.EFLAGS & FlagCarry) != 0;
                            ulong sum = (ulong)left + right + (carryIn ? 1UL : 0UL);
                            result = unchecked((uint)sum);
                            SetAdcFlags(left, right, result, carryIn);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                        }
                        case 0x19: case 0x1B:
                        {
                            bool borrowIn = (Registers.EFLAGS & FlagCarry) != 0;
                            ulong subtrahend = (ulong)right + (borrowIn ? 1UL : 0UL);
                            result = unchecked(left - (uint)subtrahend);
                            SetSbbFlags(left, right, result, borrowIn);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                        }
                        case 0x29: case 0x2B:
                            result = unchecked(left - right);
                            SetSubFlags(left, right, result);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                        case 0x39: case 0x3B:
                            result = unchecked(left - right);
                            SetSubFlags(left, right, result);
                            break;
                        case 0x85:
                            result = left & right;
                            SetLogicFlags(result);
                            break;
                        case 0x21: case 0x23:
                            result = left & right;
                            SetLogicFlags(result);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                        case 0x09: case 0x0B:
                            result = left | right;
                            SetLogicFlags(result);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                        default: // XOR 31 / 33
                            result = left ^ right;
                            SetLogicFlags(result);
                            if (destinationIsRm) WriteRm32(m, result); else WriteRegister(m.Reg, result);
                            break;
                    }
                    return !_stopped;
                }

                // XCHG EAX, r32 (0x90 is the NOP alias for XCHG EAX,EAX).
                case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
                {
                    int registerIndex = op & 7;
                    uint other = ReadRegister(registerIndex);
                    WriteRegister(registerIndex, Registers.EAX);
                    Registers.EAX = other;
                    return true;
                }

                // INC/DEC r32 (CF is unchanged)
                case 0x40: case 0x41: case 0x42: case 0x43:
                case 0x44: case 0x45: case 0x46: case 0x47:
                {
                    uint result = unchecked(ReadRegister(op & 7) + 1u);
                    SetIncDecFlags(result, true);
                    WriteRegister(op & 7, result);
                    return true;
                }
                case 0x48: case 0x49: case 0x4A: case 0x4B:
                case 0x4C: case 0x4D: case 0x4E: case 0x4F:
                {
                    uint result = unchecked(ReadRegister(op & 7) - 1u);
                    SetIncDecFlags(result, false);
                    WriteRegister(op & 7, result);
                    return true;
                }

                // Byte accumulator-immediate logical instructions.
                case 0x0C: // OR AL, imm8
                case 0x24: // AND AL, imm8
                case 0x34: // XOR AL, imm8
                {
                    byte immediate = Fetch8();
                    if (_stopped) return false;
                    byte al = (byte)(Registers.EAX & 0xFFu);
                    byte result;
                    if (op == 0x0C) result = (byte)(al | immediate);
                    else if (op == 0x24) result = (byte)(al & immediate);
                    else result = (byte)(al ^ immediate);
                    Registers.EAX = (Registers.EAX & 0xFFFFFF00u) | result;
                    SetLogicFlags8(result);
                    return true;
                }

                case 0x04: // ADD AL, imm8
                case 0x14: // ADC AL, imm8
                case 0x1C: // SBB AL, imm8
                case 0x2C: // SUB AL, imm8
                case 0x3C: // CMP AL, imm8
                {
                    byte immediate = Fetch8();
                    if (_stopped) return false;
                    byte al = (byte)Registers.EAX;
                    bool carryIn = (Registers.EFLAGS & FlagCarry) != 0;
                    byte result;
                    if (op == 0x04) { result = unchecked((byte)(al + immediate)); SetAddFlags8(al, immediate, result); }
                    else if (op == 0x14) { result = unchecked((byte)(al + immediate + (carryIn ? 1 : 0))); SetAdcFlags8(al, immediate, result, carryIn); }
                    else if (op == 0x1C) { result = unchecked((byte)(al - immediate - (carryIn ? 1 : 0))); SetSbbFlags8(al, immediate, result, carryIn); }
                    else { result = unchecked((byte)(al - immediate)); SetSubFlags8(al, immediate, result); }
                    if (op != 0x3C) Registers.EAX = (Registers.EAX & 0xFFFFFF00u) | result;
                    return true;
                }

                // Accumulator-immediate instructions
                case 0x05: // ADD EAX, imm32 (5 bytes total)
                {
                    uint immediate = Fetch32();
                    uint left = Registers.EAX;
                    uint result = unchecked(left + immediate);
                    SetAddFlags(left, immediate, result);
                    Registers.EAX = result;
                    return !_stopped;
                }
                case 0x15: // ADC EAX, imm32
                {
                    uint immediate = Fetch32();
                    bool carryIn = (Registers.EFLAGS & FlagCarry) != 0;
                    uint left = Registers.EAX;
                    ulong sum = (ulong)left + immediate + (carryIn ? 1UL : 0UL);
                    uint result = unchecked((uint)sum);
                    SetAdcFlags(left, immediate, result, carryIn);
                    Registers.EAX = result;
                    return !_stopped;
                }
                case 0x1D: // SBB EAX, imm32
                {
                    uint immediate = Fetch32();
                    bool borrowIn = (Registers.EFLAGS & FlagCarry) != 0;
                    uint left = Registers.EAX;
                    ulong subtrahend = (ulong)immediate + (borrowIn ? 1UL : 0UL);
                    uint result = unchecked(left - (uint)subtrahend);
                    SetSbbFlags(left, immediate, result, borrowIn);
                    Registers.EAX = result;
                    return !_stopped;
                }
                case 0x2D: // SUB EAX, imm32
                {
                    uint immediate = Fetch32();
                    uint result = unchecked(Registers.EAX - immediate);
                    SetSubFlags(Registers.EAX, immediate, result);
                    Registers.EAX = result;
                    return !_stopped;
                }
                case 0x3D: // CMP EAX, imm32
                {
                    uint immediate = Fetch32();
                    SetSubFlags(Registers.EAX, immediate, unchecked(Registers.EAX - immediate));
                    return !_stopped;
                }
                case 0x25: // AND EAX, imm32
                case 0x0D: // OR EAX, imm32
                case 0x35: // XOR EAX, imm32
                {
                    uint immediate = Fetch32();
                    if (op == 0x25) Registers.EAX &= immediate;
                    else if (op == 0x0D) Registers.EAX |= immediate;
                    else Registers.EAX ^= immediate;
                    SetLogicFlags(Registers.EAX);
                    return !_stopped;
                }
                case 0xA9: // TEST EAX, imm32
                {
                    uint immediate = Fetch32();
                    SetLogicFlags(Registers.EAX & immediate);
                    return !_stopped;
                }

                // IMUL r32, r/m32, immediate.
                case 0x69: // imm32
                case 0x6B: // sign-extended imm8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    int source = unchecked((int)ReadRm32(m));
                    int immediate = op == 0x69 ? unchecked((int)Fetch32()) : (sbyte)Fetch8();
                    if (_stopped) return false;
                    long product = (long)source * (long)immediate;
                    uint result = unchecked((uint)product);
                    WriteRegister(m.Reg, result);
                    bool overflow = product != (long)(int)result;
                    SetFlag(FlagCarry, overflow);
                    SetFlag(FlagOverflow, overflow);
                    return !_stopped;
                }

                // String operations. F3=REP/REPE, F2=REPNE.
                case 0xA4: case 0xA5: // MOVSB / MOVSD
                case 0xAA: case 0xAB: // STOSB / STOSD
                case 0xA6: case 0xA7: // CMPSB / CMPSD
                case 0xAE: case 0xAF: // SCASB / SCASD
                    return ExecuteStringInstruction(op, repeatPrefix, operandSize16);

                // Group 3: TEST, NOT, NEG, MUL, IMUL, DIV, IDIV.
                case 0xF6: case 0xF7:
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    bool byteOperand = op == 0xF6;
                    if (byteOperand)
                    {
                        byte value = ReadRm8(m);
                        if (_stopped) return false;
                        switch (m.Reg)
                        {
                            case 0: // TEST r/m8, imm8
                            {
                                byte immediate = Fetch8();
                                if (_stopped) return false;
                                SetLogicFlags8((byte)(value & immediate));
                                return true;
                            }
                            case 2: WriteRm8(m, (byte)~value); return !_stopped; // NOT
                            case 3: // NEG
                            {
                                byte result = unchecked((byte)(0 - value));
                                SetSubFlags8(0, value, result);
                                WriteRm8(m, result);
                                return !_stopped;
                            }
                            case 4: // MUL AL * r/m8 -> AX
                            {
                                ushort product = (ushort)((byte)Registers.EAX * value);
                                WriteRegister8(0, (byte)product);
                                WriteRegister8(4, (byte)(product >> 8));
                                bool highNonZero = (product & 0xFF00) != 0;
                                SetFlag(FlagCarry, highNonZero); SetFlag(FlagOverflow, highNonZero);
                                return true;
                            }
                            case 5: // IMUL AL * r/m8 -> AX
                            {
                                short product = (short)((sbyte)(byte)Registers.EAX * (sbyte)value);
                                WriteRegister8(0, (byte)product);
                                WriteRegister8(4, (byte)(product >> 8));
                                bool overflow = product < sbyte.MinValue || product > sbyte.MaxValue;
                                SetFlag(FlagCarry, overflow); SetFlag(FlagOverflow, overflow);
                                return true;
                            }
                            case 6: // DIV AX / r/m8 -> AL quotient, AH remainder
                            {
                                if (value == 0) { SetError("Divide error: DIV r/m8 divisor is zero."); return false; }
                                ushort dividend = (ushort)(((ushort)ReadRegister8(4) << 8) | ReadRegister8(0));
                                uint quotient = (uint)(dividend / value);
                                if (quotient > 0xFFu) { SetError("Divide error: DIV r/m8 quotient overflow."); return false; }
                                ushort remainder = (ushort)(dividend % value);
                                WriteRegister8(0, (byte)quotient); WriteRegister8(4, (byte)remainder);
                                return true;
                            }
                            case 7: // IDIV AX / r/m8
                            {
                                sbyte divisor = (sbyte)value;
                                if (divisor == 0) { SetError("Divide error: IDIV r/m8 divisor is zero."); return false; }
                                short dividend = unchecked((short)(((ushort)ReadRegister8(4) << 8) | ReadRegister8(0)));
                                int quotient = dividend / divisor;
                                int remainder = dividend % divisor;
                                if (quotient < sbyte.MinValue || quotient > sbyte.MaxValue) { SetError("Divide error: IDIV r/m8 quotient overflow."); return false; }
                                WriteRegister8(0, (byte)quotient); WriteRegister8(4, (byte)remainder);
                                return true;
                            }
                            default: SetError("Unsupported F6 group /" + m.Reg); return false;
                        }
                    }
                    else
                    {
                        uint value = ReadRm32(m);
                        if (_stopped) return false;
                        switch (m.Reg)
                        {
                            case 0: // TEST r/m32, imm32
                            {
                                uint immediate = Fetch32();
                                if (_stopped) return false;
                                SetLogicFlags(value & immediate);
                                return true;
                            }
                            case 2: WriteRm32(m, ~value); return !_stopped; // NOT
                            case 3: // NEG
                            {
                                uint result = unchecked(0u - value);
                                SetSubFlags(0, value, result);
                                WriteRm32(m, result);
                                return !_stopped;
                            }
                            case 4: // MUL EAX * r/m32 -> EDX:EAX
                            {
                                ulong product = (ulong)Registers.EAX * value;
                                Registers.EAX = (uint)product; Registers.EDX = (uint)(product >> 32);
                                bool highNonZero = Registers.EDX != 0;
                                SetFlag(FlagCarry, highNonZero); SetFlag(FlagOverflow, highNonZero);
                                return true;
                            }
                            case 5: // IMUL EAX * r/m32 -> EDX:EAX
                            {
                                long product = (long)unchecked((int)Registers.EAX) * (long)unchecked((int)value);
                                Registers.EAX = unchecked((uint)product); Registers.EDX = unchecked((uint)(product >> 32));
                                bool overflow = product != (long)unchecked((int)Registers.EAX);
                                SetFlag(FlagCarry, overflow); SetFlag(FlagOverflow, overflow);
                                return true;
                            }
                            case 6: // DIV EDX:EAX / r/m32
                            {
                                if (value == 0) { SetError("Divide error: DIV r/m32 divisor is zero."); return false; }
                                ulong dividend = ((ulong)Registers.EDX << 32) | Registers.EAX;
                                ulong quotient = dividend / value;
                                if (quotient > uint.MaxValue) { SetError("Divide error: DIV r/m32 quotient overflow."); return false; }
                                Registers.EAX = (uint)quotient; Registers.EDX = (uint)(dividend % value);
                                return true;
                            }
                            case 7: // IDIV EDX:EAX / r/m32
                            {
                                int divisor = unchecked((int)value);
                                if (divisor == 0) { SetError("Divide error: IDIV r/m32 divisor is zero."); return false; }
                                long dividend = unchecked((long)(((ulong)Registers.EDX << 32) | Registers.EAX));
                                if (dividend == long.MinValue && divisor == -1) { SetError("Divide error: IDIV quotient overflow."); return false; }
                                long quotient = dividend / divisor;
                                long remainder = dividend % divisor;
                                if (quotient < int.MinValue || quotient > int.MaxValue) { SetError("Divide error: IDIV r/m32 quotient overflow."); return false; }
                                Registers.EAX = unchecked((uint)(int)quotient); Registers.EDX = unchecked((uint)(int)remainder);
                                return true;
                            }
                            default: SetError("Unsupported F7 group /" + m.Reg); return false;
                        }
                    }
                }

                case 0xFE: // INC/DEC r/m8
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;
                    byte value = ReadRm8(m);
                    if (_stopped) return false;
                    if (m.Reg == 0)
                    {
                        byte result = unchecked((byte)(value + 1));
                        SetIncDecFlags8(result, true);
                        WriteRm8(m, result);
                    }
                    else if (m.Reg == 1)
                    {
                        byte result = unchecked((byte)(value - 1));
                        SetIncDecFlags8(result, false);
                        WriteRm8(m, result);
                    }
                    else { SetError("Unsupported FE group /" + m.Reg); return false; }
                    return !_stopped;
                }

                // JMP rel8 / rel32
                case 0xEB:
                {
                    int relative = (sbyte)Fetch8();
                    Registers.EIP = unchecked((uint)((long)Registers.EIP + relative));
                    return !_stopped;
                }
                case 0xE9:
                {
                    int relative = unchecked((int)Fetch32());
                    Registers.EIP = unchecked((uint)((long)Registers.EIP + relative));
                    return !_stopped;
                }
                case 0xE8: // CALL rel32
                {
                    int relative = unchecked((int)Fetch32());
                    if (_stopped) return false;
                    uint returnAddress = Registers.EIP;
                    Registers.ESP = unchecked(Registers.ESP - 4u);
                    if (!_memory.Write32(Registers.ESP, returnAddress)) { SetError("Stack write failed during CALL rel32."); return false; }
                    Registers.EIP = unchecked((uint)((long)Registers.EIP + relative));
                    return true;
                }

                case 0x98: // CWDE: sign-extend AX into EAX
                    Registers.EAX = unchecked((uint)(int)(short)Registers.EAX);
                    return true;
                case 0x9B: // WAIT: no guest coprocessor is exposed in this baseline profile.
                    return true;
                case 0xC8: // ENTER imm16, imm8
                {
                    ushort allocation = Fetch16();
                    byte nesting = (byte)(Fetch8() & 0x1Fu);
                    if (_stopped) return false;
                    Push32(Registers.EBP);
                    uint frame = Registers.ESP;
                    for (int level = 1; level < nesting; level++)
                    {
                        Registers.EBP = unchecked(Registers.EBP - 4u);
                        uint value;
                        if (!_memory.Read32(Registers.EBP, out value)) { SetError("ENTER frame-chain read failed."); return false; }
                        Push32(value);
                        if (_stopped) return false;
                    }
                    if (nesting != 0) Push32(frame);
                    if (_stopped) return false;
                    Registers.EBP = frame;
                    Registers.ESP = unchecked(Registers.ESP - allocation);
                    return true;
                }
                case 0xE0: // LOOPNE/LOOPNZ rel8
                case 0xE1: // LOOPE/LOOPZ rel8
                case 0xE2: // LOOP rel8
                {
                    int relative = (sbyte)Fetch8();
                    if (_stopped) return false;
                    Registers.ECX = unchecked(Registers.ECX - 1u);
                    bool take = Registers.ECX != 0;
                    if (op == 0xE0) take = take && !GetZeroFlag();
                    if (op == 0xE1) take = take && GetZeroFlag();
                    if (take) Registers.EIP = unchecked((uint)((long)Registers.EIP + relative));
                    return true;
                }
                case 0xE3: // JCXZ/JECXZ rel8 (32-bit address-size default)
                    return ConditionalJump8(Registers.ECX == 0);
                case 0xF5: // CMC
                    SetFlag(FlagCarry, (Registers.EFLAGS & FlagCarry) == 0);
                    return true;
                case 0xF8: // CLC
                    SetFlag(FlagCarry, false);
                    return true;
                case 0xF9: // STC
                    SetFlag(FlagCarry, true);
                    return true;
                case 0xFC: // CLD
                    SetFlag(0x400u, false);
                    return true;
                case 0xFD: // STD
                    SetFlag(0x400u, true);
                    return true;

                case 0x99: // CDQ: sign extend EAX into EDX:EAX
                    Registers.EDX = (Registers.EAX & 0x80000000u) != 0 ? 0xFFFFFFFFu : 0u;
                    return true;

                case 0x9C: // PUSHFD
                    Push32(Registers.EFLAGS | 0x2u);
                    return !_stopped;
                case 0x9D: // POPFD (only arithmetic/control flags used by this interpreter)
                {
                    uint flags;
                    if (!Pop32(out flags)) return false;
                    const uint writable = FlagCarry | FlagParity | 0x10u | FlagZero | FlagSign | FlagOverflow;
                    Registers.EFLAGS = (Registers.EFLAGS & ~writable) | (flags & writable) | 0x2u;
                    return true;
                }
                case 0x9E: // SAHF
                {
                    byte ah = (byte)(Registers.EAX >> 8);
                    const uint mask = FlagCarry | FlagParity | 0x10u | FlagZero | FlagSign;
                    Registers.EFLAGS = (Registers.EFLAGS & ~mask) | (uint)(ah & 0xD5u) | 0x2u;
                    return true;
                }
                case 0x9F: // LAHF
                {
                    byte flags = (byte)(Registers.EFLAGS & 0xD5u);
                    flags |= 0x02;
                    Registers.EAX = (Registers.EAX & 0xFFFF00FFu) | ((uint)flags << 8);
                    return true;
                }

                case 0xC9: // LEAVE
                {
                    Registers.ESP = Registers.EBP;
                    uint oldEbp;
                    if (!_memory.Read32(Registers.ESP, out oldEbp)) { SetError("Stack read failed during LEAVE."); return false; }
                    Registers.ESP = unchecked(Registers.ESP + 4u);
                    Registers.EBP = oldEbp;
                    return true;
                }
                case 0xC3: // RET
                    return ReturnFromCall(0);
                case 0xC2: // RET imm16
                {
                    ushort cleanup = (ushort)(Fetch8() | (Fetch8() << 8));
                    if (_stopped) return false;
                    return ReturnFromCall(cleanup);
                }

                // Jcc rel8

                // Two-byte opcodes: conditional moves/sets, sign extension, CPU ID and counters.
                case 0x0F:
                {
                    byte op2 = Fetch8();
                    if (_stopped) return false;

                    // Jcc rel32 (all 16 condition codes).
                    if (op2 >= 0x80 && op2 <= 0x8F)
                    {
                        int relative = unchecked((int)Fetch32());
                        if (_stopped) return false;
                        if (EvaluateCondition(op2 & 0x0F))
                            Registers.EIP = unchecked((uint)((long)Registers.EIP + relative));
                        return true;
                    }

                    // CMOVcc r32, r/m32.
                    if (op2 >= 0x40 && op2 <= 0x4F)
                    {
                        ModRm m = DecodeModRm(Fetch8());
                        if (_stopped) return false;
                        if (operandSize16)
                        {
                            ushort value16; if (!ReadRm16(m, out value16)) { SetError("16-bit CMOV read failed."); return false; }
                            if (EvaluateCondition(op2 & 0x0F)) WriteRegister16(m.Reg, value16);
                        }
                        else
                        {
                            uint value = ReadRm32(m);
                            if (_stopped) return false;
                            if (EvaluateCondition(op2 & 0x0F)) WriteRegister(m.Reg, value);
                        }
                        return !_stopped;
                    }

                    // SETcc r/m8.
                    if (op2 >= 0x90 && op2 <= 0x9F)
                    {
                        ModRm m = DecodeModRm(Fetch8());
                        if (_stopped) return false;
                        WriteRm8(m, EvaluateCondition(op2 & 0x0F) ? (byte)1 : (byte)0);
                        return !_stopped;
                    }

                    switch (op2)
                    {
                        case 0xA4: case 0xA5: case 0xAC: case 0xAD:
                        {
                            ModRm m = DecodeModRm(Fetch8()); if (_stopped) return false;
                            uint count = (op2 == 0xA4 || op2 == 0xAC) ? Fetch8() : ReadRegister8(1);
                            count &= 0x1Fu;
                            if (count == 0) return true;
                            if (operandSize16)
                            {
                                ushort dst; if (!ReadRm16(m, out dst)) { SetError("16-bit SHLD/SHRD read failed."); return false; }
                                ushort src = ReadRegister16(m.Reg); uint result;
                                if (op2 == 0xA4 || op2 == 0xA5) result = (ushort)(((uint)dst << (int)count) | ((uint)src >> (16 - (int)count)));
                                else result = (ushort)(((uint)dst >> (int)count) | ((uint)src << (16 - (int)count)));
                                WriteRm16(m, (ushort)result); SetLogicFlags16((ushort)result); return !_stopped;
                            }
                            else
                            {
                                uint dst = ReadRm32(m); if (_stopped) return false; uint src = ReadRegister(m.Reg); uint result;
                                if (op2 == 0xA4 || op2 == 0xA5) result = (dst << (int)count) | (src >> (32 - (int)count));
                                else result = (dst >> (int)count) | (src << (32 - (int)count));
                                WriteRm32(m, result); SetLogicFlags(result); return !_stopped;
                            }
                        }
                        case 0x31: // RDTSC (synthetic monotonic counter)
                        {
                            ulong ticks = (ulong)Stopwatch.GetTimestamp();
                            Registers.EAX = (uint)ticks;
                            Registers.EDX = (uint)(ticks >> 32);
                            return true;
                        }
                        case 0xA2: // CPUID - conservative virtual x86 profile, no unsupported features advertised.
                            ExecuteCpuid();
                            return true;
                        case 0xB6: // MOVZX r32, r/m8
                        case 0xB7: // MOVZX r32, r/m16
                        case 0xBE: // MOVSX r32, r/m8
                        case 0xBF: // MOVSX r32, r/m16
                        {
                            ModRm m = DecodeModRm(Fetch8());
                            if (_stopped) return false;
                            uint value;
                            if (op2 == 0xB6 || op2 == 0xBE)
                            {
                                byte b = ReadRm8(m);
                                value = op2 == 0xBE ? unchecked((uint)(int)(sbyte)b) : b;
                            }
                            else
                            {
                                ushort w;
                                if (!ReadRm16(m, out w)) { SetError("MOVZX/MOVSX could not read 16-bit operand."); return false; }
                                value = op2 == 0xBF ? unchecked((uint)(int)(short)w) : w;
                            }
                            if (operandSize16) WriteRegister16(m.Reg, (ushort)value);
                            else WriteRegister(m.Reg, value);
                            return !_stopped;
                        }
                        case 0xAF: // IMUL r16/r32, r/m16/r32
                        {
                            ModRm m = DecodeModRm(Fetch8());
                            if (_stopped) return false;
                            if (operandSize16)
                            {
                                short left = unchecked((short)ReadRegister16(m.Reg));
                                ushort src; if (!ReadRm16(m, out src)) { SetError("16-bit IMUL read failed."); return false; }
                                short right = unchecked((short)src);
                                int product = left * right;
                                ushort result16 = unchecked((ushort)product);
                                WriteRegister16(m.Reg, result16);
                                bool overflow16 = product < short.MinValue || product > short.MaxValue;
                                SetFlag(FlagCarry, overflow16); SetFlag(FlagOverflow, overflow16);
                            }
                            else
                            {
                                int left = unchecked((int)ReadRegister(m.Reg));
                                int right = unchecked((int)ReadRm32(m));
                                if (_stopped) return false;
                                long product = (long)left * (long)right;
                                uint result = unchecked((uint)product);
                                WriteRegister(m.Reg, result);
                                bool overflow = product != (long)(int)result;
                                SetFlag(FlagCarry, overflow); SetFlag(FlagOverflow, overflow);
                            }
                            return !_stopped;
                        }
                        case 0xA0: // PUSH FS (flat segment selector model)
                            Push32(0);
                            return !_stopped;
                        case 0xA1: // POP FS
                        {
                            uint ignored;
                            if (!Pop32(out ignored)) return false;
                            return true;
                        }
                        case 0x1F: // multi-byte NOP /r
                            DecodeModRm(Fetch8());
                            return !_stopped;
                        default:
                            SetError("Unsupported extended opcode 0F " + op2.ToString("X2", CultureInfo.InvariantCulture));
                            return false;
                    }
                }

                // Group 2 shifts/rotates: byte/32-bit, immediate/one/CL count.
                case 0xC0: case 0xC1: // r/m8 or r/m32, imm8
                case 0xD0: case 0xD1: // r/m8 or r/m32, 1
                case 0xD2: case 0xD3: // r/m8 or r/m32, CL
                {
                    ModRm m = DecodeModRm(Fetch8());
                    if (_stopped) return false;

                    uint count;
                    if (op == 0xC0 || op == 0xC1)
                        count = Fetch8();
                    else if (op == 0xD0 || op == 0xD1)
                        count = 1;
                    else
                        count = ReadRegister8(1); // CL

                    if (_stopped) return false;
                    int operandBits = (op & 1) != 0 ? 32 : 8;
                    return ExecuteShiftOrRotate(m, operandBits, count);
                }

                default:
                    SetError("Unsupported x86 opcode 0x" + op.ToString("X2", CultureInfo.InvariantCulture));
                    return false;
            }
        }

        public void Run(uint maxInstructions)
        {
            for (uint i = 0; i < maxInstructions && !_stopped; i++)
            {
                if (!Step()) break;
            }
        }

        private int ExecuteOperandSize16(byte op, byte repeatPrefix)
        {
            switch (op)
            {
                case 0x90: return 1; // NOP
                case 0x0F: return 0; // handled by the extended-opcode switch

                case 0xB8: case 0xB9: case 0xBA: case 0xBB:
                case 0xBC: case 0xBD: case 0xBE: case 0xBF:
                    WriteRegister16(op & 7, Fetch16()); return _stopped ? -1 : 1;

                case 0x40: case 0x41: case 0x42: case 0x43:
                case 0x44: case 0x45: case 0x46: case 0x47:
                {
                    int r = op & 7; ushort before = ReadRegister16(r); ushort result = unchecked((ushort)(before + 1));
                    WriteRegister16(r, result); SetIncDecFlags16(result, true); return _stopped ? -1 : 1;
                }
                case 0x48: case 0x49: case 0x4A: case 0x4B:
                case 0x4C: case 0x4D: case 0x4E: case 0x4F:
                {
                    int r = op & 7; ushort before = ReadRegister16(r); ushort result = unchecked((ushort)(before - 1));
                    WriteRegister16(r, result); SetIncDecFlags16(result, false); return _stopped ? -1 : 1;
                }

                case 0x50: case 0x51: case 0x52: case 0x53:
                case 0x54: case 0x55: case 0x56: case 0x57:
                    Registers.ESP = unchecked(Registers.ESP - 2u); _memory.Write16(Registers.ESP, ReadRegister16(op & 7)); return _stopped ? -1 : 1;
                case 0x58: case 0x59: case 0x5A: case 0x5B:
                case 0x5C: case 0x5D: case 0x5E: case 0x5F:
                {
                    ushort value; if (!_memory.Read16(Registers.ESP, out value)) { SetError("16-bit POP stack read failed."); return -1; }
                    Registers.ESP = unchecked(Registers.ESP + 2u); WriteRegister16(op & 7, value); return 1;
                }
                case 0x68:
                    Registers.ESP = unchecked(Registers.ESP - 2u); _memory.Write16(Registers.ESP, Fetch16()); return _stopped ? -1 : 1;

                case 0x89: case 0x8B:
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    if (op == 0x89) WriteRm16(m, ReadRegister16(m.Reg));
                    else { ushort value; if (!ReadRm16(m, out value)) { SetError("16-bit MOV read failed."); return -1; } WriteRegister16(m.Reg, value); }
                    return _stopped ? -1 : 1;
                }
                case 0xC7:
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    if (m.Reg != 0) { SetError("Unsupported 16-bit MOV C7 group."); return -1; }
                    WriteRm16(m, Fetch16()); return _stopped ? -1 : 1;
                }
                case 0xA1:
                {
                    uint address = Fetch32(); if (_stopped) return -1; ushort value;
                    if (!TryResolveSegmentAddress(address, out address) || !_memory.Read16(address, out value)) { SetError("16-bit MOV A1 read failed."); return -1; }
                    WriteRegister16(0, value); return 1;
                }
                case 0xA3:
                {
                    uint address = Fetch32(); if (_stopped) return -1;
                    if (!TryResolveSegmentAddress(address, out address) || !_memory.Write16(address, ReadRegister16(0))) { SetError("16-bit MOV A3 write failed."); return -1; }
                    return 1;
                }

                case 0x01: case 0x03: case 0x09: case 0x0B: case 0x11: case 0x13:
                case 0x19: case 0x1B: case 0x21: case 0x23: case 0x29: case 0x2B:
                case 0x31: case 0x33: case 0x39: case 0x3B:
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    bool destRegister = (op & 0x02) != 0;
                    ushort left = destRegister ? ReadRegister16(m.Reg) : ReadRm16Value(m);
                    ushort right = destRegister ? ReadRm16Value(m) : ReadRegister16(m.Reg);
                    if (_stopped) return -1;
                    ushort result = 0;
                    switch (op)
                    {
                        case 0x01: case 0x03:
                            result = unchecked((ushort)(left + right)); SetAddFlags16(left, right, result); break;
                        case 0x09: case 0x0B:
                            result = (ushort)(left | right); SetLogicFlags16(result); break;
                        case 0x11: case 0x13:
                        {
                            bool carryIn = (Registers.EFLAGS & FlagCarry) != 0;
                            ushort adjustedRight = unchecked((ushort)(right + (carryIn ? 1 : 0)));
                            result = unchecked((ushort)(left + adjustedRight)); SetAddFlags16(left, adjustedRight, result); break;
                        }
                        case 0x19: case 0x1B:
                        {
                            bool borrowIn = (Registers.EFLAGS & FlagCarry) != 0;
                            ushort adjustedRight = unchecked((ushort)(right + (borrowIn ? 1 : 0)));
                            result = unchecked((ushort)(left - adjustedRight)); SetSubFlags16(left, adjustedRight, result); break;
                        }
                        case 0x21: case 0x23:
                            result = (ushort)(left & right); SetLogicFlags16(result); break;
                        case 0x29: case 0x2B:
                            result = unchecked((ushort)(left - right)); SetSubFlags16(left, right, result); break;
                        case 0x31: case 0x33:
                            result = (ushort)(left ^ right); SetLogicFlags16(result); break;
                        case 0x39: case 0x3B:
                            result = unchecked((ushort)(left - right)); SetSubFlags16(left, right, result); return _stopped ? -1 : 1;
                        default:
                            SetError("Unsupported 16-bit ALU opcode 0x" + op.ToString("X2", CultureInfo.InvariantCulture)); return -1;
                    }
                    if (destRegister) WriteRegister16(m.Reg, result); else WriteRm16(m, result);
                    return _stopped ? -1 : 1;
                }

                case 0x05: // ADD AX, imm16
                case 0x0D: // OR AX, imm16
                case 0x15: // ADC AX, imm16
                case 0x1D: // SBB AX, imm16
                case 0x25: // AND AX, imm16
                case 0x2D: // SUB AX, imm16
                case 0x35: // XOR AX, imm16
                {
                    ushort left = ReadRegister16(0); ushort right = Fetch16(); ushort result;
                    switch (op)
                    {
                        case 0x05: result = unchecked((ushort)(left + right)); SetAddFlags16(left, right, result); break;
                        case 0x0D: result = (ushort)(left | right); SetLogicFlags16(result); break;
                        case 0x15: { bool c=(Registers.EFLAGS & FlagCarry)!=0; ushort rr=unchecked((ushort)(left+right+(c?1:0))); SetAddFlags16(left,(ushort)(right+(c? (ushort)1:(ushort)0)),rr); result=rr; break; }
                        case 0x1D: { bool c=(Registers.EFLAGS & FlagCarry)!=0; ushort rr=unchecked((ushort)(left-right-(c?1:0))); SetSubFlags16(left,(ushort)(right+(c? (ushort)1:(ushort)0)),rr); result=rr; break; }
                        case 0x25: result=(ushort)(left & right); SetLogicFlags16(result); break;
                        case 0x2D: result=unchecked((ushort)(left-right)); SetSubFlags16(left,right,result); break;
                        default: result=(ushort)(left ^ right); SetLogicFlags16(result); break;
                    }
                    WriteRegister16(0, result); return _stopped ? -1 : 1;
                }
                case 0x85: // TEST r/m16, r16
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    ushort left = ReadRm16Value(m); ushort right = ReadRegister16(m.Reg);
                    SetLogicFlags16((ushort)(left & right)); return _stopped ? -1 : 1;
                }
                case 0xF7: // Group 3, 16-bit operand
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    ushort value = ReadRm16Value(m); if (_stopped) return -1;
                    switch (m.Reg)
                    {
                        case 0:
                        {
                            ushort imm = Fetch16(); SetLogicFlags16((ushort)(value & imm)); return _stopped ? -1 : 1;
                        }
                        case 2: WriteRm16(m, (ushort)~value); return _stopped ? -1 : 1;
                        case 3:
                        {
                            ushort result = unchecked((ushort)(0 - value)); SetSubFlags16(0, value, result); WriteRm16(m, result); return _stopped ? -1 : 1;
                        }
                        case 4:
                        {
                            uint product = (uint)ReadRegister16(0) * value;
                            WriteRegister16(0, (ushort)product); WriteRegister16(2, (ushort)(product >> 16));
                            bool overflow = (product >> 16) != 0; SetFlag(FlagCarry, overflow); SetFlag(FlagOverflow, overflow); return 1;
                        }
                        case 5:
                        {
                            int product = (short)ReadRegister16(0) * (short)value;
                            WriteRegister16(0, (ushort)product); WriteRegister16(2, (ushort)((uint)product >> 16));
                            bool overflow = product < short.MinValue || product > short.MaxValue; SetFlag(FlagCarry, overflow); SetFlag(FlagOverflow, overflow); return 1;
                        }
                        case 6:
                        {
                            uint dividend = ((uint)ReadRegister16(2) << 16) | ReadRegister16(0);
                            if (value == 0) { SetError("16-bit DIV by zero."); return -1; }
                            uint quotient = dividend / value; uint remainder = dividend % value;
                            if (quotient > 0xFFFFu) { SetError("16-bit DIV quotient overflow."); return -1; }
                            WriteRegister16(0, (ushort)quotient); WriteRegister16(2, (ushort)remainder); return 1;
                        }
                        case 7:
                        {
                            if (value == 0) { SetError("16-bit IDIV by zero."); return -1; }
                            int dividend = (int)unchecked((short)ReadRegister16(2));
                            dividend = (dividend << 16) | ReadRegister16(0);
                            int quotient = dividend / (short)value; int remainder = dividend % (short)value;
                            if (quotient < short.MinValue || quotient > short.MaxValue) { SetError("16-bit IDIV quotient overflow."); return -1; }
                            WriteRegister16(0, unchecked((ushort)(short)quotient)); WriteRegister16(2, unchecked((ushort)(short)remainder)); return 1;
                        }
                        default: SetError("Unsupported 16-bit F7 group /" + m.Reg); return -1;
                    }
                }
                case 0x3D:
                {
                    ushort immediate = Fetch16(); ushort result = unchecked((ushort)(ReadRegister16(0) - immediate)); SetSubFlags16(ReadRegister16(0), immediate, result); return _stopped ? -1 : 1;
                }
                case 0xA9:
                {
                    ushort immediate = Fetch16(); SetLogicFlags16((ushort)(ReadRegister16(0) & immediate)); return _stopped ? -1 : 1;
                }
                case 0x81: case 0x83:
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    ushort left = ReadRm16Value(m); if (_stopped) return -1;
                    int raw = op == 0x81 ? Fetch16() : (ushort)(sbyte)Fetch8();
                    ushort right = unchecked((ushort)raw); if (_stopped) return -1;
                    ushort result;
                    switch (m.Reg)
                    {
                        case 0: result = unchecked((ushort)(left + right)); SetAddFlags16(left, right, result); WriteRm16(m, result); break;
                        case 1: result = (ushort)(left | right); SetLogicFlags16(result); WriteRm16(m, result); break;
                        case 2: { bool c=(Registers.EFLAGS&FlagCarry)!=0; ushort rr=unchecked((ushort)(left+right+(c?1:0))); SetAddFlags16(left,(ushort)(right+(c? (ushort)1:(ushort)0)),rr); WriteRm16(m,rr); break; }
                        case 3: { bool c=(Registers.EFLAGS&FlagCarry)!=0; ushort rr=unchecked((ushort)(left-right-(c?1:0))); SetSubFlags16(left,(ushort)(right+(c? (ushort)1:(ushort)0)),rr); WriteRm16(m,rr); break; }
                        case 4: result=(ushort)(left & right); SetLogicFlags16(result); WriteRm16(m,result); break;
                        case 5: result=unchecked((ushort)(left-right)); SetSubFlags16(left,right,result); WriteRm16(m,result); break;
                        case 6: result=(ushort)(left ^ right); SetLogicFlags16(result); WriteRm16(m,result); break;
                        case 7: result=unchecked((ushort)(left-right)); SetSubFlags16(left,right,result); break;
                        default: SetError("Unsupported 16-bit ALU group /"+m.Reg); return -1;
                    }
                    return _stopped ? -1 : 1;
                }
                case 0xC1: case 0xD1: case 0xD3:
                {
                    ModRm m = DecodeModRm(Fetch8()); if (_stopped) return -1;
                    uint count = op == 0xC1 ? Fetch8() : op == 0xD1 ? 1u : ReadRegister8(1);
                    return ExecuteShiftOrRotate(m, 16, count) ? 1 : -1;
                }
                case 0xA5: case 0xAB: case 0xA7: case 0xAF:
                    return ExecuteStringInstruction(op, repeatPrefix, true) ? 1 : -1;
                default:
                    SetError("Unsupported operand-size override 0x66 for opcode 0x" + op.ToString("X2", CultureInfo.InvariantCulture));
                    return -1;
            }
        }

        private ushort ReadRegister16(int index)
        {
            return (ushort)ReadRegister(index);
        }

        private void WriteRegister16(int index, ushort value)
        {
            uint current = ReadRegister(index);
            WriteRegister(index, (current & 0xFFFF0000u) | value);
        }

        private ushort ReadRm16Value(ModRm m)
        {
            ushort value;
            if (!ReadRm16(m, out value)) { SetError("16-bit operand read failed."); return 0; }
            return value;
        }

        private void WriteRm16(ModRm m, ushort value)
        {
            if (!m.IsMemory) { WriteRegister16(m.Rm, value); return; }
            uint address;
            if (!TryResolveSegmentAddress(m.Address, out address) || !_memory.Write16(address, value))
                SetError("Failed to write 16-bit operand at 0x" + address.ToString("X8", CultureInfo.InvariantCulture));
        }

        private void SetLogicFlags16(ushort result)
        {
            SetFlag(FlagCarry, false); SetFlag(FlagOverflow, false);
            SetFlag(FlagZero, result == 0); SetFlag(FlagSign, (result & 0x8000) != 0); SetFlag(FlagParity, HasEvenParity((byte)result));
        }

        private void SetAddFlags16(ushort left, ushort right, ushort result)
        {
            SetFlag(FlagCarry, (uint)left + (uint)right > 0xFFFFu);
            SetFlag(FlagOverflow, (((left ^ result) & (right ^ result) & 0x8000) != 0));
            SetFlag(FlagZero, result == 0); SetFlag(FlagSign, (result & 0x8000) != 0); SetFlag(FlagParity, HasEvenParity((byte)result));
        }

        private void SetSubFlags16(ushort left, ushort right, ushort result)
        {
            SetFlag(FlagCarry, left < right);
            SetFlag(FlagOverflow, (((left ^ right) & (left ^ result) & 0x8000) != 0));
            SetFlag(FlagZero, result == 0); SetFlag(FlagSign, (result & 0x8000) != 0); SetFlag(FlagParity, HasEvenParity((byte)result));
        }

        private void SetIncDecFlags16(ushort result, bool increment)
        {
            SetFlag(FlagZero, result == 0); SetFlag(FlagSign, (result & 0x8000) != 0); SetFlag(FlagParity, HasEvenParity((byte)result));
            SetFlag(FlagOverflow, increment ? result == 0x8000 : result == 0x7FFF);
        }

        private bool ExecuteStringInstruction(byte opcode, byte repeatPrefix, bool operandSize16)
        {
            int width = (opcode & 1) == 0 ? 1 : (operandSize16 ? 2 : 4);
            bool repeated = repeatPrefix == 0xF2 || repeatPrefix == 0xF3;
            uint count = repeated ? Registers.ECX : 1u;
            if (count == 0) return true;
            if (count > 1000000u)
            {
                SetError("REP string instruction exceeds the per-instruction safety limit.");
                return false;
            }
            int direction = (Registers.EFLAGS & 0x400u) != 0 ? -width : width;
            for (uint i = 0; i < count; i++)
            {
                bool continueRepeat = true;
                if (opcode == 0xA4 || opcode == 0xA5) // MOVS
                {
                    if (width == 1)
                    {
                        byte value;
                        uint sourceAddress;
                        if (!TryResolveSegmentAddress(Registers.ESI, out sourceAddress) ||
                            !_memory.Read8(sourceAddress, out value) || !_memory.Write8(Registers.EDI, value))
                        { if (!_stopped) SetError("MOVSB memory access failed."); return false; }
                    }
                    else if (width == 2)
                    {
                        ushort value; uint sourceAddress;
                        if (!TryResolveSegmentAddress(Registers.ESI, out sourceAddress) ||
                            !_memory.Read16(sourceAddress, out value) || !_memory.Write16(Registers.EDI, value))
                        { if (!_stopped) SetError("MOVSW memory access failed."); return false; }
                    }
                    else
                    {
                        uint value, sourceAddress;
                        if (!TryResolveSegmentAddress(Registers.ESI, out sourceAddress) ||
                            !_memory.Read32(sourceAddress, out value) || !_memory.Write32(Registers.EDI, value))
                        { if (!_stopped) SetError("MOVSD memory access failed."); return false; }
                    }
                    Registers.ESI = unchecked((uint)((long)Registers.ESI + direction));
                    Registers.EDI = unchecked((uint)((long)Registers.EDI + direction));
                }
                else if (opcode == 0xAA || opcode == 0xAB) // STOS
                {
                    if (width == 1)
                    {
                        if (!_memory.Write8(Registers.EDI, (byte)Registers.EAX)) { SetError("STOSB memory write failed."); return false; }
                    }
                    else if (width == 2)
                    {
                        if (!_memory.Write16(Registers.EDI, (ushort)Registers.EAX)) { SetError("STOSW memory write failed."); return false; }
                    }
                    else if (!_memory.Write32(Registers.EDI, Registers.EAX)) { SetError("STOSD memory write failed."); return false; }
                    Registers.EDI = unchecked((uint)((long)Registers.EDI + direction));
                }
                else if (opcode == 0xA6 || opcode == 0xA7) // CMPS
                {
                    uint left, right;
                    if (width == 1)
                    {
                        byte a, b;
                        uint sourceAddress;
                        if (!TryResolveSegmentAddress(Registers.ESI, out sourceAddress) ||
                            !_memory.Read8(sourceAddress, out a) || !_memory.Read8(Registers.EDI, out b))
                        { if (!_stopped) SetError("CMPSB memory read failed."); return false; }
                        left = a; right = b;
                    }
                    else if (width == 2)
                    {
                        ushort a, b; uint sourceAddress;
                        if (!TryResolveSegmentAddress(Registers.ESI, out sourceAddress) ||
                            !_memory.Read16(sourceAddress, out a) || !_memory.Read16(Registers.EDI, out b))
                        { if (!_stopped) SetError("CMPSW memory read failed."); return false; }
                        left = a; right = b;
                    }
                    else
                    {
                        uint sourceAddress;
                        if (!TryResolveSegmentAddress(Registers.ESI, out sourceAddress) ||
                            !_memory.Read32(sourceAddress, out left) || !_memory.Read32(Registers.EDI, out right))
                        { if (!_stopped) SetError("CMPSD memory read failed."); return false; }
                    }
                    uint diff = unchecked(left - right);
                    if (width == 1) SetSubFlags8((byte)left, (byte)right, (byte)diff);
                    else if (width == 2) SetSubFlags16((ushort)left, (ushort)right, (ushort)diff);
                    else SetSubFlags(left, right, diff);
                    Registers.ESI = unchecked((uint)((long)Registers.ESI + direction));
                    Registers.EDI = unchecked((uint)((long)Registers.EDI + direction));
                    if (repeatPrefix == 0xF3 && !GetZeroFlag()) continueRepeat = false; // REPE
                    if (repeatPrefix == 0xF2 && GetZeroFlag()) continueRepeat = false;  // REPNE
                }
                else // SCAS
                {
                    uint left, right;
                    if (width == 1)
                    {
                        byte b;
                        if (!_memory.Read8(Registers.EDI, out b)) { SetError("SCASB memory read failed."); return false; }
                        left = (byte)Registers.EAX; right = b;
                    }
                    else if (width == 2)
                    {
                        ushort word;
                        if (!_memory.Read16(Registers.EDI, out word)) { SetError("SCASW memory read failed."); return false; }
                        left = (ushort)Registers.EAX; right = word;
                    }
                    else
                    {
                        if (!_memory.Read32(Registers.EDI, out right)) { SetError("SCASD memory read failed."); return false; }
                        left = Registers.EAX;
                    }
                    uint diff = unchecked(left - right);
                    if (width == 1) SetSubFlags8((byte)left, (byte)right, (byte)diff);
                    else if (width == 2) SetSubFlags16((ushort)left, (ushort)right, (ushort)diff);
                    else SetSubFlags(left, right, diff);
                    Registers.EDI = unchecked((uint)((long)Registers.EDI + direction));
                    if (repeatPrefix == 0xF3 && !GetZeroFlag()) continueRepeat = false;
                    if (repeatPrefix == 0xF2 && GetZeroFlag()) continueRepeat = false;
                }

                if (repeated) Registers.ECX--;
                if (!repeated || !continueRepeat || Registers.ECX == 0) break;
            }
            return !_stopped;
        }

        private bool ReadRm16(ModRm m, out ushort value)
        {
            value = 0;
            if (!m.IsMemory)
            {
                value = (ushort)ReadRegister(m.Rm);
                return true;
            }
            uint address;
            byte lo, hi;
            if (!TryResolveSegmentAddress(m.Address, out address) || address > uint.MaxValue - 1u ||
                !_memory.Read8(address, out lo) || !_memory.Read8(address + 1u, out hi)) return false;
            value = (ushort)(lo | (hi << 8));
            return true;
        }

        private void ExecuteCpuid()
        {
            uint leaf = Registers.EAX;
            if (leaf == 0)
            {
                Registers.EAX = 1u;
                Registers.EBX = 0x756E6547u; // "Genu"
                Registers.EDX = 0x49656E69u; // "ineI"
                Registers.ECX = 0x6C65746Eu; // "ntel"
                return;
            }
            if (leaf == 1)
            {
                Registers.EAX = VirtualPcProfile.CpuSignature;
                Registers.EBX = (VirtualPcProfile.ProcessorCount & 0xFFu) << 16;
                Registers.ECX = VirtualPcProfile.CpuidLeaf1Ecx;
                Registers.EDX = VirtualPcProfile.CpuidLeaf1Edx;
                return;
            }
            if (leaf == 0x80000000u)
            {
                Registers.EAX = 0x80000004u;
                Registers.EBX = 0; Registers.ECX = 0; Registers.EDX = 0;
                return;
            }
            if (leaf >= 0x80000002u && leaf <= 0x80000004u)
            {
                byte[] brand = Encoding.ASCII.GetBytes((VirtualPcProfile.CpuBrand + new string(' ', 48)).Substring(0, 48));
                int offset = (int)(leaf - 0x80000002u) * 16;
                Registers.EAX = PackCpuidDword(brand, offset);
                Registers.EBX = PackCpuidDword(brand, offset + 4);
                Registers.ECX = PackCpuidDword(brand, offset + 8);
                Registers.EDX = PackCpuidDword(brand, offset + 12);
                return;
            }
            Registers.EAX = 0; Registers.EBX = 0; Registers.ECX = 0; Registers.EDX = 0;
        }

        private static uint PackCpuidDword(byte[] data, int offset)
        {
            return (uint)(data[offset] | (data[offset + 1] << 8) |
                (data[offset + 2] << 16) | (data[offset + 3] << 24));
        }

        private bool EvaluateCondition(int condition)
        {
            bool cf = (Registers.EFLAGS & FlagCarry) != 0;
            bool pf = (Registers.EFLAGS & FlagParity) != 0;
            bool zf = GetZeroFlag();
            bool sf = GetSignFlag();
            bool of = GetOverflowFlag();
            switch (condition & 15)
            {
                case 0: return of;
                case 1: return !of;
                case 2: return cf;
                case 3: return !cf;
                case 4: return zf;
                case 5: return !zf;
                case 6: return cf || zf;
                case 7: return !cf && !zf;
                case 8: return sf;
                case 9: return !sf;
                case 10: return pf;
                case 11: return !pf;
                case 12: return sf != of;
                case 13: return sf == of;
                case 14: return zf || sf != of;
                default: return !zf && sf == of;
            }
        }

        private void SetSubFlags8(byte left, byte right, byte result)
        {
            SetFlag(FlagCarry, left < right);
            SetFlag(FlagOverflow, (((left ^ right) & (left ^ result) & 0x80) != 0));
            SetSignZeroParityFlags(result, 8);
        }

        private void SetIncDecFlags8(byte result, bool increment)
        {
            SetFlag(FlagZero, result == 0);
            SetFlag(FlagSign, (result & 0x80) != 0);
            SetFlag(FlagParity, HasEvenParity(result));
            SetFlag(FlagOverflow, increment ? result == 0x80 : result == 0x7F);
        }

        private void Push32(uint value)
        {
            Registers.ESP = unchecked(Registers.ESP - 4u);
            if (!_memory.Write32(Registers.ESP, value)) SetError("Stack write failed during PUSH.");
        }

        private bool Pop32(out uint value)
        {
            value = 0;
            if (!_memory.Read32(Registers.ESP, out value)) { SetError("Stack read failed during POP."); return false; }
            Registers.ESP = unchecked(Registers.ESP + 4u);
            return true;
        }

        private bool ExecuteShiftOrRotate(ModRm m, int operandBits, uint rawCount)
        {
            uint count = rawCount & 0x1Fu;
            if (count == 0) return true;

            uint mask = operandBits == 8 ? 0xFFu : (operandBits == 16 ? 0xFFFFu : 0xFFFFFFFFu);
            uint signBit = operandBits == 8 ? 0x80u : (operandBits == 16 ? 0x8000u : 0x80000000u);
            uint value;
            if (operandBits == 8) value = ReadRm8(m);
            else if (operandBits == 16) value = ReadRm16Value(m);
            else value = ReadRm32(m);
            if (_stopped) return false;
            value &= mask;

            int operation = m.Reg;
            uint effectiveCount = count;
            if (operation == 0 || operation == 1) effectiveCount %= (uint)operandBits;
            else if (operation == 2 || operation == 3) effectiveCount %= (uint)(operandBits + 1);
            if (effectiveCount == 0) return true;

            uint result = value;
            bool carry = (Registers.EFLAGS & FlagCarry) != 0;
            bool isRotate = operation >= 0 && operation <= 3;

            switch (operation)
            {
                case 0:
                {
                    int n = (int)effectiveCount;
                    result = ((value << n) | (value >> (operandBits - n))) & mask;
                    carry = (result & 1u) != 0;
                    break;
                }
                case 1:
                {
                    int n = (int)effectiveCount;
                    result = ((value >> n) | (value << (operandBits - n))) & mask;
                    carry = (result & signBit) != 0;
                    break;
                }
                case 2:
                {
                    for (uint i = 0; i < effectiveCount; i++)
                    {
                        bool nextCarry = (result & signBit) != 0;
                        result = ((result << 1) & mask) | (carry ? 1u : 0u);
                        carry = nextCarry;
                    }
                    break;
                }
                case 3:
                {
                    for (uint i = 0; i < effectiveCount; i++)
                    {
                        bool nextCarry = (result & 1u) != 0;
                        result = (result >> 1) | (carry ? signBit : 0u);
                        carry = nextCarry;
                    }
                    break;
                }
                case 4:
                case 6:
                {
                    if (effectiveCount <= (uint)operandBits)
                    {
                        carry = ((value >> (operandBits - (int)effectiveCount)) & 1u) != 0;
                        result = (value << (int)effectiveCount) & mask;
                    }
                    else { carry = false; result = 0; }
                    break;
                }
                case 5:
                {
                    if (effectiveCount <= (uint)operandBits)
                        carry = ((value >> ((int)effectiveCount - 1)) & 1u) != 0;
                    else carry = false;
                    result = effectiveCount >= (uint)operandBits ? 0u : value >> (int)effectiveCount;
                    break;
                }
                case 7:
                {
                    long signedValue = operandBits == 8 ? (long)(sbyte)(byte)value :
                        (operandBits == 16 ? (long)(short)(ushort)value : (long)(int)value);
                    if (effectiveCount <= (uint)operandBits)
                        carry = ((value >> ((int)effectiveCount - 1)) & 1u) != 0;
                    else carry = false;
                    if (effectiveCount >= (uint)operandBits)
                        result = signedValue < 0 ? mask : 0u;
                    else result = unchecked((uint)(signedValue >> (int)effectiveCount)) & mask;
                    break;
                }
                default:
                    SetError("Unsupported shift/rotate opcode group /" + operation.ToString(CultureInfo.InvariantCulture));
                    return false;
            }

            if (isRotate)
            {
                SetFlag(FlagCarry, carry);
                if (effectiveCount == 1)
                {
                    bool overflow = (operation == 0 || operation == 2)
                        ? (((result & signBit) != 0) ^ carry)
                        : (((result & signBit) != 0) ^ ((result & (signBit >> 1)) != 0));
                    SetFlag(FlagOverflow, overflow);
                }
            }
            else
            {
                SetFlag(FlagCarry, carry);
                if (effectiveCount == 1)
                {
                    bool overflow = operation == 4 || operation == 6
                        ? (((result & signBit) != 0) ^ carry)
                        : operation == 5 ? ((value & signBit) != 0) : false;
                    SetFlag(FlagOverflow, overflow);
                }
                SetSignZeroParityFlags(result, operandBits);
            }

            if (operandBits == 8) WriteRm8(m, (byte)result);
            else if (operandBits == 16) WriteRm16(m, (ushort)result);
            else WriteRm32(m, result);
            return !_stopped;
        }

        private void SetSignZeroParityFlags(uint result, int operandBits)
        {
            uint mask = operandBits == 8 ? 0xFFu : (operandBits == 16 ? 0xFFFFu : 0xFFFFFFFFu);
            uint signBit = operandBits == 8 ? 0x80u : (operandBits == 16 ? 0x8000u : 0x80000000u);
            result &= mask;
            SetFlag(FlagZero, result == 0);
            SetFlag(FlagSign, (result & signBit) != 0);
            SetFlag(FlagParity, HasEvenParity((byte)result));
        }

        private static bool HasEvenParity(byte value)
        {
            int ones = 0;
            for (int bit = 0; bit < 8; bit++)
                if ((value & (1 << bit)) != 0) ones++;
            return (ones & 1) == 0;
        }

        private bool ReturnFromCall(uint stackCleanup)
        {
            uint espBefore = Registers.ESP;
            uint returnAddress;
            if (!_memory.Read32(espBefore, out returnAddress))
            {
                SetError("Failed to read return address from stack.");
                return false;
            }

            if (returnAddress == 0)
            {
                LogDiagnostic("[RET-FAULT] return=0x00000000 esp=0x" + espBefore.ToString("X8", CultureInfo.InvariantCulture)
                    + " cleanup=" + stackCleanup.ToString(CultureInfo.InvariantCulture));
                LogStackWindow(espBefore, 8);
                LogDiagnostic("[RET-FAULT] lastHLE=" + (_lastHleApiName ?? "<none>"));
                LogDiagnostic("[RET-FAULT] lastHLE.return=0x" + _lastHleReturnAddress.ToString("X8", CultureInfo.InvariantCulture)
                    + " args=" + _lastHleArgumentBytes.ToString(CultureInfo.InvariantCulture)
                    + " stdcall=" + (_lastHleStdcall ? "1" : "0")
                    + " espArgs=0x" + _lastHleEspBeforeArgs.ToString("X8", CultureInfo.InvariantCulture));
                SetError("RET encountered a null return address; stack state was logged.");
                return false;
            }

            Registers.ESP = unchecked(Registers.ESP + 4u + stackCleanup);
            Registers.EIP = returnAddress;
            return true;
        }

        private void LogStackWindow(uint esp, int words)
        {
            if (_log == null) return;
            for (int i = 0; i < words; i++)
            {
                uint address = unchecked(esp + (uint)(i * 4));
                uint value;
                if (_memory.Read32(address, out value))
                    _log("[STACK] [0x" + address.ToString("X8", CultureInfo.InvariantCulture) + "] = 0x" + value.ToString("X8", CultureInfo.InvariantCulture));
                else
                    _log("[STACK] [0x" + address.ToString("X8", CultureInfo.InvariantCulture) + "] = <unmapped>");
            }
        }

        private bool ConditionalJump8(bool take)
        {
            int relative = (sbyte)Fetch8();
            if (_stopped) return false;
            if (take) Registers.EIP = unchecked((uint)((long)Registers.EIP + relative));
            return true;
        }

        private bool IsThunkAddress(uint address, out int index)
        {
            index = -1;
            if (address < ThunkBase) return false;
            uint delta = address - ThunkBase;
            if ((delta & 3u) != 0) return false;
            uint value = delta / 4u;
            if (value >= _thunks.Count) return false;
            index = (int)value;
            return true;
        }

        private bool InvokeThunk(int index)
        {
            X86Thunk thunk = _thunks[index];
            uint returnAddress;
            if (!_memory.Read32(Registers.ESP, out returnAddress))
            {
                SetError("Failed to read return address for HLE thunk.");
                return false;
            }
            Registers.ESP = unchecked(Registers.ESP + 4u);

            int argumentCount = checked((int)(thunk.ArgumentBytes / 4u));
            uint[] arguments = new uint[argumentCount];
            for (int i = 0; i < argumentCount; i++)
            {
                if (!_memory.Read32(Registers.ESP + (uint)(i * 4), out arguments[i]))
                {
                    SetError("Failed to read Win32 API arguments from stack.");
                    return false;
                }
            }

            string apiName = (thunk.DllName ?? "?") + "!" + (thunk.FuncName ?? "?");
            _lastHleApiName = apiName;
            _lastHleReturnAddress = returnAddress;
            _lastHleEspBeforeArgs = Registers.ESP;
            _lastHleArgumentBytes = thunk.ArgumentBytes;
            _lastHleStdcall = thunk.IsStdcall;
            if (thunk.Api == HleApiId.Unknown)
            {
                if (_safeUnknownApiMode && thunk.HasCompatibilityFallback)
                {
                    uint safeResult = thunk.CompatibilityReturnValue;
                    if (_log != null) _log("[COMPAT API] " + apiName + " -> 0x" + safeResult.ToString("X8", CultureInfo.InvariantCulture));
                    if (thunk.IsStdcall) Registers.ESP = unchecked(Registers.ESP + thunk.ArgumentBytes);
                    Registers.EAX = safeResult;
                    Registers.EIP = returnAddress;
                    return true;
                }
                if (_log != null) _log("[UNKNOWN API] " + apiName + " -> STOP");
                SetError("Unsupported imported Win32 API: " + apiName);
                return false;
            }

            uint result = HleDispatcher.Invoke(thunk.Api, this, _gdi, arguments,
                _showMessageBox, _onExit);

            if (_log != null && !IsQuietApi(thunk.Api))
            {
                if (thunk.Api == HleApiId.ExitProcess)
                    _log("[API] " + apiName + " -> 0x" + result.ToString("X8", CultureInfo.InvariantCulture));
                else if (_stopped)
                    _log("[API] " + apiName + " -> interrupted");
                else
                    _log("[API] " + apiName + " -> 0x" + result.ToString("X8", CultureInfo.InvariantCulture));
            }

            if (thunk.Api == HleApiId.ExitProcess) _stopped = true;
            if (_stopped) return false;

            if (_pendingCallback != null)
            {
                PendingCallback callback = _pendingCallback;
                _pendingCallback = null;
                _apiContinuation = new ApiContinuation
                {
                    ReturnAddress = returnAddress,
                    StackBeforeArguments = Registers.ESP,
                    ArgumentBytes = thunk.ArgumentBytes,
                    IsStdcall = thunk.IsStdcall,
                    ApiResult = result,
                    PreserveCallbackResult = callback.ReturnValueExpected
                };
                for (int i = callback.Arguments.Length - 1; i >= 0; i--)
                    Push32(callback.Arguments[i]);
                Push32(GuestCallbackReturn);
                if (_stopped) return false;
                Registers.EIP = callback.Procedure;
                LogDiagnostic("[CALLBACK] WndProc 0x" + callback.Procedure.ToString("X8", CultureInfo.InvariantCulture));
                return true;
            }

            if (thunk.IsStdcall) Registers.ESP = unchecked(Registers.ESP + thunk.ArgumentBytes);
            if (_log != null && !IsQuietApi(thunk.Api))
            {
                _log("[STACK] " + apiName + " return=0x" + returnAddress.ToString("X8", CultureInfo.InvariantCulture)
                    + " espArgs=0x" + _lastHleEspBeforeArgs.ToString("X8", CultureInfo.InvariantCulture)
                    + " cleanup=" + thunk.ArgumentBytes.ToString(CultureInfo.InvariantCulture)
                    + " stdcall=" + (thunk.IsStdcall ? "1" : "0"));
            }
            Registers.EAX = result;
            Registers.EIP = returnAddress;
            return true;
        }

        private bool CompleteGuestCallback()
        {
            ApiContinuation continuation = _apiContinuation;
            if (continuation == null) return false;
            // WndProc is CALLBACK/stdcall. Restore the API caller's stack even if
            // a malformed guest callback used an unexpected RET form.
            uint callbackResult = Registers.EAX;
            Registers.ESP = continuation.StackBeforeArguments;
            if (continuation.IsStdcall)
                Registers.ESP = unchecked(Registers.ESP + continuation.ArgumentBytes);
            Registers.EIP = continuation.ReturnAddress;
            Registers.EAX = continuation.PreserveCallbackResult ? callbackResult : continuation.ApiResult;
            _apiContinuation = null;
            LogDiagnostic("[CALLBACK] WndProc returned");
            return true;
        }

        public string GetTraceText()
        {
            int total = TraceVersion;
            int count = Math.Min(total, 50);
            int first = total - count;
            var builder = new StringBuilder(count * 42);
            for (int sequence = first; sequence < total; sequence++)
            {
                int slot = sequence % 50;
                uint address = _traceAddresses[slot];
                byte opcode = _traceOpcodes[slot];
                byte segmentPrefix = _traceSegmentPrefixes[slot];
                byte detail = _traceDetails[slot];
                bool hasDetail = _traceHasDetails[slot];
                builder.Append("EIP=");
                builder.Append(address.ToString("X8", CultureInfo.InvariantCulture));
                builder.Append("  ");
                if (segmentPrefix != 0)
                    builder.Append(GetSegmentPrefixName(segmentPrefix)).Append(' ');
                builder.Append(GetOpcodeName(opcode, detail, hasDetail));
                builder.Append(" (0x");
                builder.Append(opcode.ToString("X2", CultureInfo.InvariantCulture));
                if (hasDetail)
                {
                    builder.Append(" ");
                    builder.Append(detail.ToString("X2", CultureInfo.InvariantCulture));
                }
                builder.AppendLine(")");
            }
            return builder.ToString();
        }

        private void RecordTrace(uint address, byte opcode, byte segmentPrefix)
        {
            int slot = _traceWriteIndex;
            byte detail = 0;
            bool hasDetail = IsModRmOpcode(opcode) && _memory.Read8(Registers.EIP, out detail);
            _traceAddresses[slot] = address;
            _traceOpcodes[slot] = opcode;
            _traceSegmentPrefixes[slot] = segmentPrefix;
            _traceDetails[slot] = detail;
            _traceHasDetails[slot] = hasDetail;
            _traceWriteIndex = (slot + 1) % 50;
            _traceTotal++;
        }

        private static string GetSegmentPrefixName(byte prefix)
        {
            switch (prefix)
            {
                case 0x26: return "ES:";
                case 0x2E: return "CS:";
                case 0x36: return "SS:";
                case 0x3E: return "DS:";
                case 0x64: return "FS:";
                case 0x65: return "GS:";
                default: return "SEG:";
            }
        }

        private static bool IsModRmOpcode(byte opcode)
        {
            return opcode == 0x89 || opcode == 0x8B || opcode == 0x8D ||
                opcode == 0x88 || opcode == 0x8A || opcode == 0x86 || opcode == 0x87 || opcode == 0xC7 ||
                opcode == 0xFF || opcode == 0x80 || opcode == 0x81 || opcode == 0x83 ||
                opcode == 0x00 || opcode == 0x02 || opcode == 0x08 || opcode == 0x09 || opcode == 0x0A || opcode == 0x0B ||
                opcode == 0x10 || opcode == 0x11 || opcode == 0x12 || opcode == 0x13 ||
                opcode == 0x18 || opcode == 0x19 || opcode == 0x1A || opcode == 0x1B ||
                opcode == 0x20 || opcode == 0x21 || opcode == 0x22 || opcode == 0x23 ||
                opcode == 0x28 || opcode == 0x2A || opcode == 0x29 || opcode == 0x2B ||
                opcode == 0x30 || opcode == 0x31 || opcode == 0x32 || opcode == 0x33 ||
                opcode == 0x38 || opcode == 0x3A || opcode == 0x39 || opcode == 0x3B ||
                opcode == 0xC0 || opcode == 0xC1 || opcode == 0xD0 || opcode == 0xD1 ||
                opcode == 0xD2 || opcode == 0xD3;
        }

        private static string GetRegisterName(int index)
        {
            switch (index & 7)
            {
                case 0: return "EAX";
                case 1: return "ECX";
                case 2: return "EDX";
                case 3: return "EBX";
                case 4: return "ESP";
                case 5: return "EBP";
                case 6: return "ESI";
                default: return "EDI";
            }
        }

        private static string GetOpcodeName(byte opcode, byte detail, bool hasDetail)
        {
            if (opcode >= 0x70 && opcode <= 0x7F) return "Jcc rel8 (cc=" + (opcode & 0x0F).ToString("X1") + ")";
            if (opcode >= 0x50 && opcode <= 0x57) return "PUSH " + GetRegisterName(opcode & 7);
            if (opcode >= 0x58 && opcode <= 0x5F) return "POP " + GetRegisterName(opcode & 7);
            if (opcode >= 0xB8 && opcode <= 0xBF) return "MOV " + GetRegisterName(opcode & 7) + ", imm32";
            if (opcode >= 0x40 && opcode <= 0x47) return "INC " + GetRegisterName(opcode & 7);
            if (opcode >= 0x48 && opcode <= 0x4F) return "DEC " + GetRegisterName(opcode & 7);
            if (hasDetail)
            {
                int mod = (detail >> 6) & 3;
                int reg = (detail >> 3) & 7;
                int rm = detail & 7;
                if (mod == 3 && opcode == 0x89) return "MOV " + GetRegisterName(rm) + ", " + GetRegisterName(reg);
                if (mod == 3 && opcode == 0x8B) return "MOV " + GetRegisterName(reg) + ", " + GetRegisterName(rm);
                if (mod == 3 && opcode == 0x8D) return "LEA " + GetRegisterName(reg) + ", [" + GetRegisterName(rm) + "]";
                if (opcode == 0xFF && reg == 2) return "CALL " + (mod == 3 ? GetRegisterName(rm) : "dword ptr [mem]");
                if (opcode == 0xFF && reg == 4) return "JMP " + (mod == 3 ? GetRegisterName(rm) : "dword ptr [mem]");
                if ((opcode == 0x81 || opcode == 0x83) && reg == 0) return "ADD r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 1) return "OR r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 2) return "ADC r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 3) return "SBB r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 4) return "AND r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 5) return "SUB r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 6) return "XOR r/m32, imm";
                if ((opcode == 0x81 || opcode == 0x83) && reg == 7) return "CMP r/m32, imm";
                if (opcode == 0xC0 || opcode == 0xC1 || opcode == 0xD0 || opcode == 0xD1 || opcode == 0xD2 || opcode == 0xD3)
                {
                    string width = (opcode & 1) != 0 ? "32" : "8";
                    string countSource = opcode == 0xC0 || opcode == 0xC1 ? "imm8" :
                        (opcode == 0xD0 || opcode == 0xD1 ? "1" : "CL");
                    string operation = reg == 0 ? "ROL" : reg == 1 ? "ROR" :
                        reg == 2 ? "RCL" : reg == 3 ? "RCR" :
                        reg == 4 ? "SHL" : reg == 5 ? "SHR" : reg == 6 ? "SAL" : "SAR";
                    return operation + " r/m" + width + ", " + countSource;
                }
            }
            switch (opcode)
            {
                case 0x00: return "ADD r/m8, r8";
                case 0x02: return "ADD r8, r/m8";
                case 0x08: return "OR r/m8, r8";
                case 0x0A: return "OR r8, r/m8";
                case 0x0C: return "OR AL, imm8";
                case 0x0B: return "OR r32, r/m32";
                case 0x0D: return "OR EAX, imm32";
                case 0x10: return "ADC r/m8, r8";
                case 0x12: return "ADC r8, r/m8";
                case 0x14: return "ADC AL, imm8";
                case 0x15: return "ADC EAX, imm32";
                case 0x18: return "SBB r/m8, r8";
                case 0x1A: return "SBB r8, r/m8";
                case 0x1C: return "SBB AL, imm8";
                case 0x1D: return "SBB EAX, imm32";
                case 0x20: return "AND r/m8, r8";
                case 0x22: return "AND r8, r/m8";
                case 0x24: return "AND AL, imm8";
                case 0x23: return "AND r32, r/m32";
                case 0x25: return "AND EAX, imm32";
                case 0x28: return "SUB r/m8, r8";
                case 0x2A: return "SUB r8, r/m8";
                case 0x30: return "XOR r/m8, r8";
                case 0x32: return "XOR r8, r/m8";
                case 0x33: return "XOR r32, r/m32";
                case 0x34: return "XOR AL, imm8";
                case 0x35: return "XOR EAX, imm32";
                case 0x38: return "CMP r/m8, r8";
                case 0x3A: return "CMP r8, r/m8";
                case 0x86: return "XCHG r/m8, r8";
                case 0x87: return "XCHG r/m32, r32";
                case 0x98: return "CWDE";
                case 0xA0: return "MOV AL, [moffs32]";
                case 0xA2: return "MOV [moffs32], AL";
                case 0xA8: return "TEST AL, imm8";
                case 0xE0: return "LOOPNE rel8";
                case 0xE1: return "LOOPE rel8";
                case 0xE2: return "LOOP rel8";
                case 0xE3: return "JECXZ rel8";
                case 0xF5: return "CMC";
                case 0xF8: return "CLC";
                case 0xF9: return "STC";
                case 0xFC: return "CLD";
                case 0xFD: return "STD";
                case 0x90: return "NOP";
                case 0xCC: return "INT3";
                case 0x68: return "PUSH imm32";
                case 0x6A: return "PUSH imm8";
                case 0x89: return "MOV r/m32, r32";
                case 0x8B: return "MOV r32, r/m32";
                case 0x8D: return "LEA r32, m";
                case 0x8A: return "MOV r8, r/m8";
                case 0x88: return "MOV r/m8, r8";
                case 0xC7: return "MOV r/m32, imm32";
                case 0xC6: return "MOV r/m8, imm8";
                case 0x80: return "GROUP 80 (BYTE ALU IMM8)";
                case 0x99: return "CDQ";
                case 0x9C: return "PUSHFD";
                case 0x9D: return "POPFD";
                case 0x9E: return "SAHF";
                case 0x9F: return "LAHF";
                case 0x04: return "ADD AL, imm8";
                case 0x2C: return "SUB AL, imm8";
                case 0x3C: return "CMP AL, imm8";
                case 0xA1: return "MOV EAX, [moffs32]";
                case 0xA3: return "MOV [moffs32], EAX";
                case 0xFF: return "GROUP FF (INC/DEC/CALL/JMP/PUSH)";
                case 0x81: return "GROUP 81 (ALU imm32)";
                case 0x83: return "GROUP 83 (ALU imm8)";
                case 0x01: return "ADD r/m32, r32";
                case 0x03: return "ADD r32, r/m32";
                case 0x29: return "SUB r/m32, r32";
                case 0x2B: return "SUB r32, r/m32";
                case 0x39: return "CMP r/m32, r32";
                case 0x3B: return "CMP r32, r/m32";
                case 0x85: return "TEST r/m32, r32";
                case 0x21: return "AND r/m32, r32";
                case 0x09: return "OR r/m32, r32";
                case 0x31: return "XOR r/m32, r32";
                case 0xE8: return "CALL rel32";
                case 0xE9: return "JMP rel32";
                case 0xEB: return "JMP rel8";
                case 0xC3: return "RET";
                case 0xC9: return "LEAVE";
                case 0x74: return "JE rel8";
                case 0x75: return "JNE rel8";
                case 0x7C: return "JL rel8";
                case 0x7D: return "JGE rel8";
                case 0x7E: return "JLE rel8";
                case 0x7F: return "JG rel8";
                case 0xC0: return "GROUP C0 (BYTE SHIFT/ROTATE)";
                case 0xC1: return "GROUP C1 (SHIFT/ROTATE)";
                case 0xD0: return "GROUP D0 (BYTE SHIFT/ROTATE BY 1)";
                case 0xD1: return "GROUP D1 (SHIFT/ROTATE BY 1)";
                case 0xD2: return "GROUP D2 (BYTE SHIFT/ROTATE BY CL)";
                case 0xD3: return "GROUP D3 (SHIFT/ROTATE BY CL)";
                case 0x0F: return "0F EXTENDED OPCODE";
                case 0x84: return "TEST r/m8, r8";
                case 0x69: return "IMUL r32, r/m32, imm32";
                case 0x6B: return "IMUL r32, r/m32, imm8";
                case 0xF6: return "GROUP F6 (BYTE TEST/NOT/NEG/MUL/DIV)";
                case 0xF7: return "GROUP F7 (TEST/NOT/NEG/MUL/DIV)";
                case 0xFE: return "GROUP FE (INC/DEC r/m8)";
                case 0xA4: return "MOVSB";
                case 0xA5: return "MOVSD";
                case 0xAA: return "STOSB";
                case 0xAB: return "STOSD";
                case 0xA6: return "CMPSB";
                case 0xA7: return "CMPSD";
                case 0xAE: return "SCASB";
                case 0xAF: return "SCASD";
                default: return "UNKNOWN";
            }
        }

        private byte Fetch8()
        {
            byte value;
            if (!_memory.Read8(Registers.EIP, out value))
            {
                SetError("Instruction fetch out of mapped memory at EIP=0x" +
                    Registers.EIP.ToString("X8", CultureInfo.InvariantCulture));
                return 0;
            }
            Registers.EIP = unchecked(Registers.EIP + 1u);
            return value;
        }

        private ushort Fetch16()
        {
            byte low = Fetch8();
            byte high = Fetch8();
            return (ushort)(low | (high << 8));
        }

        private uint Fetch32()
        {
            byte b0 = Fetch8();
            byte b1 = Fetch8();
            byte b2 = Fetch8();
            byte b3 = Fetch8();
            return (uint)(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24));
        }

        private ModRm DecodeModRm(byte encoded)
        {
            var m = new ModRm();
            m.Mod = (encoded >> 6) & 3;
            m.Reg = (encoded >> 3) & 7;
            m.Rm = encoded & 7;
            m.IsMemory = m.Mod != 3;
            if (!m.IsMemory) return m;

            uint baseAddress = 0;
            if (m.Rm == 4)
            {
                byte sib = Fetch8();
                int scale = 1 << ((sib >> 6) & 3);
                int index = (sib >> 3) & 7;
                int baseRegister = sib & 7;
                if (baseRegister == 5 && m.Mod == 0)
                    baseAddress = Fetch32();
                else
                    baseAddress = ReadRegister(baseRegister);

                if (index != 4)
                    baseAddress = unchecked(baseAddress + ReadRegister(index) * (uint)scale);
            }
            else if (m.Rm == 5 && m.Mod == 0)
                baseAddress = Fetch32();
            else
                baseAddress = ReadRegister(m.Rm);

            int displacement = 0;
            if (m.Mod == 1) displacement = (sbyte)Fetch8();
            else if (m.Mod == 2) displacement = unchecked((int)Fetch32());
            m.Address = unchecked(baseAddress + (uint)displacement);
            return m;
        }

        private uint ReadRegister(int index)
        {
            switch (index)
            {
                case 0: return Registers.EAX;
                case 1: return Registers.ECX;
                case 2: return Registers.EDX;
                case 3: return Registers.EBX;
                case 4: return Registers.ESP;
                case 5: return Registers.EBP;
                case 6: return Registers.ESI;
                case 7: return Registers.EDI;
                default: return 0;
            }
        }

        private void WriteRegister(int index, uint value)
        {
            switch (index)
            {
                case 0: Registers.EAX = value; break;
                case 1: Registers.ECX = value; break;
                case 2: Registers.EDX = value; break;
                case 3: Registers.EBX = value; break;
                case 4: Registers.ESP = value; break;
                case 5: Registers.EBP = value; break;
                case 6: Registers.ESI = value; break;
                case 7: Registers.EDI = value; break;
            }
        }

        private byte ReadRegister8(int index)
        {
            int register = index & 3;
            uint value = ReadRegister(register);
            return (byte)(index < 4 ? value & 0xFFu : (value >> 8) & 0xFFu);
        }

        private void WriteRegister8(int index, byte value)
        {
            int register = index & 3;
            uint current = ReadRegister(register);
            uint result = index < 4
                ? (current & 0xFFFFFF00u) | value
                : (current & 0xFFFF00FFu) | ((uint)value << 8);
            WriteRegister(register, result);
        }

        private bool TryResolveSegmentAddress(uint offset, out uint linearAddress)
        {
            ulong address = (ulong)offset + _currentSegmentBase;
            if (address > uint.MaxValue)
            {
                linearAddress = 0;
                SetError("Segmented memory address overflow (offset=0x" +
                    offset.ToString("X8", CultureInfo.InvariantCulture) + ").");
                return false;
            }
            linearAddress = (uint)address;
            return true;
        }

        private uint ReadRm32(ModRm m)
        {
            if (!m.IsMemory) return ReadRegister(m.Rm);
            uint value = 0;
            uint address;
            if (!TryResolveSegmentAddress(m.Address, out address)) return 0;
            if (!_memory.Read32(address, out value)) SetError("Failed to read 32-bit operand at 0x" + address.ToString("X8"));
            return value;
        }

        private void WriteRm32(ModRm m, uint value)
        {
            if (!m.IsMemory) { WriteRegister(m.Rm, value); return; }
            uint address;
            if (TryResolveSegmentAddress(m.Address, out address) && !_memory.Write32(address, value))
                SetError("Failed to write 32-bit operand at 0x" + address.ToString("X8"));
        }

        private byte ReadRm8(ModRm m)
        {
            if (!m.IsMemory) return ReadRegister8(m.Rm);
            byte value = 0;
            uint address;
            if (!TryResolveSegmentAddress(m.Address, out address)) return 0;
            if (!_memory.Read8(address, out value)) SetError("Failed to read 8-bit operand at 0x" + address.ToString("X8"));
            return value;
        }

        private void WriteRm8(ModRm m, byte value)
        {
            if (!m.IsMemory) { WriteRegister8(m.Rm, value); return; }
            uint address;
            if (TryResolveSegmentAddress(m.Address, out address) && !_memory.Write8(address, value))
                SetError("Failed to write 8-bit operand at 0x" + address.ToString("X8"));
        }

        private bool GetZeroFlag() { return (Registers.EFLAGS & FlagZero) != 0; }
        private bool GetSignFlag() { return (Registers.EFLAGS & FlagSign) != 0; }
        private bool GetOverflowFlag() { return (Registers.EFLAGS & FlagOverflow) != 0; }

        private void SetFlag(uint flag, bool value)
        {
            if (value) Registers.EFLAGS |= flag;
            else Registers.EFLAGS &= ~flag;
        }

        private void SetAdcFlags8(byte left, byte right, byte result, bool carryIn)
        {
            int sum = left + right + (carryIn ? 1 : 0);
            int signedSum = (sbyte)left + (sbyte)right + (carryIn ? 1 : 0);
            SetFlag(FlagCarry, sum > 0xFF);
            SetFlag(FlagOverflow, signedSum < sbyte.MinValue || signedSum > sbyte.MaxValue);
            SetSignZeroParityFlags(result, 8);
        }

        private void SetSbbFlags8(byte left, byte right, byte result, bool borrowIn)
        {
            int subtrahend = right + (borrowIn ? 1 : 0);
            int signedDifference = (sbyte)left - (sbyte)right - (borrowIn ? 1 : 0);
            SetFlag(FlagCarry, left < subtrahend);
            SetFlag(FlagOverflow, signedDifference < sbyte.MinValue || signedDifference > sbyte.MaxValue);
            SetSignZeroParityFlags(result, 8);
        }

        private void SetAdcFlags(uint left, uint right, uint result, bool carryIn)
        {
            ulong sum = (ulong)left + right + (carryIn ? 1UL : 0UL);
            long signedSum = (long)unchecked((int)left) + unchecked((int)right) + (carryIn ? 1L : 0L);
            SetFlag(FlagCarry, sum > uint.MaxValue);
            SetFlag(FlagOverflow, signedSum < int.MinValue || signedSum > int.MaxValue);
            SetSignZeroParityFlags(result, 32);
        }

        private void SetSbbFlags(uint left, uint right, uint result, bool borrowIn)
        {
            ulong subtrahend = (ulong)right + (borrowIn ? 1UL : 0UL);
            long signedDifference = (long)unchecked((int)left) - unchecked((int)right) - (borrowIn ? 1L : 0L);
            SetFlag(FlagCarry, (ulong)left < subtrahend);
            SetFlag(FlagOverflow, signedDifference < int.MinValue || signedDifference > int.MaxValue);
            SetSignZeroParityFlags(result, 32);
        }

        private void SetLogicFlags(uint result)
        {
            SetFlag(FlagCarry, false);
            SetFlag(FlagOverflow, false);
            SetSignZeroParityFlags(result, 32);
        }

        private void SetAddFlags8(byte left, byte right, byte result)
        {
            SetFlag(FlagCarry, (int)left + right > 0xFF);
            SetFlag(FlagZero, result == 0);
            SetFlag(FlagSign, (result & 0x80) != 0);
            SetFlag(FlagParity, HasEvenParity(result));
            SetFlag(FlagOverflow, ((~(left ^ right) & (left ^ result)) & 0x80) != 0);
        }

        private void SetLogicFlags8(byte result)
        {
            SetFlag(FlagCarry, false);
            SetFlag(FlagOverflow, false);
            SetSignZeroParityFlags(result, 8);
        }

        private void SetAddFlags(uint left, uint right, uint result)
        {
            SetFlag(FlagCarry, result < left);
            SetFlag(FlagOverflow, ((left ^ result) & (right ^ result) & 0x80000000u) != 0);
            SetFlag(FlagZero, result == 0);
            SetFlag(FlagSign, (result & 0x80000000u) != 0);
            SetFlag(FlagParity, HasEvenParity((byte)result));
        }

        private void SetSubFlags(uint left, uint right, uint result)
        {
            SetFlag(FlagCarry, left < right);
            SetFlag(FlagOverflow, ((left ^ right) & (left ^ result) & 0x80000000u) != 0);
            SetFlag(FlagZero, result == 0);
            SetFlag(FlagSign, (result & 0x80000000u) != 0);
            SetFlag(FlagParity, HasEvenParity((byte)result));
        }

        private void SetIncDecFlags(uint result, bool increment)
        {
            SetFlag(FlagZero, result == 0);
            SetFlag(FlagSign, (result & 0x80000000u) != 0);
            SetFlag(FlagParity, HasEvenParity((byte)result));
            // INC/DEC preserve CF but update OF at the signed boundary.
            SetFlag(FlagOverflow, increment
                ? result == 0x80000000u
                : result == 0x7FFFFFFFu);
        }
    }
}
