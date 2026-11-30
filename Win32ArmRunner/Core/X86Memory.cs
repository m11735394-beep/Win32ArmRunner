using System;
using System.Collections.Generic;
using System.Text;

namespace Win32ArmRunner.Core
{
    /// <summary>
    /// Sparse 32-bit guest address space. Virtual regions are reserved as ranges;
    /// actual 64-KB pages are allocated only on the first write to that page.
    /// </summary>
    public sealed class X86Memory
    {
        public const uint PageSize = 64u * 1024u;
        public const uint GuestPebAddress = 0x7FFDE000u;
        public const uint GuestTebAddress = 0x7FFDF000u;
        private const uint GuestSystemPageSize = 0x1000u;

        private sealed class MemoryRegion
        {
            public uint Base;
            public ulong EndExclusive;
            public bool Readable;
            public bool Writable;
        }

        private readonly List<MemoryRegion> _regions = new List<MemoryRegion>();
        private readonly Dictionary<uint, byte[]> _pages = new Dictionary<uint, byte[]>();
        private sealed class HeapBlock
        {
            public uint Address;
            public uint Size;
            public uint Capacity;
            public bool InUse;
        }
        private readonly Dictionary<uint, HeapBlock> _heapBlocks = new Dictionary<uint, HeapBlock>();
        private uint _heapBase;
        private uint _heapNext;
        private uint _heapLimit;
        private uint _heapUsed;

        public uint HeapUsed { get { return _heapUsed; } }
        public uint HeapLimit { get { return _heapLimit; } }
        public int CommittedPageCount { get { return _pages.Count; } }
        public ulong CommittedBytes { get { return (ulong)_pages.Count * PageSize; } }

        public bool MapRegion(uint baseAddress, uint size, bool readable, bool writable)
        {
            if (size == 0) return false;
            ulong newStart = baseAddress;
            ulong newEnd = newStart + size;
            if (newEnd > 0x100000000UL) return false;

            for (int i = 0; i < _regions.Count; i++)
            {
                MemoryRegion current = _regions[i];
                if (newStart < current.EndExclusive && (ulong)current.Base < newEnd)
                    return false;
            }

            _regions.Add(new MemoryRegion
            {
                Base = baseAddress,
                EndExclusive = newEnd,
                Readable = readable,
                Writable = writable
            });
            return true;
        }

        public bool LoadImage(uint baseAddress, byte[] image)
        {
            if (image == null || image.Length == 0)
                return false;
            if ((ulong)baseAddress + (ulong)image.Length > 0x100000000UL)
                return false;
            if (!MapRegion(baseAddress, (uint)image.Length, true, true))
                return false;

            // Reserve the whole image range, but do not commit 64-KB pages that
            // contain only zero-fill. Reads from those pages already return zero.
            int copied = 0;
            while (copied < image.Length)
            {
                uint currentAddress = baseAddress + (uint)copied;
                int pageOffset = (int)(currentAddress & 0xFFFFu);
                int chunk = Math.Min(image.Length - copied, (int)PageSize - pageOffset);
                bool hasNonZero = false;
                int end = copied + chunk;
                for (int i = copied; i < end; i++)
                {
                    if (image[i] != 0) { hasNonZero = true; break; }
                }
                if (hasNonZero && !WriteBytes(currentAddress, image, copied, chunk))
                    return false;
                copied += chunk;
            }
            return true;
        }

        public void ConfigureHeap(uint baseAddress, uint limitBytes)
        {
            _heapBase = baseAddress;
            _heapNext = baseAddress;
            _heapLimit = limitBytes;
            _heapUsed = 0;
        }

        /// <summary>
        /// Maps a minimal 32-bit guest PEB/TEB pair. This is enough for common
        /// FS:[0], FS:[0x18], FS:[0x30] reads/writes during CRT/SEH startup;
        /// it is not a complete Windows process/thread environment.
        /// </summary>
        public bool InitializeGuestTebPeb(uint stackBase, uint stackLimit, uint imageBase)
        {
            if (!MapRegion(GuestPebAddress, GuestSystemPageSize, true, true))
                return false;
            if (!MapRegion(GuestTebAddress, GuestSystemPageSize, true, true))
                return false;

            // x86 TEB / NT_TIB fields.
            if (!Write32(GuestTebAddress + 0x00u, 0xFFFFFFFFu) || // ExceptionList: end of chain
                !Write32(GuestTebAddress + 0x04u, stackBase) ||  // StackBase
                !Write32(GuestTebAddress + 0x08u, stackLimit) || // StackLimit
                !Write32(GuestTebAddress + 0x18u, GuestTebAddress) || // Self
                !Write32(GuestTebAddress + 0x30u, GuestPebAddress)) // ProcessEnvironmentBlock
                return false;

            // Minimal x86 PEB fields. Unmapped/unused PEB fields remain zero-filled.
            if (!Write8(GuestPebAddress + 0x02u, (byte)0) || // BeingDebugged = FALSE
                !Write32(GuestPebAddress + 0x08u, imageBase)) // ImageBaseAddress
                return false;

            return true;
        }

        public bool Read8(uint address, out byte value)
        {
            MemoryRegion region = FindRegion(address);
            if (region == null || !region.Readable)
            {
                value = 0;
                return false;
            }

            uint pageBase = address & 0xFFFF0000u;
            byte[] page;
            if (!_pages.TryGetValue(pageBase, out page))
            {
                value = 0; // uncommitted guest memory is zero-filled
                return true;
            }

            value = page[(int)(address & 0xFFFFu)];
            return true;
        }

        public bool Read16(uint address, out ushort value)
        {
            value = 0;
            if (address > uint.MaxValue - 1u) return false;
            byte lo, hi;
            if (!Read8(address, out lo) || !Read8(address + 1u, out hi)) return false;
            value = (ushort)(lo | (hi << 8));
            return true;
        }

        public bool Write16(uint address, ushort value)
        {
            if (address > uint.MaxValue - 1u) return false;
            return Write8(address, (byte)(value & 0xFFu)) &&
                   Write8(address + 1u, (byte)((value >> 8) & 0xFFu));
        }

        public bool Read32(uint address, out uint value)
        {
            value = 0;
            if (address > uint.MaxValue - 3u) return false;
            byte b0, b1, b2, b3;
            if (!Read8(address, out b0) ||
                !Read8(address + 1u, out b1) ||
                !Read8(address + 2u, out b2) ||
                !Read8(address + 3u, out b3))
                return false;
            value = (uint)(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24));
            return true;
        }

        public bool ReadBytes(uint address, byte[] destination, int destinationOffset, int count)
        {
            if (destination == null || destinationOffset < 0 || count < 0 ||
                destinationOffset > destination.Length || count > destination.Length - destinationOffset)
                return false;
            if (count > 0 && address > uint.MaxValue - (uint)(count - 1)) return false;

            for (int i = 0; i < count; i++)
            {
                byte value;
                if (!Read8(address + (uint)i, out value)) return false;
                destination[destinationOffset + i] = value;
            }
            return true;
        }

        public string ReadCString(uint address, int maxLength)
        {
            if (maxLength < 0) maxLength = 0;
            var bytes = new List<byte>();
            for (int i = 0; i < maxLength; i++)
            {
                if (address > uint.MaxValue - (uint)i) break;
                byte value;
                if (!Read8(address + (uint)i, out value) || value == 0) break;
                bytes.Add(value);
            }
            return GuestAnsiEncoding.GetString(bytes.ToArray());
        }

        public string ReadCString(uint address)
        {
            return ReadCString(address, 1024);
        }

        public bool Write8(uint address, byte value)
        {
            MemoryRegion region = FindRegion(address);
            if (region == null || !region.Writable) return false;

            uint pageBase = address & 0xFFFF0000u;
            byte[] page;
            if (!_pages.TryGetValue(pageBase, out page))
            {
                page = new byte[(int)PageSize];
                _pages.Add(pageBase, page);
            }
            page[(int)(address & 0xFFFFu)] = value;
            return true;
        }

        public bool Write32(uint address, uint value)
        {
            if (address > uint.MaxValue - 3u) return false;
            return Write8(address, (byte)(value & 0xFF)) &&
                   Write8(address + 1u, (byte)((value >> 8) & 0xFF)) &&
                   Write8(address + 2u, (byte)((value >> 16) & 0xFF)) &&
                   Write8(address + 3u, (byte)((value >> 24) & 0xFF));
        }

        public bool WriteBytes(uint address, byte[] source, int sourceOffset, int count)
        {
            if (source == null || sourceOffset < 0 || count < 0 ||
                sourceOffset > source.Length || count > source.Length - sourceOffset)
                return false;
            if (count > 0 && address > uint.MaxValue - (uint)(count - 1)) return false;

            int copied = 0;
            while (copied < count)
            {
                uint currentAddress = address + (uint)copied;
                MemoryRegion region = FindRegion(currentAddress);
                if (region == null || !region.Writable) return false;

                uint pageBase = currentAddress & 0xFFFF0000u;
                int pageOffset = (int)(currentAddress & 0xFFFFu);
                int pageAvailable = (int)PageSize - pageOffset;
                ulong regionAvailable = region.EndExclusive - currentAddress;
                int chunk = Math.Min(count - copied, pageAvailable);
                if ((ulong)chunk > regionAvailable) chunk = (int)regionAvailable;
                if (chunk <= 0) return false;

                byte[] page;
                if (!_pages.TryGetValue(pageBase, out page))
                {
                    page = new byte[(int)PageSize];
                    _pages.Add(pageBase, page);
                }
                Buffer.BlockCopy(source, sourceOffset + copied, page, pageOffset, chunk);
                copied += chunk;
            }
            return true;
        }

        public uint HeapAlloc(uint size)
        {
            return HeapAlloc(size, false);
        }

        public uint HeapAlloc(uint size, bool zeroMemory)
        {
            return HeapAllocAligned(size, 16u, zeroMemory);
        }

        public uint VirtualAlloc(uint size)
        {
            // Windows reserves virtual memory at 64-KB allocation granularity.
            // Back it with the same sparse guest heap, but preserve that alignment.
            return HeapAllocAligned(size, PageSize, true);
        }

        private uint HeapAllocAligned(uint size, uint alignment, bool zeroMemory)
        {
            if (_heapLimit == 0 || alignment == 0 || (alignment & (alignment - 1u)) != 0)
                return 0;
            uint requested = Math.Max(1u, size);
            ulong aligned64 = ((ulong)requested + alignment - 1UL) & ~((ulong)alignment - 1UL);
            if (aligned64 > uint.MaxValue) return 0;
            uint capacity = (uint)aligned64;

            // Reuse a freed block first. Keep virtual allocations on allocation
            // granularity boundaries and ordinary heap blocks 16-byte aligned.
            foreach (HeapBlock block in _heapBlocks.Values)
            {
                if (!block.InUse && block.Capacity >= capacity && (block.Address & (alignment - 1u)) == 0)
                {
                    block.InUse = true;
                    block.Size = requested;
                    _heapUsed = unchecked(_heapUsed + block.Capacity);
                    if (zeroMemory && !ZeroRange(block.Address, block.Capacity))
                    {
                        block.InUse = false;
                        _heapUsed -= block.Capacity;
                        return 0;
                    }
                    return block.Address;
                }
            }

            if (_heapUsed > _heapLimit || capacity > _heapLimit - _heapUsed)
                return 0;
            ulong heapEnd = (ulong)_heapBase + _heapLimit;
            ulong alignedAddress = ((ulong)_heapNext + alignment - 1UL) & ~((ulong)alignment - 1UL);
            if (alignedAddress + capacity > heapEnd || alignedAddress + capacity > uint.MaxValue)
                return 0;

            uint address = (uint)alignedAddress;
            _heapNext = checked(address + capacity);
            var allocation = new HeapBlock
            {
                Address = address,
                Size = requested,
                Capacity = capacity,
                InUse = true
            };
            _heapBlocks.Add(address, allocation);
            _heapUsed += capacity;
            if (zeroMemory && !ZeroRange(address, capacity))
            {
                allocation.InUse = false;
                _heapUsed -= capacity;
                return 0;
            }
            return address;
        }

        public uint HeapReAlloc(uint address, uint newSize, bool zeroNewMemory, bool inPlaceOnly)
        {
            if (address == 0) return HeapAlloc(newSize, zeroNewMemory);
            HeapBlock block;
            if (!_heapBlocks.TryGetValue(address, out block) || !block.InUse)
                return 0;

            uint requested = Math.Max(1u, newSize);
            ulong aligned64 = ((ulong)requested + 15UL) & ~15UL;
            if (aligned64 > uint.MaxValue) return 0;
            uint newCapacity = (uint)aligned64;

            if (newCapacity <= block.Capacity)
            {
                uint prevSize = block.Size;
                if (zeroNewMemory && requested > prevSize &&
                    !ZeroRange(address + prevSize, requested - prevSize))
                    return 0;
                block.Size = requested;
                return address;
            }

            if (inPlaceOnly) return 0;

            // Realloc may use the old block's capacity while searching for a larger
            // block. Restore it if allocation/copy fails so the caller keeps the
            // original allocation intact on failure.
            uint oldSize = block.Size;
            uint oldCapacity = block.Capacity;
            block.InUse = false;
            if (_heapUsed >= oldCapacity) _heapUsed -= oldCapacity;
            uint newAddress = HeapAlloc(requested, zeroNewMemory);
            if (newAddress == 0)
            {
                block.InUse = true;
                _heapUsed += oldCapacity;
                return 0;
            }
            uint bytesToCopy = Math.Min(oldSize, requested);
            if (!CopyRange(address, newAddress, bytesToCopy))
            {
                HeapFree(newAddress);
                block.InUse = true;
                _heapUsed += oldCapacity;
                return 0;
            }
            return newAddress;
        }

        public uint HeapSize(uint address)
        {
            HeapBlock block;
            if (!_heapBlocks.TryGetValue(address, out block) || !block.InUse)
                return 0xFFFFFFFFu; // SIZE_T(-1), matching HeapSize failure.
            return block.Size;
        }

        public bool HeapFree(uint address)
        {
            HeapBlock block;
            if (!_heapBlocks.TryGetValue(address, out block) || !block.InUse)
                return false;
            block.InUse = false;
            if (_heapUsed >= block.Capacity) _heapUsed -= block.Capacity;
            else _heapUsed = 0;
            return true;
        }

        private bool ZeroRange(uint address, uint count)
        {
            byte[] zeros = new byte[4096];
            uint offset = 0;
            while (offset < count)
            {
                int chunk = (int)Math.Min((uint)zeros.Length, count - offset);
                if (!WriteBytes(address + offset, zeros, 0, chunk)) return false;
                offset += (uint)chunk;
            }
            return true;
        }

        private bool CopyRange(uint source, uint destination, uint count)
        {
            byte[] buffer = new byte[4096];
            uint offset = 0;
            while (offset < count)
            {
                int chunk = (int)Math.Min((uint)buffer.Length, count - offset);
                if (!ReadBytes(source + offset, buffer, 0, chunk) ||
                    !WriteBytes(destination + offset, buffer, 0, chunk))
                    return false;
                offset += (uint)chunk;
            }
            return true;
        }

        private MemoryRegion FindRegion(uint address)
        {
            for (int i = 0; i < _regions.Count; i++)
            {
                MemoryRegion region = _regions[i];
                if ((ulong)address >= region.Base && (ulong)address < region.EndExclusive)
                    return region;
            }
            return null;
        }
    }
}
