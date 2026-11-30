using System;
using System.Text;

namespace Win32ArmRunner.Core
{
    /// <summary>
    /// Small software framebuffer. Pixels are BGRA32, matching WriteableBitmap.
    /// This is a deliberately limited GDI substitute, not a full GDI implementation.
    /// </summary>
    public sealed class VirtualGdi
    {
        private static readonly byte[,] Font5x7 = new byte[,]
        {
            {0,0,0,0,0,0,0}, // space
            {14,17,19,21,25,17,14}, {4,12,4,4,4,4,14},
            {14,17,1,2,4,8,31}, {31,2,4,2,1,17,14},
            {2,6,10,18,31,2,2}, {31,16,30,1,1,17,14},
            {6,8,16,30,17,17,14}, {31,1,2,4,8,8,8},
            {14,17,17,14,17,17,14}, {14,17,17,15,1,2,12},
            {14,17,17,31,17,17,17}, {30,17,17,30,17,17,30},
            {14,17,16,16,16,17,14}, {28,18,17,17,17,18,28},
            {31,16,16,30,16,16,31}, {31,16,16,30,16,16,16},
            {14,17,16,23,17,17,15}, {17,17,17,31,17,17,17},
            {14,4,4,4,4,4,14}, {7,2,2,2,2,18,12},
            {17,18,20,24,20,18,17}, {16,16,16,16,16,16,31},
            {17,27,21,21,17,17,17}, {17,25,21,19,17,17,17},
            {14,17,17,17,17,17,14}, {30,17,17,30,16,16,16},
            {14,17,17,17,21,18,13}, {30,17,17,30,20,18,17},
            {15,16,16,14,1,1,30}, {31,4,4,4,4,4,4},
            {17,17,17,17,17,17,14}, {17,17,17,17,17,10,4},
            {17,17,17,21,21,21,10}, {17,17,10,4,10,17,17},
            {17,17,10,4,4,4,4}, {31,1,2,4,8,16,31}
        };

        private readonly object _sync = new object();
        private readonly byte[] _pixels;

        public int Width { get; private set; }
        public int Height { get; private set; }
        public byte[] Pixels { get { return _pixels; } }

        public VirtualGdi(int width, int height)
        {
            if (width <= 0 || height <= 0 || (long)width * height * 4 > int.MaxValue)
                throw new ArgumentOutOfRangeException("width", "Некоректний розмір framebuffer.");
            Width = width;
            Height = height;
            _pixels = new byte[width * height * 4];
        }

        public void Clear(uint color)
        {
            lock (_sync)
            {
                byte b = (byte)(color & 0xFF);
                byte g = (byte)((color >> 8) & 0xFF);
                byte r = (byte)((color >> 16) & 0xFF);
                byte a = (byte)((color >> 24) & 0xFF);
                for (int i = 0; i < _pixels.Length; i += 4)
                {
                    _pixels[i] = b;
                    _pixels[i + 1] = g;
                    _pixels[i + 2] = r;
                    _pixels[i + 3] = a;
                }
            }
        }

        public void SetPixel(int x, int y, uint color)
        {
            if (x < 0 || y < 0 || x >= Width || y >= Height) return;
            lock (_sync)
            {
                int index = (y * Width + x) * 4;
                _pixels[index] = (byte)(color & 0xFF);
                _pixels[index + 1] = (byte)((color >> 8) & 0xFF);
                _pixels[index + 2] = (byte)((color >> 16) & 0xFF);
                _pixels[index + 3] = (byte)((color >> 24) & 0xFF);
            }
        }

        public void FillRect(int x, int y, int width, int height, uint color)
        {
            if (width <= 0 || height <= 0) return;
            int left = Math.Max(0, x);
            int top = Math.Max(0, y);
            int right = (int)Math.Min((long)Width, (long)x + width);
            int bottom = (int)Math.Min((long)Height, (long)y + height);
            if (right <= left || bottom <= top) return;

            lock (_sync)
            {
                byte b = (byte)(color & 0xFF);
                byte g = (byte)((color >> 8) & 0xFF);
                byte r = (byte)((color >> 16) & 0xFF);
                byte a = (byte)((color >> 24) & 0xFF);
                for (int row = top; row < bottom; row++)
                {
                    int index = (row * Width + left) * 4;
                    for (int col = left; col < right; col++)
                    {
                        _pixels[index++] = b;
                        _pixels[index++] = g;
                        _pixels[index++] = r;
                        _pixels[index++] = a;
                    }
                }
            }
        }

        public void TextOut(int x, int y, string text, uint color)
        {
            if (string.IsNullOrEmpty(text)) return;
            lock (_sync)
            {
                int cursorX = x;
                int cursorY = y;
                for (int i = 0; i < text.Length; i++)
                {
                    char c = text[i];
                    if (c == '\n')
                    {
                        cursorX = x;
                        cursorY += 9;
                        continue;
                    }
                    DrawChar(cursorX, cursorY, c, color);
                    cursorX += 6;
                }
            }
        }

        public void Rectangle(int x, int y, int width, int height, uint color)
        {
            if (width <= 0 || height <= 0) return;
            FillRect(x, y, width, 1, color);
            FillRect(x, y + height - 1, width, 1, color);
            FillRect(x, y, 1, height, color);
            FillRect(x + width - 1, y, 1, height, color);
        }

        public int DrawText(int x, int y, int width, string text, uint color)
        {
            if (width <= 0 || string.IsNullOrEmpty(text)) return 0;
            int maxChars = Math.Max(1, width / 6);
            int line = 0;
            string[] paragraphs = text.Replace("\r", string.Empty).Split('\n');
            for (int p = 0; p < paragraphs.Length; p++)
            {
                string paragraph = paragraphs[p];
                if (paragraph.Length == 0) { line++; continue; }
                for (int offset = 0; offset < paragraph.Length; offset += maxChars)
                {
                    TextOut(x, y + line * 9, paragraph.Substring(offset, Math.Min(maxChars, paragraph.Length - offset)), color);
                    line++;
                }
            }
            return line * 9;
        }

        public byte[] CopyPixels()
        {
            lock (_sync)
            {
                var copy = new byte[_pixels.Length];
                Buffer.BlockCopy(_pixels, 0, copy, 0, _pixels.Length);
                return copy;
            }
        }

        public bool BitBlt(int destinationX, int destinationY, int width, int height,
            int sourceX, int sourceY, uint rasterOperation)
        {
            // A single virtual screen surface is modeled. SRCCOPY is supported;
            // other raster operations are deliberately rejected rather than faked.
            const uint SRCCOPY = 0x00CC0020u;
            if (rasterOperation != SRCCOPY || width <= 0 || height <= 0) return false;
            long pixelCount = (long)width * height;
            if (pixelCount <= 0 || pixelCount > (long)Width * Height) return false;
            byte[] temporary = new byte[checked((int)(pixelCount * 4))];
            lock (_sync)
            {
                for (int row = 0; row < height; row++)
                {
                    int sy = sourceY + row;
                    for (int col = 0; col < width; col++)
                    {
                        int sx = sourceX + col;
                        if (sx < 0 || sy < 0 || sx >= Width || sy >= Height) continue;
                        int src = (sy * Width + sx) * 4;
                        int dst = (row * width + col) * 4;
                        temporary[dst] = _pixels[src];
                        temporary[dst + 1] = _pixels[src + 1];
                        temporary[dst + 2] = _pixels[src + 2];
                        temporary[dst + 3] = _pixels[src + 3];
                    }
                }
                for (int row = 0; row < height; row++)
                {
                    int dy = destinationY + row;
                    if (dy < 0 || dy >= Height) continue;
                    for (int col = 0; col < width; col++)
                    {
                        int dx = destinationX + col;
                        if (dx < 0 || dx >= Width) continue;
                        int src = (row * width + col) * 4;
                        int dst = (dy * Width + dx) * 4;
                        _pixels[dst] = temporary[src];
                        _pixels[dst + 1] = temporary[src + 1];
                        _pixels[dst + 2] = temporary[src + 2];
                        _pixels[dst + 3] = temporary[src + 3];
                    }
                }
            }
            return true;
        }

        private void DrawChar(int x, int y, char value, uint color)
        {
            char c = char.ToUpperInvariant(value);
            int index;
            if (c == ' ') index = 0;
            else if (c >= '0' && c <= '9') index = 1 + c - '0';
            else if (c >= 'A' && c <= 'Z') index = 11 + c - 'A';
            else return;

            byte b = (byte)(color & 0xFF);
            byte g = (byte)((color >> 8) & 0xFF);
            byte r = (byte)((color >> 16) & 0xFF);
            byte a = (byte)((color >> 24) & 0xFF);

            for (int row = 0; row < 7; row++)
            {
                byte bits = Font5x7[index, row];
                for (int col = 0; col < 5; col++)
                {
                    if ((bits & (1 << (4 - col))) == 0) continue;
                    int px = x + col;
                    int py = y + row;
                    if (px < 0 || py < 0 || px >= Width || py >= Height) continue;
                    int offset = (py * Width + px) * 4;
                    _pixels[offset] = b;
                    _pixels[offset + 1] = g;
                    _pixels[offset + 2] = r;
                    _pixels[offset + 3] = a;
                }
            }
        }
    }
}
