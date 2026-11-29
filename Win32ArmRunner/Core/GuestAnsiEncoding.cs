using System;
using System.Collections.Generic;
using System.Text;

namespace Win32ArmRunner.Core
{
    /// <summary>
    /// Explicit Windows-1251 conversion for guest Win32 ANSI (A) APIs.
    /// This is independent from the host Windows locale and avoids relying on
    /// Encoding.GetEncoding(1251), which is not guaranteed in older UWP profiles.
    /// </summary>
    public static class GuestAnsiEncoding
    {
        private static readonly char[] HighChars = new char[]
        {
            '\u0402', '\u0403', '\u201A', '\u0453', '\u201E', '\u2026', '\u2020', '\u2021', '\u20AC', '\u2030', '\u0409', '\u2039', '\u040A', '\u040C', '\u040B', '\u040F', '\u0452', '\u2018', '\u2019', '\u201C', '\u201D', '\u2022', '\u2013', '\u2014', '\uFFFD', '\u2122', '\u0459', '\u203A', '\u045A', '\u045C', '\u045B', '\u045F', '\u00A0', '\u040E', '\u045E', '\u0408', '\u00A4', '\u0490', '\u00A6', '\u00A7', '\u0401', '\u00A9', '\u0404', '\u00AB', '\u00AC', '\u00AD', '\u00AE', '\u0407', '\u00B0', '\u00B1', '\u0406', '\u0456', '\u0491', '\u00B5', '\u00B6', '\u00B7', '\u0451', '\u2116', '\u0454', '\u00BB', '\u0458', '\u0405', '\u0455', '\u0457', '\u0410', '\u0411', '\u0412', '\u0413', '\u0414', '\u0415', '\u0416', '\u0417', '\u0418', '\u0419', '\u041A', '\u041B', '\u041C', '\u041D', '\u041E', '\u041F', '\u0420', '\u0421', '\u0422', '\u0423', '\u0424', '\u0425', '\u0426', '\u0427', '\u0428', '\u0429', '\u042A', '\u042B', '\u042C', '\u042D', '\u042E', '\u042F', '\u0430', '\u0431', '\u0432', '\u0433', '\u0434', '\u0435', '\u0436', '\u0437', '\u0438', '\u0439', '\u043A', '\u043B', '\u043C', '\u043D', '\u043E', '\u043F', '\u0440', '\u0441', '\u0442', '\u0443', '\u0444', '\u0445', '\u0446', '\u0447', '\u0448', '\u0449', '\u044A', '\u044B', '\u044C', '\u044D', '\u044E', '\u044F'
        };
        private static readonly Dictionary<char, byte> Reverse = BuildReverse();

        private static Dictionary<char, byte> BuildReverse()
        {
            var map = new Dictionary<char, byte>();
            for (int i = 0; i < HighChars.Length; i++)
            {
                char c = HighChars[i];
                if (c != '\uFFFD' && !map.ContainsKey(c))
                    map.Add(c, (byte)(0x80 + i));
            }
            return map;
        }

        public static string GetString(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return string.Empty;
            var chars = new char[bytes.Length];
            for (int i = 0; i < bytes.Length; i++)
            {
                byte value = bytes[i];
                chars[i] = value < 0x80 ? (char)value : HighChars[value - 0x80];
            }
            return new string(chars);
        }

        public static byte[] GetBytes(string text)
        {
            if (string.IsNullOrEmpty(text)) return new byte[0];
            var bytes = new byte[text.Length];
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c < 0x80) bytes[i] = (byte)c;
                else
                {
                    byte value;
                    bytes[i] = Reverse.TryGetValue(c, out value) ? value : (byte)'?';
                }
            }
            return bytes;
        }
    }
}
