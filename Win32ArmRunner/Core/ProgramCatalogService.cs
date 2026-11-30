using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Windows.Storage;

namespace Win32ArmRunner.Core
{
    public sealed class ProgramCatalogEntry
    {
        public string Name { get; set; }
        public string Url { get; set; }
        public string Sha256 { get; set; }
        public string Description { get; set; }
        public override string ToString() { return string.IsNullOrEmpty(Description) ? Name : Name + " — " + Description; }
    }

    public static class ProgramCatalogService
    {
        private const int MaxProgramBytes = 64 * 1024 * 1024;
        private static readonly HttpClient Client = new HttpClient();

        public static async Task<List<ProgramCatalogEntry>> LoadAsync(string url)
        {
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri) || uri.Scheme != "https")
                throw new InvalidOperationException("Catalog URL must use HTTPS.");
            using (var response = await Client.GetAsync(uri))
            {
                response.EnsureSuccessStatusCode();
                string json = await response.Content.ReadAsStringAsync();
                if (json.Length > 1024 * 1024)
                    throw new InvalidOperationException("Catalog JSON exceeds the 1 MB limit.");
                var array = Windows.Data.Json.JsonArray.Parse(json);
                var entries = new List<ProgramCatalogEntry>();
                foreach (var value in array)
                {
                    if (value.ValueType != Windows.Data.Json.JsonValueType.Object) continue;
                    var obj = value.GetObject();
                    string name = obj.GetNamedString("name", string.Empty);
                    name = Path.GetFileName((name ?? string.Empty).Replace('/', '\\'));
                    string fileUrl = obj.GetNamedString("url", string.Empty);
                    string sha = obj.GetNamedString("sha256", string.Empty);
                    if (string.IsNullOrWhiteSpace(name) || !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                        string.IsNullOrWhiteSpace(fileUrl) || sha.Length != 64) continue;
                    Uri fileUri;
                    if (!Uri.TryCreate(fileUrl, UriKind.Absolute, out fileUri) || fileUri.Scheme != "https") continue;
                    entries.Add(new ProgramCatalogEntry { Name = name, Url = fileUrl, Sha256 = sha.ToLowerInvariant(), Description = obj.GetNamedString("description", string.Empty) });
                }
                return entries;
            }
        }

        public static async Task<StorageFile> DownloadVerifiedAsync(ProgramCatalogEntry entry, StorageFolder destination)
        {
            if (entry == null) throw new ArgumentNullException("entry");
            Uri uri;
            if (!Uri.TryCreate(entry.Url, UriKind.Absolute, out uri) || uri.Scheme != "https")
                throw new InvalidOperationException("Program URL must use HTTPS.");
            string safeFileName = Path.GetFileName((entry.Name ?? string.Empty).Replace('/', '\\'));
            if (string.IsNullOrWhiteSpace(safeFileName) || !safeFileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Catalog entry must contain a plain .exe file name.");
            using (var response = await Client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead))
            {
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength.HasValue && response.Content.Headers.ContentLength.Value > MaxProgramBytes)
                    throw new InvalidOperationException("Catalog program exceeds the 64 MB download limit.");
                byte[] bytes;
                using (var input = await response.Content.ReadAsStreamAsync())
                using (var output = new MemoryStream())
                {
                    byte[] chunk = new byte[8192];
                    int read;
                    while ((read = await input.ReadAsync(chunk, 0, chunk.Length)) > 0)
                    {
                        if (output.Length + read > MaxProgramBytes)
                            throw new InvalidOperationException("Catalog program exceeds the 64 MB download limit.");
                        output.Write(chunk, 0, read);
                    }
                    bytes = output.ToArray();
                }
                if (bytes.Length == 0 || bytes.Length > MaxProgramBytes)
                    throw new InvalidOperationException("Downloaded program size is invalid.");
                string hash;
                using (var sha = SHA256.Create())
                {
                    byte[] digest = sha.ComputeHash(bytes);
                    hash = BitConverter.ToString(digest).Replace("-", string.Empty).ToLowerInvariant();
                }
                if (!string.Equals(hash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("SHA-256 verification failed. File was not saved.");
                StorageFile file = await destination.CreateFileAsync(safeFileName, CreationCollisionOption.GenerateUniqueName);
                await FileIO.WriteBytesAsync(file, bytes);
                return file;
            }
        }
    }
}
