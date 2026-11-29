using System;
using System.Collections.Generic;
using System.Net.Http;
using Windows.Data.Json;

namespace Win32ArmRunner.Core
{
    public sealed class CompatibilityApiRule
    {
        public int ArgumentCount { get; set; }
        public uint ReturnValue { get; set; }
        public bool IsStdcall { get; set; }
        public bool Safe { get; set; }
    }

    public sealed class CompatibilityProfile
    {
        private readonly Dictionary<string, CompatibilityApiRule> _rules =
            new Dictionary<string, CompatibilityApiRule>(StringComparer.OrdinalIgnoreCase);

        public string ProgramName { get; set; }
        public string SourceUrl { get; set; }
        public int Count { get { return _rules.Count; } }

        public void Add(string dllName, string functionName, CompatibilityApiRule rule)
        {
            if (rule == null || string.IsNullOrEmpty(functionName)) return;
            string dll = (dllName ?? string.Empty).Trim();
            if (dll.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) dll = dll.Substring(0, dll.Length - 4);
            _rules[dll + "!" + functionName.Trim()] = rule;
        }

        public bool TryGet(string dllName, string functionName, out CompatibilityApiRule rule)
        {
            string dll = (dllName ?? string.Empty).Trim();
            if (dll.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) dll = dll.Substring(0, dll.Length - 4);
            return _rules.TryGetValue(dll + "!" + (functionName ?? string.Empty).Trim(), out rule);
        }
    }

    public static class CompatibilityDatabase
    {
        private static readonly HttpClient Client = new HttpClient();

        public static async System.Threading.Tasks.Task<CompatibilityProfile> LoadAsync(string url, string programName)
        {
            var profile = new CompatibilityProfile { ProgramName = programName ?? string.Empty, SourceUrl = url ?? string.Empty };
            if (string.IsNullOrWhiteSpace(url)) return profile;
            Uri uri;
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out uri) || uri.Scheme != "https")
                throw new InvalidOperationException("Compatibility database URL must use HTTPS.");

            using (var response = await Client.GetAsync(uri))
            {
                response.EnsureSuccessStatusCode();
                const int maxJsonCharacters = 1024 * 1024;
                if (response.Content.Headers.ContentLength.HasValue &&
                    response.Content.Headers.ContentLength.Value > maxJsonCharacters)
                    throw new InvalidOperationException("Compatibility JSON exceeds the 1 MB limit.");
                string json = await response.Content.ReadAsStringAsync();
                if (json.Length > maxJsonCharacters)
                    throw new InvalidOperationException("Compatibility JSON exceeds the 1 MB limit.");
                JsonObject root = JsonObject.Parse(json);
                JsonObject programs = root.GetNamedObject("programs");
                JsonObject program = null;
                string key = (programName ?? string.Empty).ToLowerInvariant();
                if (!programs.TryGetValue(key, out _))
                {
                    // Try the basename without extension as a second stable key.
                    int dot = key.LastIndexOf('.');
                    if (dot > 0) key = key.Substring(0, dot);
                }
                if (!programs.TryGetValue(key, out var programValue) || programValue.ValueType != JsonValueType.Object)
                    return profile;
                program = programValue.GetObject();
                JsonObject apis = program.GetNamedObject("apis", null);
                if (apis == null) return profile;

                foreach (var pair in apis)
                {
                    if (pair.Value.ValueType != JsonValueType.Object) continue;
                    JsonObject item = pair.Value.GetObject();
                    int args = (int)item.GetNamedNumber("args", -1);
                    if (args < 0 || args > 16) continue;
                    bool safe = item.GetNamedBoolean("safe", false);
                    if (!safe) continue;
                    uint returnValue = unchecked((uint)item.GetNamedNumber("return", 0));
                    bool stdcall = item.GetNamedBoolean("stdcall", true);
                    int bang = pair.Key.IndexOf('!');
                    if (bang <= 0 || bang == pair.Key.Length - 1) continue;
                    profile.Add(pair.Key.Substring(0, bang), pair.Key.Substring(bang + 1), new CompatibilityApiRule
                    {
                        ArgumentCount = args,
                        ReturnValue = returnValue,
                        IsStdcall = stdcall,
                        Safe = safe
                    });
                }
            }
            return profile;
        }
    }
}
