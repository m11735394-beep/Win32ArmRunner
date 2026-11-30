using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Tasks;

namespace Win32ArmRunner.Core
{
    public static class GitHubReportService
    {
        private static readonly HttpClient Client = new HttpClient();

        public static async Task<string> UploadLogAsync(string ownerAndRepo, string token, string fileName, string logText)
        {
            if (string.IsNullOrWhiteSpace(ownerAndRepo) || ownerAndRepo.IndexOf('/') <= 0)
                throw new InvalidOperationException("GitHub repository must be OWNER/REPOSITORY.");
            if (string.IsNullOrWhiteSpace(token))
                throw new InvalidOperationException("GitHub token was not provided.");

            string[] parts = ownerAndRepo.Trim().Split('/');
            if (parts.Length != 2 || string.IsNullOrWhiteSpace(parts[0]) || string.IsNullOrWhiteSpace(parts[1]))
                throw new InvalidOperationException("GitHub repository must be OWNER/REPOSITORY.");

            string safeName = (fileName ?? "diagnostic.log").Replace("..", "_").Replace("/", "_").Replace("\\", "_");
            string log = logText ?? string.Empty;
            if (log.Length > 900000) log = log.Substring(log.Length - 900000);
            string path = "reports/" + Uri.EscapeDataString(safeName);
            string url = "https://api.github.com/repos/" + parts[0] + "/" + parts[1] + "/contents/" + path;
            string content = Convert.ToBase64String(Encoding.UTF8.GetBytes(log));
            string json = "{\"message\":\"Win32ArmRunner diagnostic report\",\"content\":\"" + content + "\"}";

            using (var request = new HttpRequestMessage(HttpMethod.Put, url))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Trim());
                request.Headers.UserAgent.ParseAdd("Win32ArmRunner/1.1.1.0");
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                using (var response = await Client.SendAsync(request))
                {
                    string responseText = await response.Content.ReadAsStringAsync();
                    if (!response.IsSuccessStatusCode)
                        throw new InvalidOperationException("GitHub upload failed: HTTP " + (int)response.StatusCode + " " + response.ReasonPhrase + ". " + Trim(responseText, 500));
                    return "https://github.com/" + parts[0] + "/" + parts[1] + "/blob/HEAD/reports/" + Uri.EscapeDataString(safeName);
                }
            }
        }

        private static string Trim(string value, int max)
        {
            if (string.IsNullOrEmpty(value)) return string.Empty;
            return value.Length <= max ? value : value.Substring(0, max);
        }
    }
}
