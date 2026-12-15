using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace RgbLibSmoke;

internal sealed class BitcoindRpc : IDisposable
{
    private readonly HttpClient _http;
    private long _nextId;

    public BitcoindRpc(string url)
    {
        _http = new HttpClient { BaseAddress = new Uri(url.TrimEnd('/') + "/") };
        _http.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(Credentials())));
    }

    private static string Credentials()
    {
        var cookie = Environment.GetEnvironmentVariable("BITCOIND_RPC_COOKIE");
        if (!string.IsNullOrWhiteSpace(cookie))
        {
            return cookie.Trim();
        }

        var user = Environment.GetEnvironmentVariable("BITCOIND_RPC_USER") ?? "user";
        var password = Environment.GetEnvironmentVariable("BITCOIND_RPC_PASSWORD") ?? "default_password";
        return $"{user}:{password}";
    }

    public JsonElement Call(string method, params object?[] parameters) => CallPath("", method, parameters);

    public JsonElement CallWallet(string wallet, string method, params object?[] parameters) =>
        CallPath($"wallet/{wallet}", method, parameters);

    private JsonElement CallPath(string path, string method, object?[] parameters)
    {
        var body = new JsonObject
        {
            ["jsonrpc"] = "1.0",
            ["id"] = Interlocked.Increment(ref _nextId),
            ["method"] = method,
            ["params"] = new JsonArray(parameters.Select(p => JsonSerializer.SerializeToNode(p)).ToArray()),
        };

        using var content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = _http.PostAsync(path, content).GetAwaiter().GetResult();
        var payload = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;
        if (root.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object)
        {
            throw new InvalidOperationException($"bitcoind {method} failed: {error}");
        }

        return root.GetProperty("result").Clone();
    }

    public void Dispose() => _http.Dispose();
}
