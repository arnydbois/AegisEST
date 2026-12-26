using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace AegisEST.Web;

/// <summary>The API could not do what was asked.</summary>
/// <param name="code">Code of the API, which never changes, or <c>unreachable</c>.</param>
/// <param name="title">Explanation of the API, in English.</param>
public sealed class ApiException(string code, string title) : Exception(title)
{
    public string Code => code;
}

/// <summary>Calls the administration API, which is the only access of the interface to AegisEST.</summary>
public sealed class Api(HttpClient client)
{
    /// <summary>Header required to change anything. A page of another site cannot send it.</summary>
    private const string RequestHeader = "AegisEST-Request";

    /// <summary>Writes the part of an address that identifies a device.</summary>
    public static string Device(string name) => $"devices/{Uri.EscapeDataString(name)}";

    public Task<T> GetAsync<T>(string path, CancellationToken cancellationToken = default) =>
        SendAsync<T>(new(HttpMethod.Get, path), cancellationToken);

    public Task<T> PostAsync<T>(string path) => SendAsync<T>(new(HttpMethod.Post, path), default);

    public Task<T> PostAsync<TContent, T>(string path, TContent content) => SendAsync<TContent, T>(HttpMethod.Post, path, content);

    public Task<T> PutAsync<TContent, T>(string path, TContent content) => SendAsync<TContent, T>(HttpMethod.Put, path, content);

    public Task DeleteAsync(string path) => SendAsync<object?>(new(HttpMethod.Delete, path), default);

    private Task<T> SendAsync<TContent, T>(HttpMethod method, string path, TContent content) => SendAsync<T>(
        new(method, path) { Content = JsonContent.Create(content, ApiJson.For<TContent>()) }, default);

    private async Task<T> SendAsync<T>(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using (request)
        {
            try
            {
                request.Headers.Add(RequestHeader, "web");
                using var response = await client.SendAsync(request, cancellationToken);
                if (response.StatusCode == HttpStatusCode.NoContent)
                {
                    return default!;
                }

                if (response.IsSuccessStatusCode)
                {
                    return (await response.Content.ReadFromJsonAsync(ApiJson.For<T>(), cancellationToken))!;
                }

                var problem = await response.Content.ReadFromJsonAsync(ApiJson.For<Problem>(), cancellationToken);
                throw new ApiException(problem?.Code ?? "internal-error", problem?.Title ?? "");
            }
            catch (Exception e) when (e is HttpRequestException or JsonException)
            {
                throw new ApiException("unreachable", e.Message);
            }
        }
    }
}
