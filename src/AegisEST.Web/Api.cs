//===============================================================================================================
// Name        : Api.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Calls the administration API from the browser.
// Description : Adds the header required for changes, and turns the errors of the API into exceptions that the
//               pages can show.
//===============================================================================================================

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace AegisEST.Web;

/// <summary>The API could not do what was asked.</summary>
/// <param name="code">Code of the API, which never changes, or <c>unreachable</c>.</param>
/// <param name="title">Explanation of the API, in English.</param>
public sealed class ApiException(string code, string title) : Exception(title)
{
    /// <summary>Code of the problem, which <see cref="Translations.Failure"/> translates.</summary>
    public string Code => code;
}

/// <summary>Calls the administration API, which is the only access of the interface to AegisEST.</summary>
public sealed class Api(HttpClient client)
{
    /// <summary>Header required to change anything. A page of another site cannot send it.</summary>
    private const string RequestHeader = "AegisEST-Request";

    /// <summary>
    /// The session has ended, because the person chose to (<see langword="true"/>) or because of its age.
    /// </summary>
    public event Action<bool>? SessionEnded;

    /// <summary>Ends the session.</summary>
    public async Task SignOutAsync()
    {
        await DeleteAsync("session");
        SessionEnded?.Invoke(true);
    }

    /// <summary>Writes the part of an address that identifies a device.</summary>
    public static string Device(string name) => $"devices/{Uri.EscapeDataString(name)}";

    /// <summary>Reads something. Leaving the page can cancel it.</summary>
    public Task<T> GetAsync<T>(string path, CancellationToken cancellationToken = default) =>
        SendAsync<T>(new(HttpMethod.Get, path), cancellationToken);

    /// <summary>Runs an operation that needs no content. A change is never cancelled halfway.</summary>
    public Task<T> PostAsync<T>(string path) => SendAsync<T>(new(HttpMethod.Post, path), default);

    /// <summary>Runs an operation with a content.</summary>
    public Task<T> PostAsync<TContent, T>(string path, TContent content) => SendAsync<TContent, T>(HttpMethod.Post, path, content);

    /// <summary>Creates or replaces something.</summary>
    public Task<T> PutAsync<TContent, T>(string path, TContent content) => SendAsync<TContent, T>(HttpMethod.Put, path, content);

    /// <summary>Removes something.</summary>
    public Task DeleteAsync(string path) => SendAsync<object?>(new(HttpMethod.Delete, path), default);

    /// <summary>Writes the content in JSON, then sends the request.</summary>
    private Task<T> SendAsync<TContent, T>(HttpMethod method, string path, TContent content) => SendAsync<T>(
        new(method, path) { Content = JsonContent.Create(content, ApiJson.For<TContent>()) }, default);

    /// <summary>
    /// Sends a request, and turns every failure into an <see cref="ApiException"/>, so that a page handles only one
    /// kind.
    /// </summary>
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

                // The API explains each refusal with a code. A proxy could answer in its place, with something else
                // than JSON.
                var problem = await response.Content.ReadFromJsonAsync(ApiJson.For<Problem>(), cancellationToken);
                if (problem?.Code == "authentication-required")
                {
                    SessionEnded?.Invoke(false);
                }

                throw new ApiException(problem?.Code ?? "internal-error", problem?.Title ?? "");
            }
            catch (Exception e) when (e is HttpRequestException or JsonException)
            {
                throw new ApiException("unreachable", e.Message);
            }
        }
    }
}
