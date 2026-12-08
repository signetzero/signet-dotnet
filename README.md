# Signet .NET SDK

[Signet](https://signetzero.com/) licensing for .NET apps: Windows desktop (WPF, WinForms, WinUI), Unity, console and CLI
tools, and ASP.NET servers. Activate a key, check it offline whenever you like, re-check
it in the background, free the seat, and find updates. One file, no dependencies.

Setup, from the console to the first check, is in the [.NET SDK guide](https://signetzero.com/docs/sdks/csharp-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors. It builds for `netstandard2.0`, so it runs on .NET
Framework 4.6.1 and newer, .NET 6 and newer, Unity and Mono. .NET has no standalone
Ed25519 check, so tokens are verified with a built-in one written to RFC 8032 (about 5 ms
the first time a token is checked; the client then remembers that token, so `Status()`
is cheap enough to call every frame).

## Install

Install it from [NuGet](https://www.nuget.org/packages/Signet.License):

```
dotnet add package Signet.License
```

In Unity, or without NuGet, copy `SignetLicense.cs` into your project: it compiles as C# 9.

## Quick start (a desktop app or CLI)

```csharp
using System;
using System.IO;
using System.Threading.Tasks;
using Signet;

static class AppLicense
{
    // In your code, never in a file or setting the user can edit.
    const string LicensePublicKey = "<64 hex characters>";

    // dataDir is your app's private data folder.
    public static LicenseClient Create(string dataDir) => new LicenseClient(
        "https://api.example.com/t/your-account",           // from the console (Settings)
        "my-app",                                           // the product's ID
        LicensePublicKey,
        Instance.Machine(Path.Combine(dataDir, "install-id")), // a random ID kept in that file
        new FileStorage(Path.Combine(dataDir, "license.json")));

    public static async Task Run(LicenseClient license, string key)
    {
        // Activation (a command, a dialog)
        try { await license.ActivateAsync(key); }
        catch (LicenseException e) { Console.WriteLine(e.Message); } // a sentence written for the user

        // Whenever you need it: offline, instant
        var status = license.Status(); // Active, Grace, Expired or None
        if (license.HasEntitlement("pro"))
        {
            // premium features
        }
        if (status.State == LicenseState.Grace)
        {
            // show a renewal notice
        }

        // At startup or on a timer: only calls the server when a re-check is due
        await license.RevalidateIfDueAsync();
    }
}
```

`Instance.Machine` creates a random ID on first run and sends its SHA-256: no
hostnames, MAC addresses or serials. A reinstall that loses the file counts as a new
machine, so call `DeactivateAsync()` from your uninstall or "sign out" command. For
something served on a domain, use `Instance.Domain(configuredUrl)`: it reduces the URL
to the bare host the same way the server does. Pass the URL your app is configured with,
never a request's `Host` header (the visitor controls it).

A `LicenseClient` is safe to use from several threads. Calls that may reach the network
are async and take a `CancellationToken`; cancelling throws `OperationCanceledException`
and leaves the license as it was. `Status()` and `HasEntitlement()` never touch the
network.

## Unity

Keep the data in `Application.persistentDataPath` and start the re-check without
blocking a frame:

```csharp
using System.IO;
using Signet;
using UnityEngine;

public class Licensing : MonoBehaviour
{
    public static LicenseClient License = null!;

    async void Awake()
    {
        var dir = Application.persistentDataPath;
        License = new LicenseClient("https://api.example.com/t/your-account", "my-game", "<64 hex characters>",
            Instance.Machine(Path.Combine(dir, "install-id")), new FileStorage(Path.Combine(dir, "license.json")));
        await License.RevalidateIfDueAsync();
    }
}
```

Anywhere else, `Licensing.License.HasEntitlement("pro")` is instant.

## ASP.NET

Register one client and gate features on it:

```csharp
builder.Services.AddSingleton(new LicenseClient(serverUrl, "my-app", publicKey,
    Instance.Domain(siteUrl), new FileStorage("App_Data/license.json")));

app.MapGet("/reports", (LicenseClient license) =>
    license.HasEntitlement("pro") ? Results.Ok() : Results.StatusCode(402));
```

Run `RevalidateIfDueAsync()` from a hosted service on a timer, off the request path.

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `Status().Reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, timeouts, proxies, captive portals and bad signatures keep it, and a failed
  attempt is retried after 6 hours. The attempt is recorded before the call, so several
  processes starting during a slow re-check don't all repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing. The default
  `HttpClient` times out after 10 seconds and follows no redirects (.NET Framework would
  follow one from HTTPS down to HTTP).
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** a signature with a non-canonical `S` is refused.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```csharp
var update = await license.CheckForUpdateAsync(currentVersion); // null when up to date
if (update != null)
{
    // update.DownloadUrl is valid for 15 minutes: download right away
}
```

Versions compare numerically (1.10.0 is newer than 1.9.2) and a pre-release sorts below
its release (2.0.0-beta is older than 2.0.0). A platform build is asked for with
`target`, for example `CheckForUpdateAsync(version, "stable", "windows-x86_64")`; its
`Signature` is yours to verify before installing. A `LicenseException` means the
license can't get updates (expired, revoked): show its message.

## Where to keep the license

`FileStorage` writes JSON and replaces the file in one step, so a reader never sees half
a write; on Linux and macOS with .NET 8 or newer the file is mode 600. It holds the
license key, so keep it with the app's private data. The file has the same format as
the Python, Rust and Go SDKs'. To keep it elsewhere (a database row, the Windows
Credential Manager), implement `ILicenseStorage` (`Get`, `Set`, `Clear`);
`StoredLicense.ToJson` and `FromJson` give the text to keep.

For a proxy or your own certificates, pass your own `HttpClient` as the last
constructor argument.

## A note on .NET

.NET assemblies decompile to readable code, so a user who edits your app can remove any
check (obfuscation raises the effort, nothing more). What this stops is the common case:
a key shared between machines, a refunded copy that keeps working, a copy installed past
its seats. Keep the public key in your code (not in a config file or setting the user
can change), so nobody can swap in their own and sign their own tokens.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```text
cd tests
dotnet run -f net10.0
dotnet run -f net48
```

The tests run the kit's vectors (`testdata/test-vectors.json`, a copy of the kit's vectors),
check the built-in Ed25519 against RFC 8032's vectors and against BouncyCastle on random
keys, refuse altered and malleable signatures, check the JSON reader against
`System.Text.Json`, then drive the client against a scripted server. Run on .NET 10 (the
SDK's net8.0 build) and on .NET Framework 4.8 (its netstandard2.0 build), and end to end
against a running server: the sandbox test keys, then a live license through update,
download and revocation.

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
