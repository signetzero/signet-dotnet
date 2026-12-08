// Every case in the kit's test vectors (testdata/test-vectors.json), as the spec requires
// of any client; the built-in Ed25519 check against RFC 8032 and BouncyCastle; the JSON
// reader; then the client against a scripted server.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Signet;

static class Program
{
    static int passed, failed;

    static void Check(bool ok, string what)
    {
        if (ok) passed++;
        else
        {
            failed++;
            Console.WriteLine("  FAIL  " + what);
        }
    }

    static string Here([CallerFilePath] string path = "") => Path.GetDirectoryName(path)!;

    static readonly Dictionary<string, object?> V = (Dictionary<string, object?>)Json.Parse(
        File.ReadAllText(Path.Combine(Here(), "..", "testdata", "test-vectors.json")))!;

    static Dictionary<string, object?> D(object? o) => (Dictionary<string, object?>)o!;
    static List<object?> L(object? o) => (List<object?>)o!;
    static string S(object? o) => (string)o!;

    static readonly string KeyHex = S(D(V["public_key"])["hex"]);
    static readonly string Product = S(D(V["expect"])["product"]);
    static readonly string InstanceId = S(D(V["expect"])["instance"]);
    static readonly PublicKey KitKey = PublicKey.FromHex(KeyHex);

    static string Token(string name) => S(L(V["tokens"]).Select(D).First(c => S(c["name"]) == name)["token"]);

    static TokenResult KitVerify(string t) => LicenseToken.Verify(t, KitKey, Product, InstanceId);

    static async Task<int> Main()
    {
        var tests = new (string, Func<Task>)[]
        {
            ("token vectors", () => Run(TokenVectors)), ("validate vectors", () => Run(ValidateVectors)),
            ("RFC 8032", () => Run(Rfc8032)), ("agrees with BouncyCastle", () => Run(AgreesWithBouncyCastle)),
            ("both halves of the equation", () => Run(HalfEquation)),
            ("own tokens", () => Run(OwnTokens)), ("json", () => Run(JsonReader)),
            ("activate and status", ActivateAndStatus), ("revalidate", Revalidate), ("deactivate", Deactivate),
            ("updates", Updates), ("versions", () => Run(Versions)), ("setup", () => Run(Setup)), ("files", () => Run(FilesOnDisk)),
        };
        // Against a running server (scripts/sdk_e2e_server.py) only when SIGNET_E2E names its data folder.
        var e2e = Environment.GetEnvironmentVariable("SIGNET_E2E");
        if (!string.IsNullOrEmpty(e2e)) tests = tests.Concat(new (string, Func<Task>)[] { ("end to end", () => EndToEnd(e2e!)) }).ToArray();
        else Console.WriteLine("  skip  end to end (set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py)");
        foreach (var (name, test) in tests)
        {
            var before = failed;
            try { await test(); }
            catch (Exception e) { Check(false, name + ": " + e); }
            Console.WriteLine((failed == before ? "  ok    " : "  FAIL  ") + name);
        }
        var clock = Stopwatch.StartNew();
        for (var i = 0; i < 20; i++) KitVerify(Token("valid"));
        Console.WriteLine($"\n{passed} checks passed, {failed} failed on {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}" +
                          $" ({clock.Elapsed.TotalMilliseconds / 20:F1} ms per token check)");
        return failed == 0 ? 0 : 1;
    }

    static Task Run(Action a)
    {
        a();
        return Task.CompletedTask;
    }

    // --- the kit's vectors ----------------------------------------------------------------

    static void TokenVectors()
    {
        foreach (var c in L(V["tokens"]).Select(D))
        {
            var r = KitVerify(S(c["token"]));
            Check(r.IsValid == (bool)c["valid"]!, S(c["name"]));
            if (!r.IsValid) Check(r.Reason.ToString()!.ToLowerInvariant() == S(c["error"]), S(c["name"]) + " reason " + r.Reason);
        }
        Check(KitVerify(Token("in-grace")).InGrace, "in-grace");
        var valid = KitVerify(Token("valid"));
        Check(!valid.InGrace && valid.Claims!.Entitlements.SequenceEqual(new[] { "pro" }) && valid.Claims.Product == Product, "valid claims");
        Check(KitVerify(Token("lifetime")).Claims!.Exp == null, "lifetime has no exp");
    }

    static void ValidateVectors()
    {
        foreach (var c in L(V["validate_responses"]).Select(D))
        {
            var status = c["status_code"] is double d ? (int)d : 0;
            var action = LicenseClient.DecideValidate(status, c["body"], t => KitVerify(t).IsValid);
            Check(action.ToString().ToLowerInvariant() == S(c["action"]), S(c["name"]) + ": " + action);
        }
    }

    // --- the built-in Ed25519 check -------------------------------------------------------

    static byte[] Hex(string h) => Enumerable.Range(0, h.Length / 2).Select(i => Convert.ToByte(h.Substring(2 * i, 2), 16)).ToArray();

    static string ToHex(byte[] b) => string.Concat(b.Select(x => x.ToString("x2")));

    static byte[] PlusL(byte[] sig) // S + L satisfies the same equation: a malleable signature
    {
        var s = new BigInteger(sig.Skip(32).Concat(new byte[] { 0 }).ToArray()) + Ed25519.L;
        return sig.Take(32).Concat(s.ToByteArray().Concat(new byte[32]).Take(32)).ToArray();
    }

    static void Rfc8032()
    {
        var vectors = new[] // RFC 8032 section 7.1, tests 1 and 2
        {
            ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        };
        foreach (var (pk, msg, sig) in vectors)
        {
            var key = PublicKey.FromHex(pk);
            byte[] m = Hex(msg), s = Hex(sig);
            Check(Ed25519.Verify(key, m, s), "RFC 8032 " + pk.Substring(0, 8));
            Check(!Ed25519.Verify(key, m.Concat(new byte[] { 0x78 }).ToArray(), s), "another message");
            var flipped = (byte[])s.Clone();
            flipped[63] ^= 1;
            Check(!Ed25519.Verify(key, m, flipped), "a flipped bit");
            Check(!Ed25519.Verify(key, m, PlusL(s)), "S + L");
        }
    }

    static byte[] Encode(Ed25519.Point pt)
    {
        var zi = Ed25519.Inv(pt.Z);
        var x = Ed25519.Mod(pt.X * zi);
        var b = Ed25519.Mod(pt.Y * zi).ToByteArray().Concat(new byte[33]).Take(32).ToArray();
        if (!x.IsEven) b[31] |= 0x80;
        return b;
    }

    // Signatures whose two sides share x but not y, through a small-order public key (0, -1):
    // a check that compares x alone would accept them.
    static void HalfEquation()
    {
        var t2 = new Ed25519.Point(0, Ed25519.P - 1, 1, 0);
        var a = Encode(t2);
        var key = PublicKey.FromHex(ToHex(a));
        var msg = Encoding.UTF8.GetBytes("x only");
        var random = new Random(1);
        var built = 0;
        using var sha = System.Security.Cryptography.SHA512.Create();
        for (var tries = 0; tries < 100 && built < 4; tries++)
        {
            var sBytes = new byte[32];
            random.NextBytes(sBytes);
            sBytes[31] &= 0x0f; // below L
            var q = Ed25519.Mul(new BigInteger(sBytes.Concat(new byte[] { 0 }).ToArray()), Ed25519.G);
            var negQ = new Ed25519.Point(Ed25519.Mod(-q.X), q.Y, q.Z, Ed25519.Mod(-q.T));
            // k even: kA is the identity, so R must be -Q + (0, -1); k odd: kA is (0, -1), so R = -Q.
            foreach (var (r, odd) in new[] { (Ed25519.Add(negQ, t2), false), (negQ, true) })
            {
                var rBytes = Encode(r);
                var h = sha.ComputeHash(rBytes.Concat(a).Concat(msg).ToArray());
                if (!(new BigInteger(h.Concat(new byte[] { 0 }).ToArray()) % Ed25519.L).IsEven != odd) continue;
                Check(!Ed25519.Verify(key, msg, rBytes.Concat(sBytes).ToArray()), "a signature that satisfies only x");
                built++;
            }
        }
        Check(built >= 4, "built signatures that satisfy only x: " + built);
    }

    static void AgreesWithBouncyCastle()
    {
        var random = new SecureRandom();
        for (var n = 0; n < 20; n++)
        {
            var priv = new Ed25519PrivateKeyParameters(random);
            var pub = priv.GeneratePublicKey().GetEncoded();
            var msg = new byte[n * 7];
            random.NextBytes(msg);
            var sig = BcSign(priv, msg);
            var bad = (byte[])sig.Clone();
            bad[n % 64] ^= (byte)(1 << (n % 8));
            var key = PublicKey.FromHex(ToHex(pub));
            foreach (var (m, s) in new[] { (msg, sig), (msg.Concat(new byte[] { 33 }).ToArray(), sig), (msg, bad), (msg, PlusL(sig)) })
            {
                var verifier = new Ed25519Signer();
                verifier.Init(false, new Ed25519PublicKeyParameters(pub, 0));
                verifier.BlockUpdate(m, 0, m.Length);
                Check(Ed25519.Verify(key, m, s) == verifier.VerifySignature(s), "agrees with BouncyCastle, round " + n);
            }
        }
    }

    static byte[] BcSign(Ed25519PrivateKeyParameters priv, byte[] msg)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(msg, 0, msg.Length);
        return signer.GenerateSignature();
    }

    // --- tokens signed here, for the edges ------------------------------------------------

    static readonly Ed25519PrivateKeyParameters Signer = new Ed25519PrivateKeyParameters(Enumerable.Repeat((byte)7, 32).ToArray(), 0);
    static readonly PublicKey OwnKey = PublicKey.FromHex(ToHex(Signer.GeneratePublicKey().GetEncoded()));

    static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static string Sign(string header, string claims)
    {
        var signed = B64(Encoding.UTF8.GetBytes(header)) + "." + B64(Encoding.UTF8.GetBytes(claims));
        return signed + "." + B64(BcSign(Signer, Encoding.UTF8.GetBytes(signed)));
    }

    static TokenResult Own(string claims, string product = "p") =>
        LicenseToken.Verify(Sign("{\"alg\":\"EdDSA\",\"kid\":\"t\",\"typ\":\"JWT\"}", claims), OwnKey, product, "m");

    static string Claims(string extra) =>
        "{\"key\":\"K\",\"product\":\"p\",\"instance\":\"m\",\"plan\":\"pro\",\"entitlements\":[\"pro\",\"export\",7]" + extra + "}";

    static void OwnTokens()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var grace = Own(Claims($",\"expires_at\":{now - 10},\"exp\":{now + 1000},\"iat\":{now}"));
        Check(grace.IsValid && grace.InGrace && grace.Claims!.ExpiresAt!.Value.ToUnixTimeSeconds() == now - 10 && grace.Claims.Plan == "pro"
              && grace.Claims.Entitlements.SequenceEqual(new[] { "pro", "export" }) && grace.Claims.IssuedAt!.Value.ToUnixTimeSeconds() == now, "grace");
        var lifetime = Own(Claims(",\"expires_at\":null"));
        Check(lifetime.IsValid && !lifetime.InGrace && lifetime.Claims!.Exp == null && lifetime.Claims.ExpiresAt == null, "lifetime");
        Check(Own(Claims($",\"exp\":{now - 1}")).Reason == Reason.Expired, "expired");
        Check(Own(Claims($",\"exp\":{now - 1}.5")).Reason == Reason.Expired, "a fractional exp in the past");
        Check(Own(Claims(",\"product\":\"other\"")).Reason == Reason.Product, "another product");
        Check(Own(Claims(",\"instance\":\"other\"")).Reason == Reason.Instance, "another instance");
        Check(Own("{\"instance\":\"m\"}", "").Reason == Reason.Product, "a missing product claim must not equal an empty product");
        Check(KitVerify(Sign("{\"alg\":\"EdDSA\"}", Claims(""))).Reason == Reason.Signature, "the signature is checked before the claims");
        var good = Sign("{\"alg\":\"EdDSA\"}", Claims(""));
        foreach (var (token, want) in new[]
                 {
                     ("e30.e30", Reason.Malformed), ("a.b.c.d", Reason.Malformed), ("bm90IGpzb24.e30.AA", Reason.Malformed),
                     ("bnVsbA.e30.AA", Reason.Malformed), (good + "=", Reason.Signature),
                     (good.Substring(0, good.Length - 10) + "\n" + good.Substring(good.Length - 10), Reason.Signature),
                     (Sign("{\"alg\":\"none\"}", Claims("")), Reason.Algorithm),
                 })
            Check(LicenseToken.Verify(token, OwnKey, "p", "m").Reason == want, "edge " + token.Substring(0, Math.Min(12, token.Length)));
        Check(Own("[\"not\",\"an\",\"object\"]").Reason == Reason.Malformed, "claims that aren't an object");
        var cut = good.LastIndexOf('.');
        var malleable = good.Substring(0, cut) + "." + B64(PlusL(LicenseToken.B64Url(good.Substring(cut + 1))!));
        Check(LicenseToken.Verify(malleable, OwnKey, "p", "m").Reason == Reason.Signature, "a token with S + L");

        // A token whose signature is already known skips only that step.
        var expired = Sign("{\"alg\":\"EdDSA\"}", Claims($",\"exp\":{now - 1}"));
        Check(LicenseToken.Verify(expired, OwnKey, "p", "m", expired).Reason == Reason.Expired, "a known token still expires");
        Check(LicenseToken.Verify(good, OwnKey, "other", "m", good).Reason == Reason.Product, "a known token is still checked for its product");
        Check(LicenseToken.Verify(malleable, OwnKey, "p", "m", good).Reason == Reason.Signature, "only the very same token skips the signature");
        var (c, _) = Client(null, Stored("valid"));
        Check(c.Verify(Token("valid")).IsValid && c.Verify(Token("tampered-claims")).Reason == Reason.Signature
              && c.Verify(Token("tampered-signature")).Reason == Reason.Signature, "the client checks every new token");
        var clock = Stopwatch.StartNew();
        var active = true;
        for (var i = 0; i < 1000; i++) active &= c.Status().State == LicenseState.Active;
        Check(active && clock.ElapsedMilliseconds < 1000, "Status() is cheap: " + clock.ElapsedMilliseconds + " ms for 1000");
    }

    static void JsonReader()
    {
        var v = D(Json.Parse(" {\"a\": [1, -2.5e3, true, false, null, \"x\\u00e9\\n\\\"\\/\"], \"a\": {\"b\": {}} } "));
        Check(v.Count == 1 && D(v["a"]).ContainsKey("b"), "a later duplicate key wins");
        var list = L(D(Json.Parse("{\"a\":[1,-2.5e3,true,false,null,\"x\\u00e9\\n\\\"\\/\"]}"))["a"]);
        Check((double)list[0]! == 1 && (double)list[1]! == -2500 && (bool)list[2]! && !(bool)list[3]! && list[4] == null && S(list[5]) == "x\u00e9\n\"/", "values");
        var tricky = "quote\" back\\ ctrl\u0001 tab\t \u00e9";
        Check(S(Json.Parse(Json.Str(tricky))) == tricky, "a written string reads back");
        var bad = new[]
        {
            "{\"a\":1,}", "[1,]", "01", "1.", ".5", "\"\\x\"", "\"open", "\"tab\there\"", "{\"a\" 1}", "nul", "[1] x", "-", "1e",
            "+1", "", "{a:1}", "'a'", "[1 2]", "\"\\u12\"", "NaN", "{\"a\":1}}",
        };
        foreach (var s in bad) Check(Throws(() => Json.Parse(s)), "refuses " + s);
        Check(Throws(() => Json.Parse(new string('[', 100) + new string(']', 100))), "refuses deep nesting");
        Check(!Throws(() => Json.Parse(new string('[', 60) + new string(']', 60))), "reads 60 levels");
#if NET
        foreach (var s in bad) Check(Throws(() => System.Text.Json.JsonDocument.Parse(s)), "System.Text.Json also refuses " + s);
#endif
    }

    static bool Throws(Func<object?> f)
    {
        try { f(); return false; }
        catch (FormatException) { return true; }
#if NET
        catch (System.Text.Json.JsonException) { return true; }
#endif
    }

    // --- the client against a scripted server ---------------------------------------------

    sealed class Script : HttpMessageHandler
    {
        readonly Dictionary<string, (int, string?)> routes;
        public readonly List<(string Method, string Url, Dictionary<string, object?>? Body)> Calls = new List<(string, string, Dictionary<string, object?>?)>();
        public readonly List<string?> KeyHeaders = new List<string?>(); // X-License-Key per call

        public Script(Dictionary<string, (int, string?)> routes) { this.routes = routes; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var text = r.Content == null ? null : await r.Content.ReadAsStringAsync();
            lock (KeyHeaders) KeyHeaders.Add(r.Headers.TryGetValues("X-License-Key", out var kh) ? string.Join(",", kh) : null);
            lock (Calls) Calls.Add((r.Method.Method, r.RequestUri!.AbsoluteUri, text == null ? null : D(Json.Parse(text))));
            if (!routes.TryGetValue(r.RequestUri.AbsolutePath.Substring("/t/acme".Length), out var a)) a = (404, "{\"detail\":\"Not Found\"}");
            if (a.Item2 == null) throw new HttpRequestException("connection reset");
            if (a.Item2 == "TIMEOUT") throw new TaskCanceledException("the request timed out");
            return new HttpResponseMessage((HttpStatusCode)a.Item1) { Content = new StringContent(a.Item2) };
        }
    }

    static (LicenseClient, Script) Client(Dictionary<string, (int, string?)>? routes, StoredLicense? stored, Instance? instance = null)
    {
        var script = new Script(routes ?? new Dictionary<string, (int, string?)>());
        var c = new LicenseClient("https://api.example.com/t/acme/", Product, KeyHex, instance ?? new Instance("machine", InstanceId),
            new MemoryStorage(stored), new HttpClient(script));
        return (c, script);
    }

    static Dictionary<string, (int, string?)> Route(string path, int status, string? body) =>
        new Dictionary<string, (int, string?)> { [path] = (status, body) };

    static StoredLicense Stored(string name, long checkedAt = 0, long triedAt = 0) => new StoredLicense("K", Token(name), checkedAt, triedAt);

    static async Task<LicenseException?> Refused(Func<Task> f)
    {
        try { await f(); return null; }
        catch (LicenseException e) { return e; }
    }

    static async Task ActivateAndStatus()
    {
        var ok = "{\"status\":\"ok\",\"token\":\"" + Token("valid") + "\"}";
        var (c, s) = Client(Route("/v1/activate", 200, ok), null);
        var claims = await c.ActivateAsync(" TEST-VALID ");
        Check(claims.Product == Product, "activate");
        var call = s.Calls[0];
        var sent = call.Body!;
        Check(call.Method == "POST" && call.Url == "https://api.example.com/t/acme/v1/activate" && S(sent["license_key"]) == "TEST-VALID", "the request");
        var inst = D(sent["instance"]);
        Check(inst.Count == 2 && S(inst["type"]) == "machine" && S(inst["id"]) == InstanceId && !sent.ContainsKey("email"), "the instance, no email");
        Check(c.Storage.Get()!.Key == "TEST-VALID" && c.Status().State == LicenseState.Active, "stored and active");
        Check(c.HasEntitlement("pro") && !c.HasEntitlement("agency"), "entitlements");

        (c, s) = Client(Route("/v1/activate", 200, ok), null);
        await c.ActivateAsync("K", "buyer@example.com");
        Check(S(s.Calls[0].Body!["email"]) == "buyer@example.com", "email sent");

        (c, _) = Client(Route("/v1/activate", 409, "{\"detail\":\"Activation limit reached (3 of 3 seats in use)\"}"), null);
        var e = await Refused(() => c.ActivateAsync("TEST-SEATS-FULL"));
        Check(e?.Status == 409 && e.Message.Contains("3 of 3") && c.Storage.Get() == null, "seats full");
        (c, _) = Client(Route("/v1/activate", 200, "{\"status\":\"ok\",\"token\":\"" + Token("tampered-signature") + "\"}"), null);
        Check((await Refused(() => c.ActivateAsync("TEST-VALID")))?.Status == 200 && c.Storage.Get() == null, "an unverifiable token stores nothing");
        (c, _) = Client(Route("/v1/activate", 200, null), null);
        Check((await Refused(() => c.ActivateAsync("K")))?.Status == 0, "a network error");
        (c, _) = Client(Route("/v1/activate", 200, "TIMEOUT"), null);
        Check((await Refused(() => c.ActivateAsync("K")))?.Status == 0, "a timeout is a network error");
        (c, _) = Client(Route("/v1/activate", 500, "{\"detail\":\"boom\"}"), null);
        e = await Refused(() => c.ActivateAsync("K"));
        Check(e?.Status == 500 && e.Message.Contains("having trouble"), "server error");
        (c, _) = Client(Route("/v1/activate", 429, "slow down"), null);
        Check((await Refused(() => c.ActivateAsync("K")))?.Message.Contains("Wait a minute") == true, "throttled");
        (c, _) = Client(Route("/v1/activate", 200, ok), null);
        var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var threw = false;
        try { await c.ActivateAsync("K", null, cancelled.Token); }
        catch (OperationCanceledException) { threw = true; }
        Check(threw && c.Storage.Get() == null, "cancelling throws, as .NET expects, and stores nothing");

        LicenseStatus State(string name) => Client(null, Stored(name)).Item1.Status();
        Check(State("in-grace").State == LicenseState.Grace && State("expired").State == LicenseState.Expired, "grace, expired");
        var wrong = State("wrong-instance");
        Check(wrong.State == LicenseState.None && wrong.Reason == Reason.Instance && wrong.Claims == null, "wrong instance");
        Check(Client(null, null).Item1.Status().State == LicenseState.None, "no license");
        Check(!Client(null, Stored("expired")).Item1.HasEntitlement("pro"), "an expired license unlocks nothing");

        (c, s) = Client(null, null, Instance.Domain("shop.example.com", "Main store"));
        await Refused(() => c.ActivateAsync("K"));
        inst = D(s.Calls[0].Body!["instance"]);
        Check(S(inst["type"]) == "domain" && S(inst["id"]) == "shop.example.com" && S(inst["label"]) == "Main store", "a labelled site");
    }

    static async Task Revalidate()
    {
        var (c, s) = Client(Route("/v1/validate", 200, "{\"status\":\"ok\",\"token\":\"" + Token("lifetime") + "\"}"), Stored("valid"));
        Check(await c.RevalidateAsync() == Recheck.Replace, "replace");
        var st = c.Storage.Get()!;
        Check(st.Token == Token("lifetime") && st.CheckedAt > 0 && st.Key == "K" && S(s.Calls[0].Body!["license_key"]) == "K", "replaced");

        foreach (var (status, body) in new (int, string?)[]
                 {
                     (503, "{\"detail\":\"down\"}"), (200, "<html>hotel wifi</html>"), (200, null), (200, "TIMEOUT"),
                     (200, "{\"status\":\"ok\",\"token\":\"" + Token("wrong-key") + "\"}"), (404, "{\"detail\":\"Not Found\"}"),
                 })
        {
            (c, _) = Client(Route("/v1/validate", status, body), Stored("valid"));
            Check(await c.RevalidateAsync() == Recheck.Keep, "keep on " + status + " " + body);
            st = c.Storage.Get()!;
            Check(st.Token == Token("valid") && st.CheckedAt == 0 && st.TriedAt > 0, "kept on " + status + " " + body);
        }
        foreach (var (status, body) in new[] { (200, "{\"status\":\"revoked\"}"), (404, "{\"detail\":\"Instance not activated\"}") })
        {
            (c, _) = Client(Route("/v1/validate", status, body), Stored("valid"));
            Check(await c.RevalidateAsync() == Recheck.Drop && c.Storage.Get() == null, "drop on " + body);
        }

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Task<Recheck> Due(long checkedAt, long triedAt) =>
            Client(Route("/v1/validate", 503, "{}"), Stored("valid", checkedAt, triedAt)).Item1.RevalidateIfDueAsync(5);
        Check(await Due(now - 3600, 0) == Recheck.NotDue, "not due");
        Check(await Due(now - 6 * 86400, now - 60) == Recheck.NotDue, "a failed try waits 6 hours");
        Check(await Due(now - 6 * 86400, now - 7 * 3600) == Recheck.Keep, "due");
        Check(await Client(null, null).Item1.RevalidateIfDueAsync() == Recheck.None && await Client(null, null).Item1.RevalidateAsync() == Recheck.None, "none");
    }

    static async Task Deactivate()
    {
        foreach (var (status, body) in new[] { (404, "{\"detail\":\"Instance not activated\"}"), (200, "{\"status\":\"ok\"}") })
        {
            var (c, _) = Client(Route("/v1/deactivate", status, body), Stored("valid"));
            await c.DeactivateAsync();
            Check(c.Storage.Get() == null, "deactivated on " + status);
        }
        var (offline, _) = Client(Route("/v1/deactivate", 200, null), Stored("valid"));
        Check(await Refused(() => offline.DeactivateAsync()) != null && offline.Storage.Get() != null, "a network error keeps the license");
        var (none, script) = Client(null, null);
        await none.DeactivateAsync();
        Check(script.Calls.Count == 0, "nothing to deactivate");
    }

    static async Task Updates()
    {
        string Release(string extra = "") => "{\"latest\":\"1.10.0\",\"changelog\":null,\"download_url\":\"/v1/download/3?lic=1&exp=9&sig=x\"" + extra + "}";
        var (c, s) = Client(Route("/v1/update", 200, Release()), Stored("valid"));
        var u = await c.CheckForUpdateAsync("1.9.2");
        Check(u != null && u.DownloadUrl == "https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x" && S(u.Raw["download_url"]) == u.DownloadUrl
              && u.Latest == "1.10.0" && u.Changelog == null && u.Signature == null, "an update");
        var url = s.Calls[0].Url;
        Check(!url.Contains("license_key") && url.Contains("version=1.9.2") && url.Contains("channel=stable") && !url.Contains("target="), "the query");
        Check(s.KeyHeaders[0] == "K", "the key travels in X-License-Key, not the URL");
        Check(await c.CheckForUpdateAsync("1.10.0") == null, "up to date");
        Check(await c.CheckForUpdateAsync("1.11.0-beta") == null, "a newer pre-release is running");
        (c, _) = Client(Route("/v1/update", 404, "{\"detail\":\"No releases\"}"), Stored("valid"));
        Check(await c.CheckForUpdateAsync("1.0.0") == null, "no releases");
        (c, _) = Client(Route("/v1/update", 403, "{\"detail\":\"License expired\"}"), Stored("valid"));
        Check((await Refused(() => c.CheckForUpdateAsync("1.0.0")))?.Message == "License expired", "refused");
        (c, s) = Client(Route("/v1/update", 200, Release(",\"signature\":\"sig-win\"")), Stored("valid"));
        Check((await c.CheckForUpdateAsync("1.0.0", "stable", "windows-x86_64"))?.Signature == "sig-win" && s.Calls[0].Url.Contains("&target=windows-x86_64"), "a platform build");
        (c, _) = Client(Route("/v1/update", 200, "{\"latest\":\"2.0.0\",\"download_url\":\"HTTPS://cdn.example.com/f.zip\"}"), Stored("valid"));
        Check((await c.CheckForUpdateAsync("1.0.0"))?.DownloadUrl == "HTTPS://cdn.example.com/f.zip", "an absolute link stays");
        (c, s) = Client(null, new StoredLicense("A B&C=D", "x", 0, 0));
        await c.CheckForUpdateAsync("1.0.0");
        Check(!s.Calls[0].Url.Contains("license_key") && s.KeyHeaders[0] == "A B&C=D", "the key stays out of the URL: " + s.Calls[0].Url);
        Check(await Client(null, null).Item1.CheckForUpdateAsync("1.0.0") == null, "no license");
    }

    static void Versions()
    {
        foreach (var (a, b, want) in new[]
                 {
                     ("1.10.0", "1.9.2", 1), ("1.2", "1.2.0", 0), ("v2.0.0", "2.0.0+build.7", 0), ("2.0.0-beta", "2.0.0", -1),
                     ("2.0.0-alpha", "2.0.0-beta", -1), ("2.0.0-rc.2", "2.0.0-rc.10", -1), ("2.0.0", "1.99", 1), (" 1.0.1 ", "1.0.0", 1),
                     ("1.0.0-1", "1.0.0-a", -1),
                 })
            Check(LicenseClient.CompareVersions(a, b) == want, a + " vs " + b);
    }

    // --- setup ----------------------------------------------------------------------------

    static bool Fails(Action a)
    {
        try { a(); return false; }
        catch (ArgumentException) { return true; }
    }

    static void Setup()
    {
        void Make(string url, string key = "") =>
            _ = new LicenseClient(url, "p", key == "" ? KeyHex : key, new Instance("machine", "m"), new MemoryStorage());
        foreach (var url in new[] { "http://api.example.com/t/acme", "http://localhost.example.com", "http://localhost@example.com", "https://",
                                    "ftp://api.example.com", "api.example.com", "file:///etc/passwd" })
            Check(Fails(() => Make(url)), url + " must be refused");
        foreach (var url in new[] { "http://127.0.0.1:5180/t/demo/sandbox", "http://localhost:5180", "http://[::1]:5180", "HTTPS://api.example.com/t/acme" })
            Check(!Fails(() => Make(url)), url + " is fine");
        Check(Fails(() => Make("https://api.example.com", "abc123")) && Fails(() => Make("https://api.example.com", new string('g', 64))), "a malformed key fails at setup");
        Check(Fails(() => _ = new LicenseClient("https://a.example.com", "", KeyHex, new Instance("machine", "m"), new MemoryStorage())), "a product is required");
        Check(Fails(() => _ = new LicenseClient("https://a.example.com", "p", KeyHex, null!, new MemoryStorage())), "an instance is required");
        Check(Fails(() => _ = new LicenseClient("https://a.example.com", "p", KeyHex, new Instance("machine", "m"), null!)), "storage is required");
        var site = Instance.Domain("  HTTPS://www.Shop.Example.com:8443/store?x=1 ");
        Check(site.Id == "shop.example.com" && site.Type == "domain", "a domain is its bare host");
        Check(new Instance("machine", "  abc  ").Id == "abc", "a machine ID is trimmed");
        Check(Fails(() => _ = new Instance("server", "x")) && Fails(() => _ = new Instance("machine", "  ")) && Fails(() => Instance.Domain("https://")), "bad instances");
    }

    // --- end to end -----------------------------------------------------------------------

    static async Task EndToEnd(string dir)
    {
        const string Base = "http://127.0.0.1:5191/t/demo";
        var web = new HttpClient();
        var ids = D(Json.Parse(File.ReadAllText(Path.Combine(dir, "ids.json"))));
        var keys = D(Json.Parse(await web.GetStringAsync(Base + "/kit/keys.json")));
        string sandboxKey = S(D(keys["sandbox"])["hex"]), liveKey = S(D(keys["live"])["hex"]);
        var machine = Instance.Machine(Path.Combine(dir, "cs-client", "install-id"), "Test laptop");
        var sandbox = Base + "/sandbox";
        LicenseClient Make(string url, string key, Instance inst, ILicenseStorage st) => new LicenseClient(url, "cli-tool", key, inst, st);
        MemoryStorage Mem(string key) => new MemoryStorage(new StoredLicense(key, "x", 0, 0));
        async Task<bool> Is(Func<Task> f, int status, string words = "")
        {
            var e = await Refused(f);
            return e != null && e.Status == status && e.Message.Contains(words);
        }

        // sandbox
        var sbStore = new MemoryStorage();
        var sb = Make(sandbox, sandboxKey, machine, sbStore);
        var claims = await sb.ActivateAsync("TEST-VALID");
        Check(claims.Plan == "pro" && claims.Entitlements.OrderBy(x => x).SequenceEqual(new[] { "export", "pro" }) && claims.Instance == machine.Id, "e2e: TEST-VALID activates");
        Check(sb.Status().State == LicenseState.Active && sb.HasEntitlement("export"), "e2e: status active offline");
        Check(await sb.RevalidateAsync() == Recheck.Replace, "e2e: revalidate replaces");
        var sandboxToken = sbStore.Get()!.Token;
        await sb.DeactivateAsync();
        Check(sb.Status().State == LicenseState.None, "e2e: deactivate clears");
        Check((await sb.ActivateAsync("TEST-LIFETIME")).Exp == null, "e2e: TEST-LIFETIME has no exp");
        Check(await Is(() => sb.ActivateAsync("TEST-SEATS-FULL"), 409, "3 of 3"), "e2e: TEST-SEATS-FULL");
        Check(await Is(() => sb.ActivateAsync("TEST-EXPIRED"), 403, "expired"), "e2e: TEST-EXPIRED");
        Check(await Is(() => sb.ActivateAsync("TEST-SERVER-DOWN"), 503, "having trouble"), "e2e: TEST-SERVER-DOWN");
        Check(await Is(() => sb.ActivateAsync("NOPE"), 404, "Unknown license key"), "e2e: an unknown key");
        var revoked = Make(sandbox, sandboxKey, machine, Mem("TEST-REVOKED"));
        Check(await revoked.RevalidateAsync() == Recheck.Drop && revoked.Status().State == LicenseState.None, "e2e: a revoked key is dropped");
        var downStore = Mem("TEST-SERVER-DOWN");
        Check(await Make(sandbox, sandboxKey, machine, downStore).RevalidateAsync() == Recheck.Keep && downStore.Get()!.Key == "TEST-SERVER-DOWN",
            "e2e: an outage keeps the license");
        Check(sandboxKey != liveKey, "e2e: the sandbox key is not the live key");

        // live
        var file = new FileStorage(Path.Combine(dir, "cs-client", "license.json"));
        var live = Make(Base, liveKey, machine, file);
        Check((await live.ActivateAsync("DEMO-SDK-0001")).Plan == "pro" && live.Status().State == LicenseState.Active, "e2e: activates with the live key");
        Check(Make(Base, liveKey, machine, new MemoryStorage(new StoredLicense("K", sandboxToken, 0, 0))).Status().Reason == Reason.Signature,
            "e2e: a sandbox token never unlocks live");
        Check(S(D(Json.Parse(File.ReadAllText(file.Path)))["key"]) == "DEMO-SDK-0001", "e2e: the license file holds the key");
        Check(await live.RevalidateAsync() == Recheck.Replace, "e2e: revalidate replaces");
        Check(await live.RevalidateIfDueAsync() == Recheck.NotDue, "e2e: RevalidateIfDueAsync waits");

        var u = await live.CheckForUpdateAsync("1.0.0");
        Check(u != null && u.Latest == "1.2.0" && u.DownloadUrl.StartsWith(Base + "/v1/download/"), "e2e: an update is offered");
        Check(await web.GetStringAsync(u!.DownloadUrl) == "zip bytes 1.2.0", "e2e: the download works");
        var w = await live.CheckForUpdateAsync("1.0.0", "stable", "windows-x86_64");
        Check(w?.Signature == "sig-abc" && await web.GetStringAsync(w.DownloadUrl) == "msi bytes 1.2.0", "e2e: a platform build and its signature");
        Check(await live.CheckForUpdateAsync("1.2.0") == null, "e2e: up to date, nothing offered");

        var other = Make(Base, liveKey, new Instance("machine", new string('a', 64)), new MemoryStorage());
        var third = Make(Base, liveKey, new Instance("machine", new string('b', 64)), new MemoryStorage());
        await other.ActivateAsync("DEMO-SDK-0001");
        Check(await Is(() => third.ActivateAsync("DEMO-SDK-0001"), 409), "e2e: the plan's 2 seats are enforced");
        await other.DeactivateAsync();
        Check((await third.ActivateAsync("DEMO-SDK-0001")).Plan == "pro", "e2e: freeing a seat lets another machine in");

        var revoke = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1:5191/admin/api/licenses/" + (long)(double)ids["license_id"]! + "/revoke");
        revoke.Headers.Add("Authorization", "Bearer " + S(ids["console_token"]));
        Check((int)(await web.SendAsync(revoke)).StatusCode == 200, "e2e: revoked in the console");
        Check(await live.RevalidateAsync() == Recheck.Drop && live.Status().State == LicenseState.None, "e2e: re-check drops the revoked license");
        Check(!File.Exists(file.Path), "e2e: the file is gone");
        Check(await Is(() => live.ActivateAsync("DEMO-SDK-0001"), 403, "revoked"), "e2e: activating it again is refused");
    }

    static void FilesOnDisk()
    {
        var dir = Path.Combine(Path.GetTempPath(), "signet-dotnet-" + Guid.NewGuid().ToString("N"));
        try
        {
            var m1 = Instance.Machine(Path.Combine(dir, "install-id"));
            Check(m1.Id.Length == 64 && m1.Id.All(ch => "0123456789abcdef".IndexOf(ch) >= 0), "a machine ID is SHA-256 hex");
            Check(Instance.Machine(Path.Combine(dir, "install-id")).Id == m1.Id, "the same on the next run");
            var path = Path.Combine(dir, "data", "license.json");
            var fs = new FileStorage(path);
            Check(fs.Get() == null, "empty");
            fs.Set(new StoredLicense("K", "T", 1, 2));
            var got = fs.Get();
            Check(got != null && got.Key == "K" && got.Token == "T" && got.CheckedAt == 1 && got.TriedAt == 2, "stored");
            Check(Directory.GetFiles(Path.GetDirectoryName(path)!).Select(f => Path.GetFileName(f)).SequenceEqual(new[] { "license.json" }), "no temp files left");
            fs.Set(new StoredLicense("K2", "T", 1, 2));
            Check(fs.Get()!.Key == "K2", "replaced");
            File.WriteAllText(path, "{\"checked_at\":1,\"key\":\"K\",\"token\":\"T\",\"tried_at\":2}");
            Check(fs.Get()?.TriedAt == 2, "the other SDKs' file reads the same");
            foreach (var damaged in new[] { "{not json", "null", "{\"key\":\"K\"}", "{\"key\":1,\"token\":\"T\"}" })
            {
                File.WriteAllText(path, damaged);
                Check(fs.Get() == null, damaged + " reads as no license");
            }
            fs.Clear();
            fs.Clear();
            Check(fs.Get() == null, "clear twice");
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
