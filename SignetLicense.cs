// Licensing for .NET apps: Windows desktop (WPF, WinForms, WinUI), Unity, console and
// CLI tools, ASP.NET servers. Activate a key, check it offline whenever you like, re-check
// it in the background, free the seat, and find updates. Implements the client spec
// (<server>/kit/spec.md) exactly; the tests run every kit test vector.
//
// One file with no dependencies: it builds for netstandard2.0 (.NET Framework 4.6.1+,
// .NET 6+, Unity, Mono) and compiles as C# 9, so it can also be copied into a project.
// .NET has no standalone Ed25519 check, so tokens are verified with a built-in one written
// to RFC 8032, and JSON is read with a small strict reader.
//
// Copyright (c) 2026 Signet. MIT License: https://opensource.org/license/mit
#nullable enable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Signet
{
    /// <summary>A refusal from the license server. <see cref="Exception.Message"/> is a sentence
    /// written for the user: show it as is. <see cref="Status"/> is the HTTP status, or 0 when
    /// the server couldn't be reached (or the license file couldn't be written).</summary>
    public sealed class LicenseException : Exception
    {
        public LicenseException(int status, string message) : base(message) { Status = status; }

        public int Status { get; }
    }

    /// <summary>The step that rejected a token, as the spec names them (in lower case).</summary>
    public enum Reason { Malformed, Algorithm, Signature, Expired, Product, Instance }

    /// <summary>What a verified token says.</summary>
    public sealed class Claims
    {
        internal Claims(Dictionary<string, object?> raw)
        {
            string Text(string k) => raw.TryGetValue(k, out var v) && v is string s ? s : "";
            DateTimeOffset? At(string k) =>
                raw.TryGetValue(k, out var v) && v is double d && d > -62135596800 && d < 253402300799
                    ? DateTimeOffset.FromUnixTimeSeconds((long)d) : (DateTimeOffset?)null;
            Raw = raw;
            Key = Text("key");
            Product = Text("product");
            Instance = Text("instance");
            Plan = Text("plan");
            Entitlements = raw.TryGetValue("entitlements", out var e) && e is List<object?> list
                ? list.OfType<string>().ToList() : new List<string>();
            ExpiresAt = At("expires_at");
            Exp = At("exp");
            IssuedAt = At("iat");
        }

        public string Key { get; }
        public string Product { get; }
        public string Instance { get; }
        /// <summary>The plan's name, for display.</summary>
        public string Plan { get; }
        /// <summary>The features this license unlocks: gate features on these.</summary>
        public IReadOnlyList<string> Entitlements { get; }
        /// <summary>When the license expires, for display; null = lifetime.</summary>
        public DateTimeOffset? ExpiresAt { get; }
        /// <summary>When it stops working: ExpiresAt plus the grace period; null = never.</summary>
        public DateTimeOffset? Exp { get; }
        public DateTimeOffset? IssuedAt { get; }
        /// <summary>Every claim as signed, including any not listed above.</summary>
        public IReadOnlyDictionary<string, object?> Raw { get; }
    }

    /// <summary>The result of checking a token. InGrace: past ExpiresAt but before Exp, so the
    /// license still works; show a renewal notice.</summary>
    public sealed class TokenResult
    {
        internal TokenResult(Reason? reason, Claims? claims, bool inGrace)
        {
            Reason = reason;
            Claims = claims;
            InGrace = inGrace;
        }

        public bool IsValid => Reason == null;
        /// <summary>Which step failed, or null when the token is valid.</summary>
        public Reason? Reason { get; }
        public Claims? Claims { get; }
        public bool InGrace { get; }
    }

    /// <summary>The license public key: raw Ed25519, written as the console's 64 hex characters.</summary>
    public sealed class PublicKey
    {
        internal readonly byte[] Bytes;
        internal readonly Ed25519.Point Point;

        PublicKey(byte[] bytes, Ed25519.Point point)
        {
            Bytes = bytes;
            Point = point;
        }

        public static PublicKey FromHex(string hex)
        {
            if (hex == null || hex.Length != 64 || !hex.All(Uri.IsHexDigit))
                throw new ArgumentException("The public key is 64 hex characters (raw Ed25519)", nameof(hex));
            var bytes = new byte[32];
            for (var i = 0; i < 32; i++) bytes[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            var point = Ed25519.Decode(bytes)
                ?? throw new ArgumentException("The public key is not a valid Ed25519 key", nameof(hex));
            return new PublicKey(bytes, point);
        }
    }

    public static class LicenseToken
    {
        /// <summary>Checks a license token in the order the spec gives.</summary>
        public static TokenResult Verify(string token, PublicKey publicKey, string product, string instance) =>
            Verify(token, publicKey, product, instance, null);

        // signed: a token already known to carry a good signature (the very same string), so
        // step 3 can be skipped; every other step still runs.
        internal static TokenResult Verify(string token, PublicKey publicKey, string product, string instance, string? signed)
        {
            static TokenResult Fail(Reason r) => new TokenResult(r, null, false);

            // 1. Three parts, or reject.
            var parts = (token ?? "").Split('.');
            if (parts.Length != 3) return Fail(Signet.Reason.Malformed);

            // 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
            if (!(JsonPart(parts[0]) is Dictionary<string, object?> header)) return Fail(Signet.Reason.Malformed);
            if (!(header.TryGetValue("alg", out var alg) && alg is string a && a == "EdDSA"))
                return Fail(Signet.Reason.Algorithm);

            // 3. The signature over the bytes as received, never re-encoded JSON. A
            //    non-canonical S is refused, so a signature can't be altered and still pass.
            var sig = B64Url(parts[2]);
            var known = signed != null && token == signed;
            if (!known && (sig == null || sig.Length != 64 ||
                           !Ed25519.Verify(publicKey, Encoding.UTF8.GetBytes(parts[0] + "." + parts[1]), sig)))
                return Fail(Signet.Reason.Signature);
            if (!(JsonPart(parts[1]) is Dictionary<string, object?> claims)) return Fail(Signet.Reason.Malformed);

            // 4. exp absent = lifetime; exp passed = the license is over.
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
            if (claims.TryGetValue("exp", out var exp) && exp is double e && now >= e) return Fail(Signet.Reason.Expired);

            // 5. Signed for this product and this site or machine.
            if (!(claims.TryGetValue("product", out var p) && p is string ps && ps == product))
                return Fail(Signet.Reason.Product);
            if (!(claims.TryGetValue("instance", out var i) && i is string si && si == instance))
                return Fail(Signet.Reason.Instance);

            var inGrace = claims.TryGetValue("expires_at", out var ea) && ea is double x && now > x;
            return new TokenResult(null, new Claims(claims), inGrace);
        }

        /// <summary>base64url without padding, as JWS uses it.</summary>
        internal static byte[]? B64Url(string s)
        {
            if (s.Length % 4 == 1) return null;
            var output = new List<byte>(s.Length * 3 / 4);
            int acc = 0, bits = 0;
            foreach (var c in s)
            {
                int v;
                if (c >= 'A' && c <= 'Z') v = c - 'A';
                else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
                else if (c >= '0' && c <= '9') v = c - '0' + 52;
                else if (c == '-') v = 62;
                else if (c == '_') v = 63;
                else return null;
                acc = (acc << 6) | v;
                bits += 6;
                if (bits >= 8)
                {
                    bits -= 8;
                    output.Add((byte)(acc >> bits));
                    acc &= (1 << bits) - 1;
                }
            }
            return output.ToArray();
        }

        static Dictionary<string, object?>? JsonPart(string part)
        {
            var raw = B64Url(part);
            if (raw == null) return null;
            try { return Json.Parse(Encoding.UTF8.GetString(raw)) as Dictionary<string, object?>; }
            catch (FormatException) { return null; }
        }
    }

    /// <summary>Ed25519 verification (RFC 8032, section 5.1.7), on BigInteger.</summary>
    internal static class Ed25519
    {
        internal readonly struct Point
        {
            public readonly BigInteger X, Y, Z, T;

            public Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t)
            {
                X = x;
                Y = y;
                Z = z;
                T = t;
            }
        }

        internal static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        internal static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
        static readonly BigInteger D = Mod(-121665 * Inv(121666));
        static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
        static readonly BigInteger GY = Mod(4 * Inv(5));
        internal static readonly Point G = new Point(RecoverX(GY, 0)!.Value, GY, 1, Mod(RecoverX(GY, 0)!.Value * GY));

        internal static BigInteger Mod(BigInteger a)
        {
            var r = a % P;
            return r.Sign < 0 ? r + P : r;
        }

        internal static BigInteger Inv(BigInteger a) => BigInteger.ModPow(Mod(a), P - 2, P);

        internal static Point Add(Point a, Point b)
        {
            var x = Mod((a.Y - a.X) * (b.Y - b.X));
            var y = Mod((a.Y + a.X) * (b.Y + b.X));
            var c = Mod(2 * a.T * b.T * D);
            var d = Mod(2 * a.Z * b.Z);
            BigInteger e = y - x, f = d - c, g = d + c, h = y + x;
            return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        internal static Point Mul(BigInteger s, Point pt)
        {
            var r = new Point(0, 1, 1, 0);
            while (s.Sign > 0)
            {
                if (!s.IsEven) r = Add(r, pt);
                pt = Add(pt, pt);
                s >>= 1;
            }
            return r;
        }

        static BigInteger? RecoverX(BigInteger y, int sign)
        {
            if (y >= P) return null;
            var x2 = Mod((y * y - 1) * Inv(D * y * y + 1));
            if (x2.IsZero) return sign == 1 ? (BigInteger?)null : BigInteger.Zero;
            var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (!Mod(x * x - x2).IsZero) x = Mod(x * SqrtM1);
            if (!Mod(x * x - x2).IsZero) return null;
            return (x.IsEven ? 0 : 1) != sign ? P - x : x;
        }

        static BigInteger Unsigned(byte[] littleEndian, int offset, int count)
        {
            var b = new byte[count + 1]; // a trailing zero keeps it positive
            Array.Copy(littleEndian, offset, b, 0, count);
            return new BigInteger(b);
        }

        internal static Point? Decode(byte[] b) => Decode(b, 0);

        static Point? Decode(byte[] b, int offset)
        {
            var y = Unsigned(b, offset, 32);
            var sign = (int)(y >> 255);
            y &= (BigInteger.One << 255) - 1;
            var x = RecoverX(y, sign);
            return x == null ? (Point?)null : new Point(x.Value, y, 1, Mod(x.Value * y));
        }

        internal static bool Verify(PublicKey key, byte[] message, byte[] sig)
        {
            var r = Decode(sig, 0);
            var s = Unsigned(sig, 32, 32);
            if (r == null || s >= L) return false; // S must be canonical: no malleable signatures
            byte[] h;
            using (var sha = SHA512.Create())
            {
                var input = new byte[64 + message.Length];
                Array.Copy(sig, 0, input, 0, 32);
                Array.Copy(key.Bytes, 0, input, 32, 32);
                Array.Copy(message, 0, input, 64, message.Length);
                h = sha.ComputeHash(input);
            }
            var k = Unsigned(h, 0, 64) % L;
            var left = Mul(s, G);
            var right = Add(r.Value, Mul(k, key.Point));
            return Mod(left.X * right.Z - right.X * left.Z).IsZero && Mod(left.Y * right.Z - right.Y * left.Z).IsZero;
        }
    }

    /// <summary>A strict JSON reader (RFC 8259) to Dictionary, List, string, double, bool and
    /// null, and a string writer. Nesting is capped, so a hostile body can't exhaust the stack.</summary>
    internal static class Json
    {
        public static object? Parse(string s)
        {
            var p = new Reader(s);
            p.Space();
            var v = p.Value(0);
            p.Space();
            if (p.At != s.Length) throw p.Bad();
            return v;
        }

        public static string Str(string v)
        {
            var sb = new StringBuilder("\"");
            foreach (var c in v)
            {
                if (c == '"' || c == '\\') sb.Append('\\').Append(c);
                else if (c < ' ') sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else sb.Append(c);
            }
            return sb.Append('"').ToString();
        }

        sealed class Reader
        {
            readonly string s;
            public int At;

            public Reader(string s) { this.s = s; }

            public FormatException Bad() => new FormatException("Invalid JSON at " + At.ToString(CultureInfo.InvariantCulture));

            char Peek => At < s.Length ? s[At] : '\0';

            public void Space()
            {
                while (At < s.Length && (s[At] == ' ' || s[At] == '\t' || s[At] == '\n' || s[At] == '\r')) At++;
            }

            public object? Value(int depth)
            {
                if (depth > 64) throw Bad();
                switch (Peek)
                {
                    case '{': return Object(depth);
                    case '[': return Array(depth);
                    case '"': return String();
                    case 't': Word("true"); return true;
                    case 'f': Word("false"); return false;
                    case 'n': Word("null"); return null;
                    default: return Number();
                }
            }

            void Word(string w)
            {
                if (At + w.Length > s.Length || string.CompareOrdinal(s, At, w, 0, w.Length) != 0) throw Bad();
                At += w.Length;
            }

            Dictionary<string, object?> Object(int depth)
            {
                var d = new Dictionary<string, object?>(StringComparer.Ordinal);
                At++;
                Space();
                if (Peek == '}') { At++; return d; }
                while (true)
                {
                    Space();
                    if (Peek != '"') throw Bad();
                    var key = String();
                    Space();
                    if (Peek != ':') throw Bad();
                    At++;
                    Space();
                    d[key] = Value(depth + 1);
                    Space();
                    if (Peek == ',') { At++; continue; }
                    if (Peek == '}') { At++; return d; }
                    throw Bad();
                }
            }

            List<object?> Array(int depth)
            {
                var list = new List<object?>();
                At++;
                Space();
                if (Peek == ']') { At++; return list; }
                while (true)
                {
                    Space();
                    list.Add(Value(depth + 1));
                    Space();
                    if (Peek == ',') { At++; continue; }
                    if (Peek == ']') { At++; return list; }
                    throw Bad();
                }
            }

            string String()
            {
                At++;
                var sb = new StringBuilder();
                while (true)
                {
                    if (At >= s.Length) throw Bad();
                    var c = s[At++];
                    if (c == '"') return sb.ToString();
                    if (c < ' ') throw Bad();
                    if (c != '\\') { sb.Append(c); continue; }
                    if (At >= s.Length) throw Bad();
                    switch (s[At++])
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (At + 4 > s.Length || !ushort.TryParse(s.Substring(At, 4), NumberStyles.AllowHexSpecifier,
                                    CultureInfo.InvariantCulture, out var u)) throw Bad();
                            sb.Append((char)u);
                            At += 4;
                            break;
                        default: throw Bad();
                    }
                }
            }

            static bool IsDigit(char c) => c >= '0' && c <= '9';

            void Digits()
            {
                while (IsDigit(Peek)) At++;
            }

            double Number()
            {
                var start = At;
                if (Peek == '-') At++;
                if (Peek == '0') At++;
                else if (Peek >= '1' && Peek <= '9') Digits();
                else throw Bad();
                if (Peek == '.')
                {
                    At++;
                    if (!IsDigit(Peek)) throw Bad();
                    Digits();
                }
                if (Peek == 'e' || Peek == 'E')
                {
                    At++;
                    if (Peek == '+' || Peek == '-') At++;
                    if (!IsDigit(Peek)) throw Bad();
                    Digits();
                }
                try
                {
                    return double.Parse(s.Substring(start, At - start), NumberStyles.Float, CultureInfo.InvariantCulture);
                }
                catch (OverflowException) { throw Bad(); } // .NET Framework, for 1e400
            }
        }
    }

    /// <summary>What is being licensed: a site ("domain") or an installed copy ("machine").</summary>
    public sealed class Instance
    {
        /// <param name="type">"domain" or "machine".</param>
        /// <param name="id">A domain is reduced to its bare host; a machine ID is used as is.</param>
        /// <param name="label">Optional free text shown to the seller.</param>
        public Instance(string type, string id, string? label = null)
        {
            if (type == "domain") id = Host(id);
            else if (type == "machine") id = (id ?? "").Trim();
            else throw new ArgumentException("The instance type is \"domain\" or \"machine\"", nameof(type));
            if (id.Length == 0) throw new ArgumentException("The instance ID is empty", nameof(id));
            Type = type;
            Id = id;
            Label = label;
        }

        public string Type { get; }
        public string Id { get; }
        /// <summary>Free text shown to the seller, such as "Office laptop".</summary>
        public string? Label { get; }

        /// <summary>A site, from its URL or host: https://www.Shop.example.com/x becomes
        /// shop.example.com. Pass the URL your app is configured with, never a request's Host
        /// header (the visitor controls it).</summary>
        public static Instance Domain(string urlOrHost, string? label = null) => new Instance("domain", urlOrHost, label);

        /// <summary>An installed copy: a random ID created on first run and kept in idFile, sent
        /// as its SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new
        /// machine, so deactivate on uninstall or sign-out.</summary>
        public static Instance Machine(string idFile, string? label = null)
        {
            var seed = "";
            try { seed = File.ReadAllText(idFile, Encoding.UTF8).Trim(); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            if (seed.Length == 0)
            {
                seed = Files.Hex(Files.Random(16));
                Files.WritePrivate(idFile, Encoding.UTF8.GetBytes(seed));
            }
            using var sha = SHA256.Create();
            return new Instance("machine", Files.Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(seed))), label);
        }

        /// <summary>The server's own normalization, so the token's instance always equals ours.</summary>
        internal static string Host(string d)
        {
            d = (d ?? "").Trim().ToLowerInvariant();
            foreach (var prefix in new[] { "https://", "http://", "www." })
                if (d.StartsWith(prefix, StringComparison.Ordinal)) d = d.Substring(prefix.Length);
            return d.Split('/')[0].Split(':')[0];
        }

        internal string ToJson() =>
            "{\"type\":" + Json.Str(Type) + ",\"id\":" + Json.Str(Id) + (Label == null ? "" : ",\"label\":" + Json.Str(Label)) + "}";
    }

    internal static class Files
    {
        public static string Hex(byte[] b) => string.Concat(b.Select(x => x.ToString("x2", CultureInfo.InvariantCulture)));

        public static byte[] Random(int n)
        {
            var b = new byte[n];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }

        /// <summary>Writes to a temp file beside the target (mode 600 on Linux and macOS with .NET 8+),
        /// then replaces the target in one step, so a reader never sees half a write.</summary>
        public static void WritePrivate(string path, byte[] data)
        {
            var full = Path.GetFullPath(path);
            var dir = Path.GetDirectoryName(full) ?? ".";
            CreateFolder(dir);
            var tmp = Path.Combine(dir, ".signet-" + Hex(Random(8)) + ".tmp");
            try
            {
                using (var f = Create(tmp))
                {
                    f.Write(data, 0, data.Length);
                    f.Flush(true);
                }
                Replace(tmp, full);
            }
            catch
            {
                try { File.Delete(tmp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                throw;
            }
        }

#if NET8_0_OR_GREATER
        static void CreateFolder(string dir)
        {
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(dir);
            else Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        static FileStream Create(string tmp)
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            return new FileStream(tmp, options);
        }

        static void Replace(string tmp, string path) => File.Move(tmp, path, true);
#else
        static void CreateFolder(string dir) => Directory.CreateDirectory(dir);

        static FileStream Create(string tmp) => new FileStream(tmp, FileMode.CreateNew, FileAccess.Write);

        static void Replace(string tmp, string path)
        {
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);
        }
#endif
    }

    /// <summary>What is kept between runs: the key, its latest verified token, and when it was
    /// last re-checked and last tried, in Unix seconds. Its JSON is the license file of the
    /// Python, Rust and Go SDKs.</summary>
    public sealed class StoredLicense
    {
        public StoredLicense(string key, string token, long checkedAt, long triedAt)
        {
            Key = key;
            Token = token;
            CheckedAt = checkedAt;
            TriedAt = triedAt;
        }

        public string Key { get; }
        public string Token { get; }
        public long CheckedAt { get; }
        public long TriedAt { get; }

        public string ToJson() =>
            "{\"key\":" + Json.Str(Key) + ",\"token\":" + Json.Str(Token) +
            ",\"checked_at\":" + CheckedAt.ToString(CultureInfo.InvariantCulture) +
            ",\"tried_at\":" + TriedAt.ToString(CultureInfo.InvariantCulture) + "}";

        /// <summary>Null for anything that isn't a stored license: a damaged file reads as no license.</summary>
        public static StoredLicense? FromJson(string text)
        {
            Dictionary<string, object?>? m;
            try { m = Json.Parse(text) as Dictionary<string, object?>; }
            catch (FormatException) { return null; }
            if (m == null || !(m.TryGetValue("key", out var k) && k is string key) ||
                !(m.TryGetValue("token", out var t) && t is string token)) return null;
            return new StoredLicense(key, token, Time(m, "checked_at"), Time(m, "tried_at"));
        }

        static long Time(Dictionary<string, object?> m, string name) =>
            m.TryGetValue(name, out var v) && v is double d && Math.Abs(d) < 9e18 ? (long)d : 0;
    }

    /// <summary>Where the license is kept. Any class with these three methods works (a database
    /// row, the system keychain); StoredLicense.ToJson and FromJson give the text to keep. It
    /// must be safe to call from several threads.</summary>
    public interface ILicenseStorage
    {
        /// <summary>Null when there is none.</summary>
        StoredLicense? Get();
        void Set(StoredLicense value);
        void Clear();
    }

    /// <summary>The license as JSON in one file. It holds the license key: keep it with the
    /// app's private data.</summary>
    public sealed class FileStorage : ILicenseStorage
    {
        public FileStorage(string path) { Path = path; }

        public string Path { get; }

        public StoredLicense? Get()
        {
            try { return StoredLicense.FromJson(File.ReadAllText(Path, Encoding.UTF8)); }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        public void Set(StoredLicense value) => Files.WritePrivate(Path, Encoding.UTF8.GetBytes(value.ToJson()));

        public void Clear()
        {
            if (File.Exists(Path)) File.Delete(Path);
        }
    }

    /// <summary>Keeps the license in memory only: for tests and one-off tools.</summary>
    public sealed class MemoryStorage : ILicenseStorage
    {
        readonly object gate = new object();
        StoredLicense? value;

        public MemoryStorage(StoredLicense? value = null) { this.value = value; }

        public StoredLicense? Get() { lock (gate) return value; }

        public void Set(StoredLicense v) { lock (gate) value = v; }

        public void Clear() { lock (gate) value = null; }
    }

    /// <summary>The license as checked offline. Grace still works: show a renewal notice.</summary>
    public enum LicenseState { Active, Grace, Expired, None }

    public sealed class LicenseStatus
    {
        internal LicenseStatus(LicenseState state, Claims? claims, Reason? reason)
        {
            State = state;
            Claims = claims;
            Reason = reason;
        }

        public LicenseState State { get; }
        /// <summary>Set when the state is Active or Grace.</summary>
        public Claims? Claims { get; }
        /// <summary>Why a stored token was refused.</summary>
        public Reason? Reason { get; }
    }

    /// <summary>What a re-check did.</summary>
    public enum Recheck
    {
        /// <summary>A verified token replaced the stored one (renewals and plan changes arrive this way).</summary>
        Replace,
        /// <summary>The stored license was kept: no answer could be trusted (offline, an outage, a
        /// proxy or captive portal, a token that didn't verify).</summary>
        Keep,
        /// <summary>A definitive answer (revoked, refunded, deactivated elsewhere): the license was removed.</summary>
        Drop,
        /// <summary>No license is stored.</summary>
        None,
        /// <summary>From RevalidateIfDueAsync: not time yet.</summary>
        NotDue,
    }

    /// <summary>The newest release, offered when it is newer than the running version.</summary>
    public sealed class Update
    {
        internal Update(string latest, string downloadUrl, string? changelog, string? signature, Dictionary<string, object?> raw)
        {
            Latest = latest;
            DownloadUrl = downloadUrl;
            Changelog = changelog;
            Signature = signature;
            Raw = raw;
        }

        public string Latest { get; }
        /// <summary>Absolute, and valid for 15 minutes: download right away.</summary>
        public string DownloadUrl { get; }
        public string? Changelog { get; }
        /// <summary>A platform build's own update signature (Tauri's .sig, Sparkle's
        /// edSignature): yours to verify before installing.</summary>
        public string? Signature { get; }
        /// <summary>The whole answer, including metadata such as "mandatory".</summary>
        public IReadOnlyDictionary<string, object?> Raw { get; }
    }

    /// <summary>Activates, checks, re-checks, deactivates and finds updates for one product on
    /// one site or machine. Safe to use from several threads.</summary>
    public sealed class LicenseClient
    {
        public const string Version = "1.0.0";
        const double Day = 86400, Retry = 6 * 3600; // a failed re-check is retried after 6 hours

        // The only two 404 answers that mean "not licensed here" (spec, Re-checking).
        static readonly string[] Dropping = { "Instance not activated", "Unknown license key for this product" };

        // No redirects at all: .NET Framework would follow one from https down to http.
        static readonly HttpClient DefaultHttp = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = 1 << 20,
        };

        readonly string baseUrl, product;
        readonly PublicKey publicKey;
        readonly HttpClient http;

        /// <param name="serverUrl">Your account's server URL from the console, for example
        /// https://api.example.com/t/acme (append /sandbox while developing).</param>
        /// <param name="product">The product's ID.</param>
        /// <param name="publicKey">The live public key, 64 hex characters, written into your
        /// code. Never fetch it at runtime, and never read it from a file or setting the user
        /// can edit.</param>
        /// <param name="instance">What is licensed: Instance.Machine or Instance.Domain.</param>
        /// <param name="storage">Where the license is kept: FileStorage, or your own ILicenseStorage.</param>
        /// <param name="http">Optional: your own HttpClient, for a proxy or your own certificates.</param>
        public LicenseClient(string serverUrl, string product, string publicKey, Instance instance, ILicenseStorage storage,
            HttpClient? http = null)
        {
            if (!Uri.TryCreate(serverUrl, UriKind.Absolute, out var u) || u.Host.Length == 0 ||
                !(u.Scheme == "https" || u.Scheme == "http" && (u.Host == "localhost" || u.Host == "127.0.0.1" || u.Host == "[::1]")))
                throw new ArgumentException("The server URL must use https (http is allowed for localhost only)", nameof(serverUrl));
            if (string.IsNullOrEmpty(product)) throw new ArgumentException("The product ID is empty", nameof(product));
            this.publicKey = PublicKey.FromHex(publicKey);
            Instance = instance ?? throw new ArgumentNullException(nameof(instance));
            Storage = storage ?? throw new ArgumentNullException(nameof(storage));
            // Appended to as given: resolving against the host would lose /t/<account>.
            baseUrl = serverUrl.TrimEnd('/');
            this.product = product;
            this.http = http ?? DefaultHttp;
        }

        public Instance Instance { get; }
        public ILicenseStorage Storage { get; }

        // The last token that verified. Its signature (about 5 ms to check) isn't checked again,
        // so Status() is cheap enough for every frame; expiry, product and instance still are.
        volatile string? verified;

        /// <summary>Checks a token against this client's key, product and instance.</summary>
        public TokenResult Verify(string token)
        {
            var r = LicenseToken.Verify(token, publicKey, product, Instance.Id, verified);
            if (r.IsValid) verified = token;
            return r;
        }

        /// <summary>Activates this site or machine and stores the license. On refusal it throws a
        /// LicenseException with a sentence to show the user, and nothing is stored.</summary>
        public async Task<Claims> ActivateAsync(string key, string? email = null, CancellationToken cancellationToken = default)
        {
            key = (key ?? "").Trim();
            var (status, body) = await CallAsync(HttpMethod.Post, "/v1/activate", Body(key, email), cancellationToken).ConfigureAwait(false);
            if (status != 200) throw Refusal(status, body);
            var token = Field(body, "token") ?? "";
            var v = Verify(token);
            if (!v.IsValid) throw new LicenseException(200, "The server's answer couldn't be verified. Nothing was stored.");
            var t = Now();
            try { Storage.Set(new StoredLicense(key, token, t, t)); }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { throw Unsaved(e); }
            return v.Claims!;
        }

        /// <summary>The stored license, checked offline. Call it as often as you like: no network.</summary>
        public LicenseStatus Status()
        {
            var s = Storage.Get();
            if (s == null) return new LicenseStatus(LicenseState.None, null, null);
            var v = Verify(s.Token);
            if (v.IsValid) return new LicenseStatus(v.InGrace ? LicenseState.Grace : LicenseState.Active, v.Claims, null);
            return new LicenseStatus(v.Reason == Signet.Reason.Expired ? LicenseState.Expired : LicenseState.None, null, v.Reason);
        }

        /// <summary>Gates features on entitlements from a verified token, never on a flag the user can edit.</summary>
        public bool HasEntitlement(string name) => Status().Claims?.Entitlements.Contains(name) == true;

        /// <summary>The background re-check: replaces the token, keeps it, or drops the license
        /// exactly as the spec's table says. Server trouble never removes a license.</summary>
        public async Task<Recheck> RevalidateAsync(CancellationToken cancellationToken = default)
        {
            var s = Storage.Get();
            if (s == null) return Recheck.None;
            var t = Now();
            // ponytail: storage errors here are ignored; the stored license stays as it was and
            // the next re-check tries again. Claim the attempt first, so callers arriving during
            // a slow check don't all repeat it.
            Try(() => Storage.Set(new StoredLicense(s.Key, s.Token, s.CheckedAt, t)));
            var (status, body) = await CallAsync(HttpMethod.Post, "/v1/validate", Body(s.Key, null), cancellationToken).ConfigureAwait(false);
            var action = DecideValidate(status, body, token => Verify(token).IsValid);
            if (action == Recheck.Replace) Try(() => Storage.Set(new StoredLicense(s.Key, Field(body, "token")!, t, t)));
            else if (action == Recheck.Drop) Try(Storage.Clear);
            return action;
        }

        /// <summary>For startup or a timer: re-checks once everyDays have passed since the last
        /// success (the spec asks for 3 to 7), and retries a failed attempt after 6 hours. Cheap
        /// when nothing is due.</summary>
        public Task<Recheck> RevalidateIfDueAsync(int everyDays = 5, CancellationToken cancellationToken = default)
        {
            var s = Storage.Get();
            if (s == null) return Task.FromResult(Recheck.None);
            double now = Now();
            if (now - s.CheckedAt < everyDays * Day || now - s.TriedAt < Retry) return Task.FromResult(Recheck.NotDue);
            return RevalidateAsync(cancellationToken);
        }

        /// <summary>Frees this seat. The local license is removed when the server confirms (or
        /// says it wasn't active); on a network failure it throws and keeps the license, so the
        /// user can retry.</summary>
        public async Task DeactivateAsync(CancellationToken cancellationToken = default)
        {
            var s = Storage.Get();
            if (s == null) return;
            var (status, body) = await CallAsync(HttpMethod.Post, "/v1/deactivate", Body(s.Key, null), cancellationToken).ConfigureAwait(false);
            if (status != 200 && status != 404) throw Refusal(status, body);
            try { Storage.Clear(); }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { throw Unsaved(e); }
        }

        /// <summary>The newest release when it is newer than currentVersion, else null. Pass
        /// target (for example "windows-x86_64") for that platform's build and its Signature.
        /// Throws a LicenseException when the license can't get updates (expired, revoked,
        /// refunded).</summary>
        public async Task<Update?> CheckForUpdateAsync(string currentVersion, string channel = "stable", string? target = null,
            CancellationToken cancellationToken = default)
        {
            var s = Storage.Get();
            if (s == null) return null;
            var query = "product=" + Uri.EscapeDataString(product) +
                        "&version=" + Uri.EscapeDataString(currentVersion) + "&channel=" + Uri.EscapeDataString(channel) +
                        (target == null ? "" : "&target=" + Uri.EscapeDataString(target));
            var (status, body) = await CallAsync(HttpMethod.Get, "/v1/update?" + query, null, cancellationToken,
                ("X-License-Key", s.Key)).ConfigureAwait(false);
            if (status == 404) return null; // nothing published yet, or no build for this platform
            if (status != 200) throw Refusal(status, body);
            if (!(body is Dictionary<string, object?> m) || !(Field(m, "latest") is string latest) ||
                !(Field(m, "download_url") is string link) || CompareVersions(latest, currentVersion) <= 0) return null;
            // Relative to the account URL: appended like every path here, never resolved against the host.
            if (!link.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                !link.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) link = baseUrl + link;
            m["download_url"] = link;
            return new Update(latest, link, Field(m, "changelog"), Field(m, "signature"), m);
        }

        /// <summary>The spec's re-check table: status 0 is a network error, body the parsed JSON
        /// (a string when it wasn't JSON). Only definitive verdicts remove a license: an answer
        /// that can't be verified is no answer.</summary>
        internal static Recheck DecideValidate(int status, object? body, Func<string, bool> verifies)
        {
            var m = body as Dictionary<string, object?>;
            if (status == 200 && m != null)
            {
                var s = Field(m, "status");
                if (s == "revoked" || s == "refunded") return Recheck.Drop;
                if (s == "ok" && Field(m, "token") is string token && verifies(token)) return Recheck.Replace;
                return Recheck.Keep;
            }
            if (status == 404 && m != null && Field(m, "detail") is string d && Array.IndexOf(Dropping, d) >= 0)
                return Recheck.Drop;
            return Recheck.Keep;
        }

        /// <summary>-1, 0 or 1. Numeric parts (1.10.0 &gt; 1.9.2, 1.2 == 1.2.0), and a pre-release
        /// below its release (2.0.0-beta &lt; 2.0.0). A leading v and build metadata (+...) are ignored.</summary>
        public static int CompareVersions(string a, string b)
        {
            var (na, ra, pa) = VersionKey(a);
            var (nb, rb, pb) = VersionKey(b);
            var c = CompareLists(na, nb, (x, y) => x.CompareTo(y));
            if (c != 0) return c;
            if (ra != rb) return ra ? 1 : -1;
            // Numbers sort before text, as in semver.
            return CompareLists(pa, pb, (x, y) => x.Item1 != y.Item1 ? (x.Item1 ? 1 : -1)
                : x.Item1 ? Math.Sign(string.CompareOrdinal(x.Item2, y.Item2)) : x.Item3.CompareTo(y.Item3));
        }

        static int CompareLists<T>(List<T> a, List<T> b, Func<T, T, int> compare)
        {
            for (var i = 0; i < a.Count && i < b.Count; i++)
            {
                var c = compare(a[i], b[i]);
                if (c != 0) return Math.Sign(c);
            }
            return a.Count.CompareTo(b.Count);
        }

        static ulong Number(string s) => ulong.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : ulong.MaxValue;

        static (List<ulong>, bool, List<(bool, string, ulong)>) VersionKey(string v)
        {
            v = (v ?? "").Trim().TrimStart('v', 'V').Split('+')[0];
            var dash = v.IndexOf('-');
            string main = dash < 0 ? v : v.Substring(0, dash), pre = dash < 0 ? "" : v.Substring(dash + 1);
            var numbers = main.Split('.').Select(x => x.Length > 0 && x.All(c => c >= '0' && c <= '9') ? Number(x) : 0UL).ToList();
            while (numbers.Count > 0 && numbers[numbers.Count - 1] == 0) numbers.RemoveAt(numbers.Count - 1);
            var parts = new List<(bool, string, ulong)>();
            for (var i = 0; i < pre.Length;)
            {
                var isDigit = pre[i] >= '0' && pre[i] <= '9';
                var end = i + 1;
                while (end < pre.Length && (pre[end] >= '0' && pre[end] <= '9') == isDigit) end++;
                var run = pre.Substring(i, end - i);
                parts.Add(isDigit ? (false, "", Number(run)) : (true, run, 0UL));
                i = end;
            }
            return (numbers, pre.Length == 0, parts);
        }

        string Body(string key, string? email) =>
            "{\"license_key\":" + Json.Str(key) + ",\"product\":" + Json.Str(product) + ",\"instance\":" + Instance.ToJson() +
            (string.IsNullOrEmpty(email) ? "" : ",\"email\":" + Json.Str(email!)) + "}";

        /// <summary>The status (0 when there was no answer) and the body: parsed JSON, or the text
        /// when it wasn't JSON. Cancelling through the token throws, as .NET expects.</summary>
        async Task<(int, object?)> CallAsync(HttpMethod method, string path, string? json, CancellationToken ct,
            (string Name, string Value)? header = null)
        {
            int status;
            string text;
            try
            {
                using var request = new HttpRequestMessage(method, baseUrl + path);
                request.Headers.TryAddWithoutValidation("Accept", "application/json");
                request.Headers.TryAddWithoutValidation("User-Agent", "signet-license-dotnet/" + Version);
                if (header != null) request.Headers.TryAddWithoutValidation(header.Value.Name, header.Value.Value);
                if (json != null) request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
                status = (int)response.StatusCode;
                text = response.Content == null ? "" : await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception) { return (0, null); } // ponytail: any transport failure is "no answer"
            try { return (status, Json.Parse(text)); }
            catch (FormatException) { return (status, text); }
        }

        static string? Field(object? body, string key) =>
            body is Dictionary<string, object?> m && m.TryGetValue(key, out var v) && v is string s ? s : null;

        static long Now() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        static void Try(Action write)
        {
            try { write(); }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { }
        }

        static LicenseException Refusal(int status, object? body)
        {
            var detail = Field(body, "detail");
            string Or(string fallback) => string.IsNullOrEmpty(detail) ? fallback : detail!;
            if (status == 0) return new LicenseException(0, "Couldn't reach the license server. Try again later.");
            if (status == 429) return new LicenseException(429, Or("Too many attempts. Wait a minute and try again."));
            if (status >= 500) return new LicenseException(status, "The license server is having trouble. Try again later.");
            return new LicenseException(status, Or("The license server refused (" + status.ToString(CultureInfo.InvariantCulture) + ")."));
        }

        static LicenseException Unsaved(Exception e) => new LicenseException(0, "The license file couldn't be written (" + e.Message + ").");
    }
}
