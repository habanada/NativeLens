// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Security.Cryptography;
using System.Text;

namespace NativeLens.NetJson;

// The pure part of the framework crypto for the IL interpreter: key derivation, hashes, HMAC and the block ciphers on bytes that
// are already in the file. Nothing random, no files, no network: a call that would need a random value (a new IV, a random salt)
// is "unsupported", so a result is only ever what the file itself determines. Every size is bounded.

sealed class SymmetricVal
{
    public string Kind = "aes";           // aes, des, tripledes
    public byte[]? Key, IV;
    public int Mode = 1;                  // CipherMode: 1 CBC, 2 ECB
    public int Padding = 2;               // PaddingMode: 1 None, 2 PKCS7, 3 Zeros, 4 ANSIX923, 5 ISO10126
    public int BlockSize = 128;
}

sealed record TransformVal(SymmetricVal Algorithm, bool Encrypt);
sealed record HashVal(HashAlgorithm Impl);
sealed record DeriveVal(Rfc2898DeriveBytes Impl);

static class IlCrypto
{
    public const int MaxIterations = 2_000_000;
    public const int MaxBytes = 16 << 20;

    static Unsupported No(string why) => new("crypto: " + why);

    public static bool IsCryptoType(string type) => type.StartsWith("System.Security.Cryptography.", StringComparison.Ordinal);

    // Returns true when the call was handled (value in result, returns says whether the call leaves a value).
    public static bool Try(string type, string method, string[] parameters, bool isNew, Val[] a, out Val result, out bool returns)
    {
        result = default;
        returns = true;
        object? self = a.Length > 0 ? a[0].O : null;
        bool known = IsCryptoType(type) || self is SymmetricVal or TransformVal or HashVal or DeriveVal;
        if (!known) return false;
        try
        {
            return Dispatch(type, method, parameters, isNew, a, ref result, ref returns);
        }
        catch (CryptographicException e)
        {
            throw No(e.Message);
        }
        catch (ArgumentException e)
        {
            throw No(e.Message);
        }
    }

    static bool Dispatch(string type, string method, string[] parameters, bool isNew, Val[] a, ref Val result, ref bool returns)
    {
        string name = type.Substring(type.LastIndexOf('.') + 1);
        // objects that are made
        if (method == ".ctor" && isNew)
        {
            if (name.StartsWith("Aes", StringComparison.Ordinal) || name.StartsWith("Rijndael", StringComparison.Ordinal))
            { result = new Val(new SymmetricVal { Kind = "aes" }); return true; }
            if (name.StartsWith("TripleDES", StringComparison.Ordinal)) { result = new Val(new SymmetricVal { Kind = "tripledes", BlockSize = 64 }); return true; }
            if (name.StartsWith("DESCryptoServiceProvider", StringComparison.Ordinal)) { result = new Val(new SymmetricVal { Kind = "des", BlockSize = 64 }); return true; }
            if (name == "Rfc2898DeriveBytes")
            {
                byte[] password = a[0].O is string s ? Encoding.UTF8.GetBytes(s) : a[0].O as byte[] ?? throw No("password");
                if (a.Length < 3 || a[1].O is not byte[] salt) throw No("random salt");
                if (a[2].I < 1 || a[2].I > MaxIterations) throw No("iterations");
                result = new Val(new DeriveVal(new Rfc2898DeriveBytes(password, salt, (int)a[2].I, HashAlgorithmName.SHA1)));
                return true;
            }
            var hash = HashFor(name, a.Length > 0 ? a[0].O as byte[] : null);
            if (hash != null) { result = new Val(new HashVal(hash)); return true; }
            return false;
        }
        // static factories
        if (method == "Create" && !isNew && (a.Length == 0 || a[0].O is string))
        {
            if (name == "Aes" || name == "SymmetricAlgorithm" || name == "Rijndael") { result = new Val(new SymmetricVal()); return true; }
            if (name == "TripleDES") { result = new Val(new SymmetricVal { Kind = "tripledes", BlockSize = 64 }); return true; }
            if (name == "DES") { result = new Val(new SymmetricVal { Kind = "des", BlockSize = 64 }); return true; }
            var hash = HashFor(name, null);
            if (hash != null) { result = new Val(new HashVal(hash)); return true; }
            return false;
        }
        if (a.Length > 0 && a[0].O is SymmetricVal sym)
        {
            switch (method)
            {
                case "set_Key": sym.Key = (byte[]?)a[1].O ?? throw No("no key"); returns = false; return true;
                case "set_IV": sym.IV = (byte[]?)a[1].O ?? throw No("no iv"); returns = false; return true;
                case "set_KeySize": returns = false; return true;
                case "set_BlockSize": sym.BlockSize = (int)a[1].I; returns = false; return true;
                case "set_FeedbackSize": returns = false; return true;
                case "set_Mode": sym.Mode = (int)a[1].I; returns = false; return true;
                case "set_Padding": sym.Padding = (int)a[1].I; returns = false; return true;
                case "get_Key": result = new Val(sym.Key ?? throw No("random key")); return true;
                case "get_IV": result = new Val(sym.IV ?? throw No("random iv")); return true;
                case "CreateDecryptor" or "CreateEncryptor":
                {
                    if (a.Length >= 3) { sym.Key = (byte[]?)a[1].O; sym.IV = (byte[]?)a[2].O; }
                    result = new Val(new TransformVal(sym, method == "CreateEncryptor"));
                    return true;
                }
                case "Dispose" or "Clear": returns = false; return true;
                case "GenerateIV" or "GenerateKey": throw No("random value");
            }
            return false;
        }
        if (a.Length > 0 && a[0].O is TransformVal transform)
        {
            switch (method)
            {
                case "TransformFinalBlock":
                {
                    var data = (byte[])a[1].O!;
                    int offset = (int)a[2].I, count = (int)a[3].I;
                    result = new Val(Transform(transform, data.AsSpan(offset, count).ToArray()));
                    return true;
                }
                case "Dispose": returns = false; return true;
            }
            return false;
        }
        if (a.Length > 0 && a[0].O is HashVal hv)
        {
            switch (method)
            {
                case "ComputeHash":
                {
                    var data = (byte[])a[1].O!;
                    result = new Val(a.Length >= 4 ? hv.Impl.ComputeHash(data, (int)a[2].I, (int)a[3].I) : hv.Impl.ComputeHash(data));
                    return true;
                }
                case "set_Key" when hv.Impl is HMAC mac: mac.Key = (byte[])a[1].O!; returns = false; return true;
                case "Dispose" or "Clear": returns = false; return true;
            }
            return false;
        }
        if (a.Length > 0 && a[0].O is DeriveVal derive)
        {
            switch (method)
            {
                case "GetBytes":
                    if (a[1].I < 0 || a[1].I > 1 << 20) throw No("size");
                    result = new Val(derive.Impl.GetBytes((int)a[1].I));
                    return true;
                case "Dispose": returns = false; return true;
            }
            return false;
        }
        return false;
    }

    static HashAlgorithm? HashFor(string name, byte[]? key)
    {
        if (name.StartsWith("HMAC", StringComparison.Ordinal))
        {
            if (key == null) throw No("random hmac key");
            return name switch
            {
                "HMACSHA256" => new HMACSHA256(key), "HMACSHA1" => new HMACSHA1(key), "HMACSHA512" => new HMACSHA512(key),
                "HMACSHA384" => new HMACSHA384(key), "HMACMD5" => new HMACMD5(key), _ => null
            };
        }
        return name switch
        {
            "SHA256" or "SHA256Managed" or "SHA256CryptoServiceProvider" or "SHA256Cng" => SHA256.Create(),
            "SHA1" or "SHA1Managed" or "SHA1CryptoServiceProvider" => SHA1.Create(),
            "SHA512" or "SHA512Managed" or "SHA512CryptoServiceProvider" => SHA512.Create(),
            "SHA384" or "SHA384Managed" or "SHA384CryptoServiceProvider" => SHA384.Create(),
            "MD5" or "MD5CryptoServiceProvider" => MD5.Create(),
            _ => null
        };
    }

    // The whole data in one go (the interpreter turns a CryptoStream into one transform of everything that goes through it).
    public static byte[] Transform(TransformVal transform, byte[] data)
    {
        if (data.Length > MaxBytes) throw No("size");
        var algorithm = transform.Algorithm;
        if (algorithm.Key == null) throw No("no key");
        if (algorithm.BlockSize != (algorithm.Kind == "aes" ? 128 : 64)) throw No("block size");
        using SymmetricAlgorithm impl = algorithm.Kind switch
        {
            "des" => DES.Create(),
            "tripledes" => TripleDES.Create(),
            _ => Aes.Create()
        };
        impl.Key = algorithm.Key;
        if (algorithm.Mode != 2)
        {
            if (algorithm.IV == null) throw No("no iv (a random one would be used)");
            impl.IV = algorithm.IV;
        }
        impl.Mode = algorithm.Mode == 2 ? CipherMode.ECB : CipherMode.CBC;
        impl.Padding = (PaddingMode)algorithm.Padding;
        using var transformer = transform.Encrypt ? impl.CreateEncryptor() : impl.CreateDecryptor();
        return transformer.TransformFinalBlock(data, 0, data.Length);
    }
}
