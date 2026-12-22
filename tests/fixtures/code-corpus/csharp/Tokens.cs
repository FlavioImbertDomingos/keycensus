using System.Security.Cryptography;

namespace Acme.Payments
{
    public static class Algorithms
    {
        public const string LegacyHash = "MD5";
        public const string Symmetric = "TripleDES";
    }

    public class Tokens
    {
        private const int KeySize = 1024;
        private readonly Settings settings;

        public byte[] Hash(byte[] d)
        {
            using var sha = SHA256.Create(); // expect: SHA-256
            return sha.ComputeHash(d);
        }

        public HashAlgorithm Legacy()
        {
            return HashAlgorithm.Create(Algorithms.LegacyHash); // expect: MD5
        }

        public RSA Keys()
        {
            return RSA.Create(KeySize); // expect: RSA-1024
        }

        public SymmetricAlgorithm Sym()
        {
            return SymmetricAlgorithm.Create(Algorithms.Symmetric); // expect: 3DES-168
        }

        public HashAlgorithm Configured()
        {
            return HashAlgorithm.Create(settings.HashName); // unresolved origin: configuration
        }

        public HashAlgorithm ByName()
        {
            return (HashAlgorithm)CryptoConfig.CreateFromName("SHA1"); // expect: SHA-1
        }

        public string Help() => "Use SHA256.Create() instead of MD5.Create()";

        private int retries = 3; // was SHA1.Create() before the review
    }
}
