using System.Security.Cryptography;

namespace Acme.Payments
{
    public class Locals
    {
        public RSA Signing() => RSA.Create(keySizeInBits: 2048); // expect: RSA-2048

        public byte[] Sign(RSA rsa, byte[] data)
        {
            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // expect: RSA, SHA-256
        }

        public bool IsWeak(HashAlgorithmName name)
        {
            return name == HashAlgorithmName.SHA1;
        }

        public HashAlgorithm ByName(bool legacy)
        {
            string name = legacy ? "MD5" : "SHA256";
            return HashAlgorithm.Create(name); // expect: MD5, SHA-256
        }
    }
}
