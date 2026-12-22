using System;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;

class Agility
{
    private readonly IConfiguration _configuration;
    private readonly string[] _rotation = { "SHA256", "SHA512" };

    public Agility(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public HashAlgorithm FromConfig() => HashAlgorithm.Create(_configuration["Crypto:Hash"]); // unresolved origin: configuration

    public HashAlgorithm FromEnv()
    {
        var hashName = Environment.GetEnvironmentVariable("HASH");
        return HashAlgorithm.Create(hashName); // unresolved origin: configuration
    }

    public HashAlgorithm FromList() => HashAlgorithm.Create(_rotation[0]); // unresolved
}
