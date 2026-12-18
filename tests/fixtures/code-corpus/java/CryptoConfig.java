package com.acme.crypto;

public final class CryptoConfig {
    public static final String LEGACY_CIPHER = "DESede/CBC/PKCS5Padding";
    public static final String SIGNING = "SHA1withRSA";
    public static final int RSA_BITS = 1024;

    private CryptoConfig() {
    }
}
