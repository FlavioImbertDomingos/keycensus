package com.acme.payments;

import com.acme.crypto.CryptoConfig;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;

public class PaymentCrypto {
    private static final String TRANSFORMATION = "AES/ECB/PKCS5Padding";
    private static final String DIGEST = "MD5";
    private final String configured;

    public PaymentCrypto(String configured) {
        this.configured = configured;
    }

    Cipher direct() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding"); // expect: AES/GCM
    }

    Cipher viaConstant() throws Exception {
        return Cipher.getInstance(TRANSFORMATION); // expect: AES/ECB
    }

    Cipher viaOtherClass() throws Exception {
        return Cipher.getInstance(CryptoConfig.LEGACY_CIPHER); // expect: 3DES-168/CBC
    }

    byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance(DIGEST).digest(data); // expect: MD5
    }

    KeyPair keys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: RSA-1024
        kpg.initialize(CryptoConfig.RSA_BITS);
        return kpg.generateKeyPair();
    }

    static Cipher cipherFor(String transformation) throws Exception {
        return Cipher.getInstance(transformation);
    }

    Cipher legacy() throws Exception {
        return cipherFor("DES/ECB/PKCS5Padding"); // expect: DES-56/ECB
    }

    Signature signer() throws Exception {
        return Signature.getInstance(CryptoConfig.SIGNING); // expect: RSA, SHA-1
    }

    Cipher fromConfig() throws Exception {
        return Cipher.getInstance(configured); // unresolved
    }

    Cipher throughLocal() throws Exception {
        String t = TRANSFORMATION;
        return Cipher.getInstance(t); // expect: AES/ECB unresolved
    }

    String help() {
        return "Use Cipher.getInstance(AES/GCM/NoPadding), never MessageDigest.getInstance(\"MD5\")";
    }

    /* Old code, removed in 2024:
       Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
    */
    int retries = 3; // was MessageDigest.getInstance("SHA-1") before the PCI review
}
