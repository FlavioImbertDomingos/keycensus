import java.security.MessageDigest;
import javax.crypto.Cipher;

class Locals {
    Cipher legacy(int kind) throws Exception {
        String transformation;
        switch (kind) {
            case 1:
                transformation = "DES/CBC/PKCS5Padding";
                break;
            default:
                transformation = "AES/CBC/PKCS5Padding";
                break;
        }
        return Cipher.getInstance(transformation); // expect: DES-56/CBC, AES/CBC
    }

    MessageDigest chosen(String requested) throws Exception {
        String name = "SHA-256";
        if (requested != null) {
            name = requested;
        }
        return MessageDigest.getInstance(name); // unresolved
    }
}
