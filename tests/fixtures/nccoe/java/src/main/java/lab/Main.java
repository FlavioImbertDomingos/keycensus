package lab;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        byte[] message = "NCCoE lab".getBytes(StandardCharsets.UTF_8);
        KeyPair rsa = RsaExample.generate();
        byte[] back = RsaExample.decrypt(RsaExample.privateKey(rsa.getPrivate().getEncoded()),
                RsaExample.encrypt(RsaExample.publicKey(rsa.getPublic().getEncoded()), message));
        KeyPair ec = EcdsaExample.generate();
        byte[] sig = EcdsaExample.sign(ec.getPrivate(), message);
        boolean ok = EcdsaExample.verify(EcdsaExample.publicKey(ec.getPublic().getEncoded()), message, sig);
        System.out.println(new String(back, StandardCharsets.UTF_8) + " " + ok);
    }
}
