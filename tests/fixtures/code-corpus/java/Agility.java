import java.security.MessageDigest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;

class Agility {
    @Value("${crypto.digest}")
    private String digestName;

    private final Environment env;
    private final String[] rotation = {"SHA-256", "SHA-512"};

    Agility(Environment env) {
        this.env = env;
    }

    MessageDigest spring() throws Exception {
        return MessageDigest.getInstance(digestName); // unresolved origin: configuration
    }

    MessageDigest environment() throws Exception {
        return MessageDigest.getInstance(env.getProperty("crypto.digest")); // unresolved origin: configuration
    }

    MessageDigest system() throws Exception {
        String alg = System.getenv("DIGEST");
        return MessageDigest.getInstance(alg); // unresolved origin: configuration
    }

    MessageDigest picked() throws Exception {
        return MessageDigest.getInstance(this.rotation[0]); // unresolved
    }
}
