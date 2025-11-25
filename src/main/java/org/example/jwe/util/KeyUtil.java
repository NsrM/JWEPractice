package org.example.jwe.util;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.*;

public class KeyUtil {

    public static RSAKey generateRsaKey() throws Exception {
        return new RSAKeyGenerator(2048)
                .keyID("rsa-key")
                .generate();
    }

    public static OctetSequenceKey generateSymmetricKey() throws Exception {
        return new OctetSequenceKeyGenerator(256) // 256-bit for A256GCM
                .keyID("sym-key")
                .generate();
    }
}
