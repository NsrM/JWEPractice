package org.example.jwe.service;

import org.example.jwe.util.KeyUtil;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.util.Base64URL;
import org.springframework.stereotype.Service;

@Service
public class JweService {

    private final RSAKey rsaKey;
    private final OctetSequenceKey symmetricKey;

    public JweService() throws Exception {
        this.rsaKey = KeyUtil.generateRsaKey();
        this.symmetricKey = KeyUtil.generateSymmetricKey();
    }

    /** RSA-OAEP-256 + A256GCM */
    public String encryptRsaOaep256(String plaintext) throws Exception {
        JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM)
                .keyID(rsaKey.getKeyID())
                .build();

        JWEObject jwe = new JWEObject(header, new Payload(plaintext));

        jwe.encrypt(new RSAEncrypter(rsaKey.toRSAPublicKey()));

        return jwe.serialize();
    }

    public String decryptRsaOaep256(String jweString) throws Exception {
        JWEObject jwe = JWEObject.parse(jweString);
        jwe.decrypt(new RSADecrypter(rsaKey.toRSAPrivateKey()));
        return jwe.getPayload().toString();
    }

    /** RSA-OAEP + A128CBC-HS256 */
    public String encryptRsaOaepLegacy(String plaintext) throws Exception {
        JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP, EncryptionMethod.A128CBC_HS256)
                .keyID(rsaKey.getKeyID())
                .build();

        JWEObject jwe = new JWEObject(header, new Payload(plaintext));
        jwe.encrypt(new RSAEncrypter(rsaKey.toRSAPublicKey()));

        return jwe.serialize();
    }

    public String decryptRsaOaepLegacy(String jweString) throws Exception {
        JWEObject jwe = JWEObject.parse(jweString);
        jwe.decrypt(new RSADecrypter(rsaKey.toRSAPrivateKey()));
        return jwe.getPayload().toString();
    }

    /** Direct encryption (dir) + A256GCM */
    public String encryptDirectA256GCM(String plaintext) throws Exception {
        JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.DIR, EncryptionMethod.A256GCM)
                .keyID(symmetricKey.getKeyID())
                .build();

        JWEObject jwe = new JWEObject(header, new Payload(plaintext));
        jwe.encrypt(new DirectEncrypter(symmetricKey.toSecretKey()));

        return jwe.serialize();
    }

    public String decryptDirectA256GCM(String jweString) throws Exception {
        JWEObject jwe = JWEObject.parse(jweString);
        jwe.decrypt(new DirectDecrypter(symmetricKey.toSecretKey()));
        return jwe.getPayload().toString();
    }
}
