package aead;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

/**
 * AES-256-GCM adapter using the JDK's built-in JCE provider.
 *
 * <p>Parameters follow NIST SP 800-38D: 256-bit key, 96-bit random nonce,
 * 128-bit authentication tag. The fixed AAD string is fed before the data so
 * the measurement is comparable with the Ascon adapter (which uses the same
 * AAD); AAD is authenticated but not encrypted.
 */
public class AesGcmCipher implements AeadCipher {

    /** Associated data authenticated (not encrypted) with every message. */
    static final byte[] AAD = "bench".getBytes(StandardCharsets.UTF_8);

    private static final int TAG_BITS = 128;

    @Override public String name()           { return "AES-256-GCM"; }
    @Override public int keySizeBytes()      { return 32; }
    @Override public int nonceSizeBytes()    { return 12; }
    @Override public int tagSizeBytes()      { return TAG_BITS / 8; }
    @Override public boolean isAuthenticated() { return true; }

    @Override
    public byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(AAD);
        return cipher.doFinal(plaintext); // ciphertext || tag
    }

    @Override
    public byte[] decrypt(byte[] key, byte[] nonce, byte[] sealed) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(AAD);
        // Throws AEADBadTagException if the key is wrong or data was tampered with.
        return cipher.doFinal(sealed);
    }
}
