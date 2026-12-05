package aead;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * RC4 (ARCFOUR) adapter — INSECURE HISTORICAL BASELINE ONLY.
 *
 * <p>RC4 is a stream cipher with no authentication: no tag, no nonce, and
 * decryption that can never fail. A flipped ciphertext bit simply flips the
 * corresponding plaintext bit, undetected. RC4 has been broken for years
 * (keystream biases; prohibited by RFC 7465) and must never be used to
 * protect real data. It is included in this project purely as a historical
 * comparison point, as the project brief requires, to show what a cipher
 * without integrity protection costs — and what it fails to provide.
 *
 * <p>A 128-bit key is used so the key length is comparable with Ascon's.
 * The {@code nonce} argument is ignored.
 */
public class Rc4Cipher implements AeadCipher {

    @Override public String name()           { return "RC4 (insecure baseline)"; }
    @Override public int keySizeBytes()      { return 16; }
    @Override public int nonceSizeBytes()    { return 0; }
    @Override public int tagSizeBytes()      { return 0; }
    @Override public boolean isAuthenticated() { return false; }

    @Override
    public byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("ARCFOUR");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ARCFOUR"));
        return cipher.doFinal(plaintext); // raw ciphertext, no tag
    }

    @Override
    public byte[] decrypt(byte[] key, byte[] nonce, byte[] sealed) throws Exception {
        // Stream-cipher decryption is the same operation as encryption, and
        // it NEVER throws: wrong keys and tampering go completely unnoticed.
        Cipher cipher = Cipher.getInstance("ARCFOUR");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ARCFOUR"));
        return cipher.doFinal(sealed);
    }
}
