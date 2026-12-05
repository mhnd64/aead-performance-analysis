package aead;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * ChaCha20-Poly1305 adapter using the JDK's built-in JCE provider
 * (available since Java 11), following RFC 8439: 256-bit key, 96-bit
 * random nonce, 128-bit Poly1305 tag appended to the ciphertext.
 *
 * <p>ChaCha20 uses only additions, rotations and XORs, so it stays fast on
 * CPUs without AES instructions — the classic motivation for this scheme.
 */
public class ChaChaCipher implements AeadCipher {

    @Override public String name()           { return "ChaCha20-Poly1305"; }
    @Override public int keySizeBytes()      { return 32; }
    @Override public int nonceSizeBytes()    { return 12; }
    @Override public int tagSizeBytes()      { return 16; }
    @Override public boolean isAuthenticated() { return true; }

    @Override
    public byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(key, "ChaCha20"),
                new IvParameterSpec(nonce));
        cipher.updateAAD(AesGcmCipher.AAD);
        return cipher.doFinal(plaintext); // ciphertext || tag
    }

    @Override
    public byte[] decrypt(byte[] key, byte[] nonce, byte[] sealed) throws Exception {
        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec(key, "ChaCha20"),
                new IvParameterSpec(nonce));
        cipher.updateAAD(AesGcmCipher.AAD);
        // Throws AEADBadTagException if the key is wrong or data was tampered with.
        return cipher.doFinal(sealed);
    }
}
