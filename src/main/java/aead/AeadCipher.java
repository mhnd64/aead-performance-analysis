package aead;

import java.security.SecureRandom;

/**
 * Common contract for every cipher adapter in this project.
 *
 * <p>The three modern algorithms (AES-256-GCM, ChaCha20-Poly1305 and
 * Ascon-AEAD128) are true AEAD schemes: {@link #encrypt} returns the
 * ciphertext with the authentication tag appended, and {@link #decrypt}
 * verifies the tag and throws if the key is wrong or any bit of the
 * ciphertext or tag was modified — no plaintext is released in that case.
 *
 * <p>RC4 is also adapted to this interface so it can be benchmarked side by
 * side, but it is NOT an AEAD scheme: it has no tag ({@link #tagSizeBytes()}
 * returns 0), no nonce, and its {@code decrypt} never throws — which is
 * exactly the historical weakness the security tests demonstrate. RC4 is
 * broken and is included for educational comparison only.
 *
 * <p>All adapters are stateless: a fresh cipher instance is created per
 * operation, mirroring typical stateless API usage. Implementations are
 * therefore safe to share between calls.
 */
public interface AeadCipher {

    /** Human-readable algorithm name, used in reports and the CSV output. */
    String name();

    /** Key length in bytes. */
    int keySizeBytes();

    /** Nonce (IV) length in bytes; 0 for ciphers that take no nonce. */
    int nonceSizeBytes();

    /** Authentication tag length in bytes; 0 when the scheme has no tag. */
    int tagSizeBytes();

    /** Whether this scheme provides authenticated encryption (false = RC4). */
    boolean isAuthenticated();

    /** Generates a fresh random key of {@link #keySizeBytes()} bytes. */
    default byte[] generateKey(SecureRandom rng) {
        byte[] key = new byte[keySizeBytes()];
        rng.nextBytes(key);
        return key;
    }

    /** Generates a fresh random nonce of {@link #nonceSizeBytes()} bytes. */
    default byte[] generateNonce(SecureRandom rng) {
        byte[] nonce = new byte[nonceSizeBytes()];
        rng.nextBytes(nonce);
        return nonce;
    }

    /**
     * Encrypts {@code plaintext}. For AEAD schemes the returned array is
     * {@code ciphertext || tag}; for RC4 it is the raw ciphertext only.
     */
    byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext) throws Exception;

    /**
     * Decrypts data produced by {@link #encrypt}. AEAD schemes throw when
     * the key is wrong or the ciphertext/tag was tampered with; RC4 never
     * throws and silently returns (possibly corrupted) plaintext.
     */
    byte[] decrypt(byte[] key, byte[] nonce, byte[] sealed) throws Exception;
}
