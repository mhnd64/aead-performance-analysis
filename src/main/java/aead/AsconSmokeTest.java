package aead;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.engines.AsconAEAD128;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Week-1 smoke test for the cryptography final project (Topic 7:
 * Performance Analysis of Modern AEAD Algorithms in Java).
 *
 * Verifies, against Bouncy Castle 1.87, that Ascon-AEAD128 actually works
 * before the design is frozen on it:
 *   1. Round-trip encrypt -> decrypt returns the original plaintext
 *      (16 B, 1 KB, 1 MB).
 *   2. Decryption with a wrong key is rejected — no plaintext released.
 *   3. Flipping one byte of the ciphertext is detected.
 *   4. Flipping one byte of the tag is detected.
 * Also prints the algorithm name/version, key size and nonce size, so the
 * conference paper can cite the exact library version.
 *
 * Parameters (NIST SP 800-232): 128-bit key, 128-bit nonce, 128-bit tag.
 * AAD used here is the fixed string "bench".
 *
 * Run:  mvn -q compile exec:java -Dexec.mainClass=aead.AsconSmokeTest
 * Exit code 0 = all checks passed; 1 = something failed (see output).
 */
public class AsconSmokeTest {

    private static final byte[] AAD = "bench".getBytes(StandardCharsets.UTF_8);
    private static final int MAC_BITS = 128;

    public static void main(String[] args) {
        AsconAEAD128 probe = new AsconAEAD128();
        System.out.println("algorithm: " + probe.getAlgorithmName());
        System.out.println("version:   " + probe.getAlgorithmVersion());
        System.out.println("key bytes: " + probe.getKeyBytesSize()
                + "  nonce bytes: " + probe.getIVBytesSize());

        if (probe.getKeyBytesSize() != 16 || probe.getIVBytesSize() != 16) {
            fail("expected 16-byte key and 16-byte nonce (128-bit each)");
        }

        SecureRandom rng = new SecureRandom();
        byte[] key = new byte[16];
        byte[] nonce = new byte[16];
        rng.nextBytes(key);
        rng.nextBytes(nonce);

        // 1. Round-trip at three sizes.
        for (int size : new int[]{16, 1024, 1024 * 1024}) {
            byte[] plain = new byte[size];
            rng.nextBytes(plain);
            byte[] sealed = encrypt(key, nonce, plain);
            byte[] recovered = null;
            try {
                recovered = decrypt(key, nonce, sealed);
            } catch (InvalidCipherTextException e) {
                fail("round-trip decryption rejected valid data at size " + size);
            }
            if (!Arrays.equals(plain, recovered)) {
                fail("round-trip mismatch at size " + size);
            }
            System.out.println("PASS round-trip " + size + " bytes"
                    + " (sealed length " + sealed.length + ")");
        }

        // 2. Wrong key must be rejected.
        byte[] plain = new byte[64];
        rng.nextBytes(plain);
        byte[] sealed = encrypt(key, nonce, plain);
        byte[] wrongKey = new byte[16];
        rng.nextBytes(wrongKey);
        try {
            decrypt(wrongKey, nonce, sealed);
            fail("wrong key was NOT rejected");
        } catch (InvalidCipherTextException e) {
            System.out.println("PASS wrong key rejected (" + e.getMessage() + ")");
        }

        // 3. One flipped ciphertext byte must be detected.
        byte[] tampered = sealed.clone();
        tampered[0] ^= 0x01;
        try {
            decrypt(key, nonce, tampered);
            fail("tampered ciphertext was NOT detected");
        } catch (InvalidCipherTextException e) {
            System.out.println("PASS tampered ciphertext detected");
        }

        // 4. One flipped tag byte must be detected.
        byte[] tamperedTag = sealed.clone();
        tamperedTag[tamperedTag.length - 1] ^= 0x01;
        try {
            decrypt(key, nonce, tamperedTag);
            fail("tampered tag was NOT detected");
        } catch (InvalidCipherTextException e) {
            System.out.println("PASS tampered tag detected");
        }

        System.out.println("ALL 4 CHECKS PASSED — Ascon-AEAD128 works, design can be frozen.");
    }

    private static byte[] encrypt(byte[] key, byte[] nonce, byte[] plain) {
        AEADCipher cipher = new AsconAEAD128();
        cipher.init(true, new AEADParameters(new KeyParameter(key), MAC_BITS, nonce));
        cipher.processAADBytes(AAD, 0, AAD.length);
        byte[] out = new byte[cipher.getOutputSize(plain.length)];
        int len = cipher.processBytes(plain, 0, plain.length, out, 0);
        try {
            len += cipher.doFinal(out, len); // appends the 16-byte tag
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException("encryption failed", e);
        }
        return Arrays.copyOf(out, len);
    }

    private static byte[] decrypt(byte[] key, byte[] nonce, byte[] sealed)
            throws InvalidCipherTextException {
        AEADCipher cipher = new AsconAEAD128();
        cipher.init(false, new AEADParameters(new KeyParameter(key), MAC_BITS, nonce));
        cipher.processAADBytes(AAD, 0, AAD.length);
        byte[] out = new byte[cipher.getOutputSize(sealed.length)];
        int len = cipher.processBytes(sealed, 0, sealed.length, out, 0);
        len += cipher.doFinal(out, len); // throws if key/tag/ciphertext was tampered with
        return Arrays.copyOf(out, len);
    }

    private static void fail(String message) {
        System.out.println("FAIL " + message);
        System.exit(1);
    }
}
