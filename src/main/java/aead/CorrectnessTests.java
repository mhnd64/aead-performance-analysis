package aead;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Security/correctness test harness (plain main-method harness, so it runs
 * with nothing but the JDK + Bouncy Castle jar — no test framework needed).
 *
 * <p>Scenarios, run for every adapter:
 * <ol>
 *   <li><b>Round-trip</b> at 16 B, 1 KB, 64 KB and 1 MB: decrypt(encrypt(m))
 *       must return m exactly.</li>
 *   <li><b>Wrong key</b>: decryption under a different key must be rejected
 *       by every AEAD scheme. RC4 is expected to NOT reject (it silently
 *       returns garbage) — that is recorded as the known insecure behaviour,
 *       not as a pass of a security property.</li>
 *   <li><b>Ciphertext tampering</b>: flipping one bit of the first
 *       ciphertext byte must be detected by every AEAD scheme. RC4 is
 *       expected to NOT detect it (the flipped bit flips the plaintext bit
 *       silently).</li>
 *   <li><b>Tag tampering</b>: flipping one bit of the last byte (inside the
 *       tag) must be detected by every AEAD scheme. RC4 has no tag, so this
 *       scenario is reported as not applicable.</li>
 * </ol>
 *
 * <p>Exit code 0 means every AEAD security expectation held and RC4 behaved
 * exactly as (insecurely) expected; 1 means something unexpected happened.
 */
public class CorrectnessTests {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        SecureRandom rng = new SecureRandom();
        int[] sizes = {16, 1024, 65_536, 1_048_576};

        for (AeadCipher cipher : BenchmarkRunner.allCiphers()) {
            System.out.println("== " + cipher.name()
                    + " (authenticated=" + cipher.isAuthenticated() + ") ==");
            byte[] key = cipher.generateKey(rng);
            byte[] nonce = cipher.generateNonce(rng);

            // 1. Round-trip at several sizes.
            for (int size : sizes) {
                byte[] plain = new byte[size];
                rng.nextBytes(plain);
                byte[] sealed = cipher.encrypt(key, nonce, plain);
                int expectedLen = size + cipher.tagSizeBytes();
                check(cipher.name() + " round-trip " + size + " B",
                        sealed.length == expectedLen
                                && Arrays.equals(plain, cipher.decrypt(key, nonce, sealed)));
            }

            byte[] plain = new byte[1024];
            rng.nextBytes(plain);
            byte[] sealed = cipher.encrypt(key, nonce, plain);

            // 2. Wrong key.
            byte[] wrongKey = cipher.generateKey(rng);
            if (cipher.isAuthenticated()) {
                check(cipher.name() + " wrong key rejected",
                        throwsOnDecrypt(cipher, wrongKey, nonce, sealed));
            } else {
                byte[] out = cipher.decrypt(wrongKey, nonce, sealed); // must NOT throw
                check(cipher.name() + " wrong key NOT rejected (expected: insecure)",
                        !Arrays.equals(plain, out));
            }

            // 3. Ciphertext tampering (flip one bit in the first byte).
            byte[] tamperedCt = sealed.clone();
            tamperedCt[0] ^= 0x01;
            if (cipher.isAuthenticated()) {
                check(cipher.name() + " ciphertext tampering detected",
                        throwsOnDecrypt(cipher, key, nonce, tamperedCt));
            } else {
                byte[] out = cipher.decrypt(key, nonce, tamperedCt); // must NOT throw
                check(cipher.name() + " ciphertext tampering NOT detected (expected: insecure)",
                        !Arrays.equals(plain, out));
            }

            // 4. Tag tampering (flip one bit in the last byte = inside the tag).
            if (cipher.isAuthenticated()) {
                byte[] tamperedTag = sealed.clone();
                tamperedTag[tamperedTag.length - 1] ^= 0x01;
                check(cipher.name() + " tag tampering detected",
                        throwsOnDecrypt(cipher, key, nonce, tamperedTag));
            } else {
                System.out.println("SKIP " + cipher.name()
                        + " tag tampering — scheme has no authentication tag");
            }
            System.out.println();
        }

        System.out.printf("TEST SUMMARY: %d passed, %d failed%n", passed, failed);
        if (failed > 0) {
            System.exit(1);
        }
        System.out.println("ALL TESTS PASSED");
    }

    private static boolean throwsOnDecrypt(AeadCipher cipher, byte[] key, byte[] nonce, byte[] sealed) {
        try {
            cipher.decrypt(key, nonce, sealed);
            return false;
        } catch (Exception e) {
            return true;
        }
    }

    private static void check(String label, boolean ok) {
        if (ok) {
            passed++;
            System.out.println("PASS " + label);
        } else {
            failed++;
            System.out.println("FAIL " + label);
        }
    }
}
