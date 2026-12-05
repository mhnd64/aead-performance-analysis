package aead;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AsconAEAD128;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * Ascon-AEAD128 adapter using Bouncy Castle 1.87
 * ({@code org.bouncycastle.crypto.engines.AsconAEAD128}).
 *
 * <p>Ascon is the winner of the NIST Lightweight Cryptography competition
 * and is standardised in NIST SP 800-232 for resource-constrained devices.
 * Parameters: 128-bit key, 128-bit nonce, 128-bit tag. The output format is
 * {@code ciphertext || tag}, matching the other adapters.
 */
public class AsconCipher implements AeadCipher {

    private static final int MAC_BITS = 128;

    @Override public String name()           { return "Ascon-AEAD128"; }
    @Override public int keySizeBytes()      { return 16; }
    @Override public int nonceSizeBytes()    { return 16; }
    @Override public int tagSizeBytes()      { return MAC_BITS / 8; }
    @Override public boolean isAuthenticated() { return true; }

    @Override
    public byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext) {
        AEADCipher cipher = new AsconAEAD128();
        cipher.init(true, new AEADParameters(new KeyParameter(key), MAC_BITS, nonce));
        cipher.processAADBytes(AesGcmCipher.AAD, 0, AesGcmCipher.AAD.length);
        byte[] out = new byte[cipher.getOutputSize(plaintext.length)];
        int len = cipher.processBytes(plaintext, 0, plaintext.length, out, 0);
        try {
            len += cipher.doFinal(out, len); // appends the 16-byte tag
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException("Ascon encryption failed", e);
        }
        return Arrays.copyOf(out, len);
    }

    @Override
    public byte[] decrypt(byte[] key, byte[] nonce, byte[] sealed)
            throws InvalidCipherTextException {
        AEADCipher cipher = new AsconAEAD128();
        cipher.init(false, new AEADParameters(new KeyParameter(key), MAC_BITS, nonce));
        cipher.processAADBytes(AesGcmCipher.AAD, 0, AesGcmCipher.AAD.length);
        byte[] out = new byte[cipher.getOutputSize(sealed.length)];
        int len = cipher.processBytes(sealed, 0, sealed.length, out, 0);
        len += cipher.doFinal(out, len); // throws if key/tag/ciphertext was tampered with
        return Arrays.copyOf(out, len);
    }
}
