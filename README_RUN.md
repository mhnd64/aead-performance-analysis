# Ascon smoke test — how to run (Week 1, cryptography final project)

## What this is

A runnable Maven project that performs the four smoke checks from
`Ascon_Verification_Week1.md` against Bouncy Castle 1.87:

1. Round-trip encrypt → decrypt (16 B, 1 KB, 1 MB)
2. Wrong key rejected
3. One flipped ciphertext byte detected
4. One flipped tag byte detected

It also prints the algorithm name/version and the key/nonce sizes, for the paper.

## Prerequisites (on your machine)

- Java 11 or newer (`java -version`)
- Maven (`mvn -version`) — or use your IDE's Maven support
- Internet, once, so Maven can download Bouncy Castle 1.87

## Run it

From inside this `aead-benchmark/` folder:

```
mvn -q compile exec:java -Dexec.mainClass=aead.AsconSmokeTest
```

Expected ending line:

```
ALL 4 CHECKS PASSED — Ascon-AEAD128 works, design can be frozen.
```

## If it fails

- `Could not find artifact org.bouncycastle:bcprov-jdk18on:1.87` — no internet
  or Maven Central blocked; retry with internet, or download the jar manually.
- `ClassNotFoundException` / compile error naming `AsconAEAD128` — check the
  dependency really resolved to 1.87 (`mvn dependency:tree`).
- Any `FAIL ...` line — copy the whole output and send it to Muse; do not
  start writing the cipher adapters until this passes.

## What this does NOT prove yet

- This checks Ascon only. AES-GCM and ChaCha20-Poly1305 (JDK built-ins) and
  the benchmark runner are the next Week-1 steps, after the lecturer approves
  Topic 7 and this smoke test passes.
- The code was written from the official BC 1.87 API docs
  (`org.bouncycastle.crypto.engines.AsconAEAD128`: `init`, `processAADBytes`,
  `processBytes`, `doFinal`, `getOutputSize`, `getAlgorithmName`,
  `getAlgorithmVersion`, `getKeyBytesSize`, `getIVBytesSize`).

## Verified run (Muse's VM, 2026-12-03)

Compiled and run by Muse with Temurin JDK 21 and `bcprov-jdk18on-1.87.jar`
(direct `javac`/`java`, no Maven). Three compile errors in the first draft
were found and fixed: the `AEADCipher` interface lives in
`org.bouncycastle.crypto.modes` (not `org.bouncycastle.crypto`); the probe
must be typed as the concrete `AsconAEAD128` class for
`getAlgorithmVersion`/`getKeyBytesSize`/`getIVBytesSize`; and the round-trip
decrypt call needs a `try/catch` for `InvalidCipherTextException`. Actual
output:

```
algorithm: Ascon-AEAD128
version:   v1.3
key bytes: 16  nonce bytes: 16
PASS round-trip 16 bytes (sealed length 32)
PASS round-trip 1024 bytes (sealed length 1040)
PASS round-trip 1048576 bytes (sealed length 1048592)
PASS wrong key rejected (Ascon-AEAD128 mac does not match)
PASS tampered ciphertext detected
PASS tampered tag detected
ALL 4 CHECKS PASSED — Ascon-AEAD128 works, design can be frozen.
```

Still run it once on your own machine so the repository's results evidence
comes from your environment, as the paper requires.
