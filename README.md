# Performance Analysis of Modern AEAD Algorithms in Java: AES-GCM, ChaCha20-Poly1305, and Ascon-AEAD128

**Student:** Mohanad R. M. Abumattar — F1D02411002
**Course:** Cryptography and Information Security (MKL1304132), Informatics Engineering, Universitas Mataram
**Project type:** Individual final project (RTM suggested topic #7)

## Objectives

Developers choosing an authenticated-encryption (AEAD) algorithm face conflicting
speed claims, and the right choice depends on data size and platform. This project
builds a controlled Java benchmarking application that:

1. Measures encryption/decryption latency and throughput of three modern AEAD
   algorithms across five data sizes (16 B – 16 MB).
2. Verifies correctness and tamper-detection behaviour with automated tests
   (round-trip, wrong-key, ciphertext/tag tampering).
3. Analyses how performance scales with data size, and what the numbers mean
   for algorithm selection.

RC4 is included **only as a historical, insecure baseline** (the RTM requires a
broken/legacy algorithm to be marked as such): it has no authentication, detects
no tampering, and must never be used to protect real data.

## Algorithms under test

| Algorithm | Provider | Key / nonce / tag | Role |
|---|---|---|---|
| AES-256-GCM | JDK `javax.crypto` | 256-bit key, 96-bit nonce, 128-bit tag | Industry-standard AEAD (NIST SP 800-38D) |
| ChaCha20-Poly1305 | JDK `javax.crypto` (Java 11+) | 256-bit key, 96-bit nonce, 128-bit tag | Software-friendly AEAD (RFC 8439) |
| Ascon-AEAD128 | Bouncy Castle 1.87 | 128-bit key, 128-bit nonce, 128-bit tag | NIST lightweight-cryptography standard (SP 800-232), for constrained/IoT devices |
| RC4 (ARCFOUR) | JDK `javax.crypto` | 128-bit key, no nonce, **no tag** | Historical comparison only — **insecure** |

## Design and architecture

All four ciphers sit behind one common interface, so the benchmark and the
tests treat them identically:

| Class | Responsibility |
|---|---|
| `AeadCipher` (interface) | Contract: `encrypt(key, nonce, plaintext)` → `ciphertext‖tag`; `decrypt(...)` verifies and throws on failure; metadata (key/nonce/tag sizes, `isAuthenticated()`) |
| `AesGcmCipher`, `ChaChaCipher` | Adapters over the JDK JCE provider |
| `AsconCipher` | Adapter over Bouncy Castle `AsconAEAD128` (`org.bouncycastle.crypto.engines`) |
| `Rc4Cipher` | Adapter over JDK `ARCFOUR`; no tag, decryption never throws |
| `BenchmarkRunner` | Warmup iterations, then individually timed repetitions per algorithm × size; mean/median latency and throughput; CSV export; environment record |
| `CorrectnessTests` | Plain main-method test harness: round-trip, wrong-key, ciphertext-tamper and tag-tamper scenarios for every adapter |
| `AsconSmokeTest` | Week-1 API verification for the Bouncy Castle Ascon classes (kept for the record) |
| `Main` | CLI entry point: runs tests, then the benchmark (`--tests-only`, `--bench-only`, `--csv <path>`) |

**Method controls (for fair, reproducible numbers):** the same random plaintext
is used for every algorithm at a given size; a fresh random key and nonce are
generated per algorithm/size set; warmup runs precede timing; each repetition is
timed individually with `System.nanoTime()`; a fresh cipher instance is created
per operation (stateless API usage). Every reported figure in
`results/benchmark_results.csv` is the **median of five complete benchmark runs**
(the five raw runs are kept as `results/run1.csv` … `run5.csv`).

## Threat model (summary)

The adversary can observe, copy, and modify ciphertexts in transit or at rest,
and may attempt decryption with guessed/wrong keys. The defender's keys and
nonces are generated with `SecureRandom`; nonces are never reused with the same
key inside a measurement set. Security goals: confidentiality of the plaintext
and integrity/authenticity of the ciphertext — any modification must be
detected and no plaintext released. Out of scope: side-channel resistance of
the providers, key storage/management, and nonce-misuse scenarios. Under this
model the three AEAD schemes meet the goals (see tests); RC4 fails the
integrity goal completely, which the tests demonstrate.

## Prerequisites

- Java 21 (JDK) — `java -version`
- Either Maven (downloads Bouncy Castle 1.87 from Maven Central, needs internet
  once), **or** just the JDK: the Bouncy Castle jar is bundled in `lib/` so the
  project also builds fully offline.

## Build and run

### Option A — Maven

```bash
mvn -q compile exec:java                 # tests + benchmark, CSV to results/
mvn -q compile exec:java -Dexec.args="--tests-only"
```

### Option B — plain JDK (offline, uses the bundled jar)

```bash
javac -cp lib/bcprov-jdk18on-1.87.jar -d out $(find src -name '*.java')
java -cp out:lib/bcprov-jdk18on-1.87.jar aead.CorrectnessTests   # tests only
java -cp out:lib/bcprov-jdk18on-1.87.jar aead.Main               # tests + benchmark
```

Both routes were verified in the development environment; Option B produced
the results committed in `results/`.

## Testing

`CorrectnessTests` runs 27 checks (full output in `results/test_output.txt`):

| Scenario | AES-256-GCM | ChaCha20-Poly1305 | Ascon-AEAD128 | RC4 |
|---|---|---|---|---|
| Round-trip at 16 B / 1 KB / 64 KB / 1 MB | PASS ×4 | PASS ×4 | PASS ×4 | PASS ×4 |
| Wrong key | Rejected | Rejected | Rejected | **Not rejected** (silently returns garbage) |
| 1-bit ciphertext tampering | Detected | Detected | Detected | **Not detected** (bit flips through to plaintext) |
| 1-bit tag tampering | Detected | Detected | Detected | N/A — no tag exists |

Summary: **27 passed, 0 failed.** Every AEAD scheme released no plaintext for a
wrong key or tampered data; RC4 detected nothing, exactly the weakness that
makes it unusable today.

## Results (measured, not simulated)

Environment (full record in `results/environment.txt`): Temurin OpenJDK
21.0.13, Linux x86-64, 4 vCPUs visible to the JVM, Bouncy Castle 1.87.
Throughput in MB/s (median of five runs; encrypt / decrypt):

| Data size | AES-256-GCM | ChaCha20-Poly1305 | Ascon-AEAD128 | RC4 (insecure) |
|---|---|---|---|---|
| 16 B | 0.20 / 0.37 | 0.33 / 0.41 | 1.11 / 0.55 | 2.34 / 2.16 |
| 1 KB | 14.2 / 26.5 | 22.5 / 19.4 | **91.2 / 88.3** | 76.1 / 71.8 |
| 64 KB | 70.0 / 108.5 | 186.1 / 1451.0 | 117.0 / 150.1 | 225.8 / 156.6 |
| 1 MB | 292.9 / 835.7 | 1292.9 / 696.4 | 145.4 / 182.6 | 265.6 / 266.6 |
| 16 MB | **1938.0 / 2483.6** | 925.2 / 1669.1 | 185.7 / 188.1 | 255.9 / 249.9 |

At 16 B the figures are dominated by per-call overhead, so latency is the
meaningful metric there (median per call, µs): AES-GCM 22.0 enc / 14.9 dec,
ChaCha20-Poly1305 12.6 / 9.3, Ascon-AEAD128 5.7 / 3.6, RC4 6.0 / 6.0.
See `results/throughput_chart.png` for the scaling curves.

**Reading the results:** AES-GCM is fastest on bulk data on this machine
(hardware AES support), ChaCha20-Poly1305 is second and stays strong without
relying on AES instructions, and Ascon-AEAD128 is the slowest in bulk
(~186 MB/s) but the most consistent across sizes and the cheapest per call at
small sizes — the profile expected of a lightweight design for constrained
devices rather than a bulk-throughput contender. RC4's flat ~250 MB/s buys no
integrity at all.

## Limitations

- Micro-benchmarks on a shared virtualised CPU show run-to-run variance;
  medians of five runs are reported to reduce it, and absolute values will
  differ on other hardware. Relative ordering at 16 MB was stable across runs.
- The decryption loop reuses one sealed buffer (cache-resident), while
  encryption writes a fresh output buffer per call; this may contribute to the
  encrypt/decrypt asymmetry observed for the JDK ChaCha20-Poly1305 provider.
- Adapters create a fresh cipher instance per operation; applications that
  reuse initialised ciphers may see higher small-input throughput.

## Repository layout

```
src/main/java/aead/   Java sources (adapters, benchmark, tests harness, Main)
lib/                  Bouncy Castle 1.87 jar (offline builds)
results/              benchmark_results.csv (median of 5 runs), run1..run5.csv,
                      environment.txt, test_output.txt, throughput_chart.png
pom.xml               Maven build (Bouncy Castle dependency, exec plugin)
```

## AI-assistance disclosure

In line with the course's RTM requirement, this is disclosed plainly: an AI
assistant (Claude, by Anthropic) was used as an aid in this project — for code
scaffolding and drafting, for verifying the Bouncy Castle Ascon-AEAD128 API
against the official 1.87 documentation, and for drafting documentation and
the accompanying paper. All benchmark figures were produced by actually
running the code in the recorded environment; the design decisions, testing
scenarios, and final responsibility for the submitted work are the student's.

## References

1. NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, 2007.
2. Y. Nir, A. Langley, RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols*, 2018.
3. NIST SP 800-232, *Ascon-Based Lightweight Cryptography Standards for Constrained Devices*, 2025.
4. C. Dobraunig et al., *Ascon v1.2* (NIST LWC submission), 2021.
5. Bouncy Castle, *bcprov-jdk18on 1.87 documentation — AsconAEAD128*.
6. Oracle, *Java Security Developer's Guide — Cipher (ChaCha20-Poly1305, AES/GCM)*, JDK 21.
7. RFC 7465, *Prohibiting RC4 Cipher Suites*, 2015.
