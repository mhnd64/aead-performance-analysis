package aead;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Micro-benchmark runner for the AEAD adapters.
 *
 * <p>Method (kept identical for every algorithm so the numbers are
 * comparable):
 * <ul>
 *   <li>The same random plaintext is used for every algorithm at a given
 *       data size.</li>
 *   <li>A fresh random key and nonce are generated per algorithm/size set
 *       and reused across that set's repetitions.</li>
 *   <li>Warmup iterations run first (untimed) so the JIT compiler and CPU
 *       caches reach steady state; then each measured repetition encrypts
 *       (or decrypts) the whole buffer once and is timed individually with
 *       {@link System#nanoTime()}.</li>
 *   <li>Reported figures are the mean and median per-operation latency and
 *       the throughput derived from the total measured time.</li>
 *   <li>Small inputs get many repetitions (their per-call time is tiny),
 *       large inputs few; warmup counts scale the same way.</li>
 * </ul>
 *
 * <p>Results are written to a CSV file with the columns:
 * {@code algorithm,data_size_bytes,operation,repetitions,total_time_ms,
 * mean_latency_us,median_latency_us,throughput_MBps}.
 */
public class BenchmarkRunner {

    /** Data sizes required by the project brief: 16 B, 1 KB, 64 KB, 1 MB, 16 MB. */
    public static final int[] DATA_SIZES = {16, 1024, 65_536, 1_048_576, 16_777_216};

    /** All ciphers under test, in report order. */
    public static List<AeadCipher> allCiphers() {
        return List.of(new AesGcmCipher(), new ChaChaCipher(), new AsconCipher(), new Rc4Cipher());
    }

    /** Measured repetitions per data size (index-aligned with DATA_SIZES). */
    private static int repetitionsFor(int size) {
        if (size <= 16)        return 2_000;
        if (size <= 1_024)     return 1_000;
        if (size <= 65_536)    return 200;
        if (size <= 1_048_576) return 50;
        return 10;
    }

    /** Warmup repetitions per data size (index-aligned with DATA_SIZES). */
    private static int warmupFor(int size) {
        if (size <= 16)        return 200;
        if (size <= 1_024)     return 100;
        if (size <= 65_536)    return 20;
        if (size <= 1_048_576) return 5;
        return 3;
    }

    /** One row of the results CSV. */
    public record Result(String algorithm, int sizeBytes, String operation, int repetitions,
                         double totalTimeMs, double meanLatencyUs, double medianLatencyUs,
                         double throughputMBps) {
        String toCsv() {
            return String.format(java.util.Locale.ROOT,
                    "%s,%d,%s,%d,%.3f,%.3f,%.3f,%.2f",
                    algorithm, sizeBytes, operation, repetitions,
                    totalTimeMs, meanLatencyUs, medianLatencyUs, throughputMBps);
        }
    }

    /**
     * Runs the full benchmark (every cipher x every size x encrypt/decrypt)
     * and returns the result rows. Progress is printed to stdout.
     */
    public List<Result> runAll() throws Exception {
        SecureRandom rng = new SecureRandom();
        List<Result> results = new ArrayList<>();

        for (int size : DATA_SIZES) {
            // One shared plaintext per size, identical for every algorithm.
            byte[] plaintext = new byte[size];
            rng.nextBytes(plaintext);

            for (AeadCipher cipher : allCiphers()) {
                byte[] key = cipher.generateKey(rng);
                byte[] nonce = cipher.generateNonce(rng);
                int warmup = warmupFor(size);
                int reps = repetitionsFor(size);

                // Warmup: untimed, results discarded (also produces the
                // sealed buffer used by the decryption benchmark).
                byte[] sealed = null;
                for (int i = 0; i < warmup; i++) {
                    sealed = cipher.encrypt(key, nonce, plaintext);
                }
                // Sanity: never benchmark a cipher that fails its own round-trip.
                if (!Arrays.equals(plaintext, cipher.decrypt(key, nonce, sealed))) {
                    throw new IllegalStateException("round-trip failed for " + cipher.name());
                }

                long[] encTimes = new long[reps];
                for (int i = 0; i < reps; i++) {
                    long t0 = System.nanoTime();
                    sealed = cipher.encrypt(key, nonce, plaintext);
                    encTimes[i] = System.nanoTime() - t0;
                }
                results.add(summarise(cipher.name(), size, "encrypt", encTimes));

                long[] decTimes = new long[reps];
                for (int i = 0; i < reps; i++) {
                    long t0 = System.nanoTime();
                    cipher.decrypt(key, nonce, sealed);
                    decTimes[i] = System.nanoTime() - t0;
                }
                results.add(summarise(cipher.name(), size, "decrypt", decTimes));

                System.out.printf(java.util.Locale.ROOT,
                        "done %-24s %8d bytes%n", cipher.name(), size);
            }
        }
        return results;
    }

    private static Result summarise(String algorithm, int size, String operation, long[] nanos) {
        long total = 0;
        for (long n : nanos) total += n;
        long[] sorted = nanos.clone();
        Arrays.sort(sorted);
        double medianNs = (sorted.length % 2 == 1)
                ? sorted[sorted.length / 2]
                : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2.0;
        double totalMs = total / 1_000_000.0;
        double meanUs = (total / (double) nanos.length) / 1_000.0;
        double throughput = (size * (double) nanos.length) / (total / 1_000_000_000.0) / 1_000_000.0;
        return new Result(algorithm, size, operation, nanos.length,
                totalMs, meanUs, medianNs / 1_000.0, throughput);
    }

    /** Writes the results to {@code path} as CSV (parent dirs created). */
    public static void writeCsv(List<Result> results, Path path) throws IOException {
        Files.createDirectories(path.toAbsolutePath().getParent());
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(path, StandardCharsets.UTF_8))) {
            out.println("algorithm,data_size_bytes,operation,repetitions,total_time_ms,"
                    + "mean_latency_us,median_latency_us,throughput_MBps");
            for (Result r : results) {
                out.println(r.toCsv());
            }
        }
    }

    /** Environment record, written next to the CSV for reproducibility. */
    public static String environmentInfo() {
        Runtime rt = Runtime.getRuntime();
        return String.join(System.lineSeparator(),
                "java.version=" + System.getProperty("java.version"),
                "java.vendor=" + System.getProperty("java.vendor"),
                "os.name=" + System.getProperty("os.name"),
                "os.arch=" + System.getProperty("os.arch"),
                "os.version=" + System.getProperty("os.version"),
                "availableProcessors=" + rt.availableProcessors(),
                "maxMemoryMB=" + (rt.maxMemory() / (1024 * 1024)),
                "bouncycastle=bcprov-jdk18on 1.87 (Ascon-AEAD128 only; other ciphers use the JDK provider)");
    }
}
