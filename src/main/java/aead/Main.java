package aead;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Entry point for the AEAD performance-analysis application.
 *
 * <p>Usage:
 * <pre>
 *   java aead.Main                 run the security tests, then the benchmark
 *   java aead.Main --tests-only    run only the security tests
 *   java aead.Main --bench-only    run only the benchmark
 *   java aead.Main --csv &lt;path&gt;    where to write the results CSV
 *                                  (default: results/benchmark_results.csv)
 * </pre>
 *
 * <p>The benchmark writes its CSV plus an {@code environment.txt} record
 * (Java version, OS, CPU count) next to it, so published numbers can always
 * be traced to the machine that produced them.
 */
public class Main {

    public static void main(String[] args) throws Exception {
        boolean testsOnly = false;
        boolean benchOnly = false;
        Path csvPath = Path.of("results", "benchmark_results.csv");

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--tests-only" -> testsOnly = true;
                case "--bench-only" -> benchOnly = true;
                case "--csv" -> csvPath = Path.of(args[++i]);
                default -> {
                    System.err.println("unknown argument: " + args[i]);
                    System.exit(2);
                }
            }
        }

        if (!benchOnly) {
            System.out.println("--- security tests ---");
            CorrectnessTests.main(new String[0]); // exits non-zero on failure
            System.out.println();
        }

        if (!testsOnly) {
            System.out.println("--- benchmark ---");
            System.out.println(BenchmarkRunner.environmentInfo());
            System.out.println();
            List<BenchmarkRunner.Result> results = new BenchmarkRunner().runAll();
            BenchmarkRunner.writeCsv(results, csvPath);
            Path envPath = csvPath.resolveSibling("environment.txt");
            Files.createDirectories(envPath.toAbsolutePath().getParent());
            Files.writeString(envPath, BenchmarkRunner.environmentInfo() + System.lineSeparator());
            System.out.println("results written to " + csvPath);
            System.out.println("environment written to " + envPath);
        }
    }
}
