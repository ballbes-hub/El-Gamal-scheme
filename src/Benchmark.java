
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;
import java.util.Random;

public final class Benchmark {

    // Количество измерений
    private static final int REPETITIONS = 20;

    // Количество прогревочных итераций
    private static final int WARMUP = 5;

    // Размер данных для первого эксперимента
    private static final int FIXED_SIZE = 1024;

    // Размеры данных для второго эксперимента
    private static final int[] DATA_SIZES = {
        1024,
        10 * 1024,
        100 * 1024,
        1024 * 1024,
        10 * 1024 * 1024
    };

    private static volatile Object sink;

    private Benchmark() {
    }

    // Генерация тестовых данных
    private static byte[] createData(int size) {

        byte[] data = new byte[size];

        new Random(42).nextBytes(data);

        return data;
    }

    // Вычисление медианного времени в мс
    private static double median(long[] values) {

        long[] sorted = values.clone();

        Arrays.sort(sorted);

        int middle = sorted.length / 2;

        if (sorted.length % 2 == 0) {
            return (sorted[middle - 1] / 2.0
                  + sorted[middle] / 2.0)
                  / 1_000_000.0;
        }

        return sorted[middle] / 1_000_000.0;
    }

    // Сохранение отдельного измерения
    private static void saveResult(
            BufferedWriter writer,
            String experiment,
            int bits,
            int bytes,
            String operation,
            int iteration,
            long time)
            throws IOException {

        writer.write(String.format(
            Locale.ROOT,
            "%s,%d,%d,%s,%d,%d,%.6f%n",
            experiment,
            bits,
            bytes,
            operation,
            iteration,
            time,
            time / 1_000_000.0
        ));

        writer.flush();
    }

    // Прогрев JVM перед измерениями
    private static void warmUp(
            byte[] data,
            ElGamal.KeyPair keys) {

        for (int i = 0; i < WARMUP; i++) {

            sink = SHA256.hash(data);

            Signature signature = ElGamal.sign(
                data, keys.privateKey()
            );

            if (!ElGamal.verify(
                    data,
                    signature,
                    keys.publicKey())) {

                throw new IllegalStateException(
                    "Warm-up verification failed"
                );
            }
        }
    }

    // Измерение времени хэширования
    private static long[] benchmarkHash(
            byte[] data,
            int bits,
            BufferedWriter writer)
            throws IOException {

        long[] times = new long[REPETITIONS];

        for (int i = 0; i < REPETITIONS; i++) {

            long start = System.nanoTime();

            byte[] hash = SHA256.hash(data);

            times[i] = System.nanoTime() - start;

            sink = hash;

            saveResult(
                writer, "data_size",
                bits, data.length,
                "SHA256", i + 1, times[i]
            );
        }

        return times;
    }

    // Измерение времени формирования и проверки ЭЦП
    private static double[] benchmarkSignature(
            String experiment,
            byte[] data,
            ElGamal.KeyPair keys,
            BufferedWriter writer)
            throws IOException {

        int bits = keys.publicKey().p().bitLength();

        long[] signTimes = new long[REPETITIONS];
        long[] verifyTimes = new long[REPETITIONS];

        for (int i = 0; i < REPETITIONS; i++) {

            // Формирование подписи
            long start = System.nanoTime();

            Signature signature = ElGamal.sign(
                data, keys.privateKey()
            );

            signTimes[i] = System.nanoTime() - start;

            // Проверка подписи
            start = System.nanoTime();

            boolean valid = ElGamal.verify(
                data,
                signature,
                keys.publicKey()
            );

            verifyTimes[i] =
                System.nanoTime() - start;

            if (!valid) {
                throw new IllegalStateException(
                    "Signature verification failed"
                );
            }

            saveResult(
                writer, experiment,
                bits, data.length,
                "SIGN", i + 1, signTimes[i]
            );

            saveResult(
                writer, experiment,
                bits, data.length,
                "VERIFY", i + 1, verifyTimes[i]
            );
        }

        return new double[] {
            median(signTimes),
            median(verifyTimes)
        };
    }

    // Основной метод исследования производительности
    public static void main(String[] args)
            throws IOException {

        int keyRepetitions = 3;

        int[] keySizes = {
            512, 1024, 2048
        };

        // Возможность изменения параметров эксперимента
        if (args.length > 0) {

            if (args.length < 2) {
                throw new IllegalArgumentException(
                    "Usage: Benchmark <repetitions> <bits...>"
                );
            }

            keyRepetitions = Integer.parseInt(args[0]);

            keySizes = new int[args.length - 1];

            for (int i = 1; i < args.length; i++) {
                keySizes[i - 1] =
                    Integer.parseInt(args[i]);
            }
        }

        if (keyRepetitions < 1) {
            throw new IllegalArgumentException(
                "Repetitions must be positive"
            );
        }

        for (int bits : keySizes) {
            if (bits < 128) {
                throw new IllegalArgumentException(
                    "Bit length must be at least 128"
                );
            }
        }

        Arrays.sort(keySizes);

        Files.createDirectories(Path.of("results"));

        Path resultPath = Files.createTempFile(
            Path.of("results"),
            "benchmark-",
            ".csv"
        );

        System.out.println(
            "=== PERFORMANCE BENCHMARK ==="
        );

        System.out.println(
            "CSV file: " + resultPath
        );

        System.out.println(
            "Java: " + System.getProperty("java.version")
        );

        System.out.println(
            "OS: " + System.getProperty("os.name")
            + " " + System.getProperty("os.version")
        );

        System.out.println(
            "Architecture: "
            + System.getProperty("os.arch")
        );

        System.out.println(
            "Key generation repetitions: "
            + keyRepetitions
        );

        System.out.println(
            "Operation repetitions: " + REPETITIONS
        );

        byte[] fixedData = createData(FIXED_SIZE);

        // Первоначальный прогрев математических операций
        System.out.println("Initial JVM warm-up...");

        ElGamal.KeyPair warmupKeys =
            ElGamal.generateKeyPair(128);

        warmUp(fixedData, warmupKeys);

        ElGamal.KeyPair fixedKeys = null;

        try (BufferedWriter writer =
                Files.newBufferedWriter(resultPath)) {

            writer.write(
                "experiment,bits,bytes,operation,"
                + "iteration,time_ns,time_ms\n"
            );

            writer.flush();

            // ЭКСПЕРИМЕНТ 1
            System.out.println();
            System.out.println(
                "=== EXPERIMENT 1: KEY SIZE ==="
            );

            for (int bits : keySizes) {

                System.out.println();
                System.out.println(
                    "Key size: " + bits + " bits"
                );

                long[] keyTimes =
                    new long[keyRepetitions];

                ElGamal.KeyPair keys = null;

                // Независимая генерация ключевых пар
                for (int i = 0; i < keyRepetitions; i++) {

                    System.out.printf(
                        "Generating key pair %d/%d...%n",
                        i + 1, keyRepetitions
                    );

                    long start = System.nanoTime();

                    keys = ElGamal.generateKeyPair(bits);

                    keyTimes[i] =
                        System.nanoTime() - start;

                    saveResult(
                        writer, "key_size",
                        bits, 0, "KEYGEN",
                        i + 1, keyTimes[i]
                    );

                    System.out.printf(
                        Locale.ROOT,
                        "Generation time: %.6f ms%n",
                        keyTimes[i] / 1_000_000.0
                    );
                }

                warmUp(fixedData, keys);

                double[] signatureTimes =
                    benchmarkSignature(
                        "key_size",
                        fixedData,
                        keys,
                        writer
                    );

                System.out.printf(
                    Locale.ROOT,
                    "Median key generation: %.6f ms%n",
                    median(keyTimes)
                );

                System.out.printf(
                    Locale.ROOT,
                    "Median signing: %.6f ms%n",
                    signatureTimes[0]
                );

                System.out.printf(
                    Locale.ROOT,
                    "Median verification: %.6f ms%n",
                    signatureTimes[1]
                );

                // Для второго эксперимента сохраняем
                // ключевую пару с наибольшей разрядностью
                fixedKeys = keys;
            }

            // ЭКСПЕРИМЕНТ 2
            System.out.println();
            System.out.println(
                "=== EXPERIMENT 2: DATA SIZE ==="
            );

            int fixedBits =
                fixedKeys.publicKey().p().bitLength();

            System.out.println(
                "Fixed key size: " + fixedBits + " bits"
            );

            for (int size : DATA_SIZES) {

                byte[] data = createData(size);

                System.out.println();
                System.out.println(
                    "Data size: " + size + " bytes"
                );

                warmUp(data, fixedKeys);

                long[] hashTimes = benchmarkHash(
                    data, fixedBits, writer
                );

                double[] signatureTimes =
                    benchmarkSignature(
                        "data_size",
                        data,
                        fixedKeys,
                        writer
                    );

                System.out.printf(
                    Locale.ROOT,
                    "Median SHA-256: %.6f ms%n",
                    median(hashTimes)
                );

                System.out.printf(
                    Locale.ROOT,
                    "Median signing: %.6f ms%n",
                    signatureTimes[0]
                );

                System.out.printf(
                    Locale.ROOT,
                    "Median verification: %.6f ms%n",
                    signatureTimes[1]
                );
            }
        }

        System.out.println();
        System.out.println(
            "=== BENCHMARK COMPLETED ==="
        );

        System.out.println(
            "Results saved to: " + resultPath
        );
    }
}
