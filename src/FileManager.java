import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Set;

public final class FileManager {

    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;

    private FileManager() {
    }

    // Чтение содержимого подписываемого файла
    public static byte[] readFile(Path path)
            throws IOException {

        return Files.readAllBytes(path);
    }

    // Формирование строки с параметром
    private static String field(
            String name, BigInteger value) {

        return name + "=" + value.toString(16) + "\n";
    }

    // Запись текстовых данных в новый файл
    private static void writeFile(
            Path path, String content)
            throws IOException {

        Files.writeString(
            path,
            content,
            StandardCharsets.US_ASCII,
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE
        );
    }

    // Чтение параметров из файла
    private static BigInteger[] readFields(
            Path path, String... names)
            throws IOException {

        List<String> lines = Files.readAllLines(
            path, StandardCharsets.US_ASCII
        );

        if (lines.size() != names.length) {
            throw new IOException(
                "Invalid number of fields: " + path
            );
        }

        BigInteger[] values =
            new BigInteger[names.length];

        for (int i = 0; i < names.length; i++) {

            String prefix = names[i] + "=";
            String line = lines.get(i);

            if (!line.startsWith(prefix)) {
                throw new IOException(
                    "Expected field: " + names[i]
                );
            }

            String value =
                line.substring(prefix.length());

            if (!value.matches("[0-9a-fA-F]+")) {
                throw new IOException(
                    "Invalid hexadecimal value: "
                    + names[i]
                );
            }

            values[i] = new BigInteger(value, 16);
        }

        return values;
    }

    // Проверка параметров криптосистемы
    private static void validateParameters(
            BigInteger p, BigInteger g)
            throws IOException {

        if (p.bitLength() < 128
                || !p.testBit(0)) {

            throw new IOException("Invalid modulus");
        }

        BigInteger q =
            p.subtract(ONE).divide(TWO);

        if (!MathUtils.isPrime(p)
                || !MathUtils.isPrime(q)) {

            throw new IOException(
                "Modulus must be a safe prime"
            );
        }

        if (g.compareTo(TWO) < 0
                || g.compareTo(p.subtract(TWO)) > 0
                || g.modPow(TWO, p).equals(ONE)
                || g.modPow(q, p).equals(ONE)) {

            throw new IOException(
                "Invalid primitive root"
            );
        }
    }

    // Сохранение открытого ключа
    public static void savePublicKey(
            Path path, ElGamalPublicKey key)
            throws IOException {

        String content =
              field("p", key.p())
            + field("g", key.g())
            + field("y", key.y());

        writeFile(path, content);
    }

    // Загрузка открытого ключа
    public static ElGamalPublicKey loadPublicKey(
            Path path) throws IOException {

        BigInteger[] values =
            readFields(path, "p", "g", "y");

        BigInteger p = values[0];
        BigInteger g = values[1];
        BigInteger y = values[2];

        validateParameters(p, g);

        if (y.compareTo(TWO) < 0
                || y.compareTo(p) >= 0) {

            throw new IOException(
                "Invalid public component"
            );
        }

        return new ElGamalPublicKey(p, g, y);
    }

    // Сохранение закрытого ключа
    public static void savePrivateKey(
            Path path, ElGamalPrivateKey key)
            throws IOException {

        String content =
              field("p", key.p())
            + field("g", key.g())
            + field("x", key.x());

        // Права доступа: чтение и запись
        // только для владельца файла
        var permissions =
            PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString(
                    "rw-------"
                )
            );

        try (var channel = Files.newByteChannel(
                path,
                Set.of(
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE
                ),
                permissions)) {

            ByteBuffer buffer = ByteBuffer.wrap(
                content.getBytes(
                    StandardCharsets.US_ASCII
                )
            );

            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
        }
    }

    // Загрузка закрытого ключа
    public static ElGamalPrivateKey loadPrivateKey(
            Path path) throws IOException {

        BigInteger[] values =
            readFields(path, "p", "g", "x");

        BigInteger p = values[0];
        BigInteger g = values[1];
        BigInteger x = values[2];

        validateParameters(p, g);

        if (x.compareTo(ONE) < 0
                || x.compareTo(p.subtract(TWO)) > 0) {

            throw new IOException(
                "Invalid private component"
            );
        }

        return new ElGamalPrivateKey(p, g, x);
    }

    // Сохранение электронной подписи
    public static void saveSignature(
            Path path, Signature signature)
            throws IOException {

        String content =
              field("r", signature.r())
            + field("s", signature.s());

        writeFile(path, content);
    }

    // Загрузка электронной подписи
    public static Signature loadSignature(
            Path path) throws IOException {

        BigInteger[] values =
            readFields(path, "r", "s");

        return new Signature(
            values[0], values[1]
        );
    }
}
