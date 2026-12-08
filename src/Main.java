import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public class Main {

    // Вывод справочной информации
    private static void printHelp() {

        System.out.println(
            "=== ElGamal Digital Signature ==="
        );

        System.out.println(
            "Hash algorithm: SHA-256"
        );

        System.out.println();
        System.out.println("Available commands:");
        System.out.println();

        System.out.println(
            "keygen <bits> <public.key> <private.key>"
        );

        System.out.println(
            "sign <file> <private.key> <signature>"
        );

        System.out.println(
            "verify <file> <public.key> <signature>"
        );

        System.out.println(
            "test"
        );

        System.out.println(
            "help"
        );

        System.out.println(
            "benchmark [repetitions bits...]"
        );
    }

    // Проверка количества аргументов
    private static void requireArgs(
            String[] args, int expected) {

        if (args.length != expected) {
            throw new IllegalArgumentException(
                "Invalid number of arguments"
            );
        }
    }

    // Генерация и сохранение ключевой пары
    private static void keygen(String[] args)
            throws IOException {

        requireArgs(args, 4);

        int bitLength = Integer.parseInt(args[1]);

        Path publicPath = Path.of(args[2])
            .toAbsolutePath().normalize();

        Path privatePath = Path.of(args[3])
            .toAbsolutePath().normalize();

        if (publicPath.equals(privatePath)) {
            throw new IllegalArgumentException(
                "Key files must be different"
            );
        }

        if (Files.exists(publicPath)
                || Files.exists(privatePath)) {

            throw new IOException(
                "Output key file already exists"
            );
        }

        if (bitLength < 2048) {
            System.out.println(
                "WARNING: insecure test key size"
            );
        }

        System.out.println(
            "Generating " + bitLength
            + "-bit key pair..."
        );

        long start = System.nanoTime();

        ElGamal.KeyPair keyPair =
            ElGamal.generateKeyPair(bitLength);

        double elapsed =
            (System.nanoTime() - start)
            / 1_000_000.0;

        FileManager.savePrivateKey(
            privatePath, keyPair.privateKey()
        );

        try {
            FileManager.savePublicKey(
                publicPath, keyPair.publicKey()
            );
        } catch (IOException exception) {

            try {
                Files.deleteIfExists(privatePath);
            } catch (IOException cleanupError) {
                exception.addSuppressed(cleanupError);
            }

            throw exception;
        }

        System.out.println(
            "Key pair generated successfully"
        );

        System.out.println(
            "Public key: " + publicPath
        );

        System.out.println(
            "Private key: " + privatePath
        );

        System.out.printf(
            "Generation time: %.3f ms%n", elapsed
        );
    }

    // Подписание файла
    private static void sign(String[] args)
            throws IOException {

        requireArgs(args, 4);

        Path inputPath = Path.of(args[1]);
        Path keyPath = Path.of(args[2]);
        Path signaturePath = Path.of(args[3]);

        byte[] message =
            FileManager.readFile(inputPath);

        ElGamalPrivateKey privateKey =
            FileManager.loadPrivateKey(keyPath);

        long start = System.nanoTime();

        Signature signature =
            ElGamal.sign(message, privateKey);

        double elapsed =
            (System.nanoTime() - start)
            / 1_000_000.0;

        FileManager.saveSignature(
            signaturePath, signature
        );

        System.out.println(
            "File: " + inputPath
        );

        System.out.println(
            "File size: " + message.length + " bytes"
        );

        System.out.println(
            "SHA-256: " + SHA256.hashHex(message)
        );

        System.out.println(
            "Signature generated successfully"
        );

        System.out.println(
            "Signature file: " + signaturePath
        );

        System.out.printf(
            "Signing time: %.3f ms%n", elapsed
        );
    }

    // Проверка электронной подписи файла
    private static int verify(String[] args)
            throws IOException {

        requireArgs(args, 4);

        Path inputPath = Path.of(args[1]);
        Path keyPath = Path.of(args[2]);
        Path signaturePath = Path.of(args[3]);

        byte[] message =
            FileManager.readFile(inputPath);

        ElGamalPublicKey publicKey =
            FileManager.loadPublicKey(keyPath);

        Signature signature =
            FileManager.loadSignature(signaturePath);

        long start = System.nanoTime();

        boolean valid = ElGamal.verify(
            message, signature, publicKey
        );

        double elapsed =
            (System.nanoTime() - start)
            / 1_000_000.0;

        System.out.println(
            "File: " + inputPath
        );

        System.out.println(
            "File size: " + message.length + " bytes"
        );

        System.out.println(
            "SHA-256: " + SHA256.hashHex(message)
        );

        if (valid) {
            System.out.println(
                "Signature status: VALID"
            );
        } else {
            System.out.println(
                "Signature status: INVALID"
            );
        }

        System.out.printf(
            "Verification time: %.3f ms%n", elapsed
        );

        return valid ? 0 : 1;
    }

    // Обработка команд пользователя
    private static int run(String[] args)
            throws IOException {

        if (args.length == 0) {
            printHelp();
            return 0;
        }

        switch (args[0]) {

            case "keygen":
                keygen(args);
                return 0;

            case "sign":
                sign(args);
                return 0;

            case "verify":
                return verify(args);

            case "test":
                requireArgs(args, 1);
                Tests.main(new String[0]);
                return 0;

            case "help":
                requireArgs(args, 1);
                printHelp();
                return 0;

            case "benchmark":
                Benchmark.main(java.util.Arrays.copyOfRange(args, 1, args.length));
                return 0;

            default:
                throw new IllegalArgumentException(
                    "Unknown command: " + args[0]
                );
        }
    }

    // Точка входа в программу
    public static void main(String[] args) {

        try {

            int exitCode = run(args);
            System.exit(exitCode);

        } catch (IOException
                | IllegalArgumentException
                | UnsupportedOperationException exception) {

            System.err.println(
                "Error: " + exception.getMessage()
            );

            System.err.println(
                "Use 'help' to view available commands"
            );

            System.exit(2);
        }
    }
}
