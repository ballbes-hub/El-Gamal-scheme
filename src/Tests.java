import java.nio.charset.StandardCharsets;
import java.math.BigInteger;

public class Tests {

    private static int passed = 0;
    private static int failed = 0;

    private static void testSHA256(
            String name,
            String message,
            String expected) {

        byte[] data = message.getBytes(
            StandardCharsets.UTF_8
        );

        String actual = SHA256.hashHex(data);

        boolean success = expected.equals(actual);

        System.out.println("Test: " + name);
        System.out.println("Expected: " + expected);
        System.out.println("Actual:   " + actual);

        if (success) {
            passed++;
            System.out.println("Result: PASS");
        } else {
            failed++;
            System.out.println("Result: FAIL");
        }

        System.out.println();
    }

    public static void runSHA256Tests() {

        passed = 0;
        failed = 0;

        System.out.println("=== SHA-256 TESTS ===");
        System.out.println();

        testSHA256(
            "Empty message",
            "",
            "e3b0c44298fc1c149afbf4c8996fb924"
          + "27ae41e4649b934ca495991b7852b855"
        );

        testSHA256(
            "abc",
            "abc",
            "ba7816bf8f01cfea414140de5dae2223"
          + "b00361a396177a9cb410ff61f20015ad"
        );

        testSHA256(
            "hello",
            "hello",
            "2cf24dba5fb0a30e26e83b2ac5b9e29e"
          + "1b161e5c1fa7425e73043362938b9824"
        );

        testSHA256(
            "55 bytes",
            "a".repeat(55),
            "9f4390f8d30c2dd92ec9f095b65e2b9a"
          + "e9b0a925a5258e241c9f1e910f734318"
        );

        testSHA256(
            "56 bytes",
            "a".repeat(56),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f"
          + "590ce20f1bde7090ef7970686ec6738a"
        );

        testSHA256(
            "63 bytes",
            "a".repeat(63),
            "7d3e74a05d7db15bce4ad9ec0658ea98"
          + "e3f06eeecf16b4c6fff2da457ddc2f34"
        );

        testSHA256(
            "64 bytes",
            "a".repeat(64),
            "ffe054fe7ae0cb6dc65c3af9b61d5209"
          + "f439851db43d0ba5997337df154668eb"
        );

        testSHA256(
            "65 bytes",
            "a".repeat(65),
            "635361c48bb9eab14198e76ea8ab7f1a"
          + "41685d6ad62aa9146d301d4f17eb0ae0"
        );

        testSHA256(
            "One million characters",
            "a".repeat(1_000_000),
            "cdc76e5c9914fb9281a1c7e284d73e67"
          + "f1809a48a497200e046d39ccc7112cd0"
        );

        System.out.println("====================");
        System.out.println("Passed: " + passed);
        System.out.println("Failed: " + failed);
        System.out.println("Total:  " + (passed + failed));

        if (failed > 0) {
            throw new AssertionError(
                "SHA-256 tests failed"
            );
        }
    }



private static void checkMath(
        String name, boolean condition) {

    System.out.println(
        name + ": " + (condition ? "PASS" : "FAIL")
    );

    if (!condition) {
        throw new AssertionError(name);
    }
}

public static void runMathTests() {

    System.out.println();
    System.out.println("=== MATH UTILS TESTS ===");
    System.out.println();

    BigInteger one = BigInteger.ONE;
    BigInteger two = BigInteger.TWO;

    // Проверка простых чисел
    int[] primes = {
        2, 3, 5, 7, 11, 23, 97, 101, 997, 65537
    };

    for (int n : primes) {
        checkMath(
            "Prime " + n,
            MathUtils.isPrime(BigInteger.valueOf(n))
        );
    }

    // Проверка составных чисел и особых значений
    long[] composites = {
        -1, 0, 1, 4, 9, 15, 21, 100,
        341, 561, 1105, 1729, 3215031751L
    };

    for (long n : composites) {
        checkMath(
            "Non-prime " + n,
            !MathUtils.isPrime(BigInteger.valueOf(n))
        );
    }

    // Проверка генерации случайных чисел
    BigInteger min = BigInteger.valueOf(10);
    BigInteger max = BigInteger.valueOf(100);

    boolean rangeCorrect = true;

    for (int i = 0; i < 1000; i++) {

        BigInteger value =
            MathUtils.randomInRange(min, max);

        if (value.compareTo(min) < 0
                || value.compareTo(max) > 0) {
            rangeCorrect = false;
            break;
        }
    }

    checkMath("Random number range", rangeCorrect);

    // Проверка генерации безопасного простого числа
    System.out.println();
    System.out.println(
        "Generating 128-bit safe prime..."
    );

    long start = System.nanoTime();

    BigInteger p = MathUtils.generateSafePrime(128);

    double elapsed =
        (System.nanoTime() - start) / 1_000_000.0;

    BigInteger q = p.subtract(one).divide(two);

    System.out.println("p = " + p);
    System.out.println("q = " + q);
    System.out.println("Bit length: " + p.bitLength());

    System.out.printf(
        "Generation time: %.3f ms%n", elapsed
    );

    checkMath(
        "Correct bit length", p.bitLength() == 128
    );

    checkMath("p is prime", MathUtils.isPrime(p));
    checkMath("q is prime", MathUtils.isPrime(q));

    // Независимая дополнительная проверка
    checkMath(
        "Independent primality check",
        p.isProbablePrime(100)
            && q.isProbablePrime(100)
    );

    // Проверка первообразного корня
    BigInteger g = MathUtils.findPrimitiveRoot(p);

    System.out.println("g = " + g);

    checkMath(
        "Primitive root condition 1",
        !g.modPow(two, p).equals(one)
    );

    checkMath(
        "Primitive root condition 2",
        !g.modPow(q, p).equals(one)
    );

    System.out.println();
    System.out.println("ALL MATH TESTS PASSED");
}



public static void runKeyGenerationTests() {

    System.out.println();
    System.out.println("=== KEY GENERATION TESTS ===");
    System.out.println();

    int bitLength = 128;

    System.out.println(
        "Generating " + bitLength + "-bit key pair..."
    );

    long start = System.nanoTime();

    ElGamal.KeyPair keyPair =
        ElGamal.generateKeyPair(bitLength);

    double elapsed =
        (System.nanoTime() - start) / 1_000_000.0;

    ElGamalPublicKey publicKey =
        keyPair.publicKey();

    ElGamalPrivateKey privateKey =
        keyPair.privateKey();

    BigInteger p = publicKey.p();
    BigInteger g = publicKey.g();
    BigInteger y = publicKey.y();
    BigInteger x = privateKey.x();

    BigInteger one = BigInteger.ONE;
    BigInteger two = BigInteger.TWO;

    BigInteger q =
        p.subtract(one).divide(two);

    // Вывод общедоступных параметров
    System.out.println("p = " + p);
    System.out.println("q = " + q);
    System.out.println("g = " + g);
    System.out.println("y = " + y);
    System.out.println("Bit length: " + p.bitLength());

    System.out.printf(
        "Key generation time: %.3f ms%n", elapsed
    );

    System.out.println();

    // Проверка разрядности модуля
    checkMath(
        "Correct bit length",
        p.bitLength() == bitLength
    );

    // Проверка простоты параметров
    checkMath(
        "p is prime",
        p.isProbablePrime(100)
    );

    checkMath(
        "q is prime",
        q.isProbablePrime(100)
    );

    // Проверка первообразного корня
    checkMath(
        "Primitive root range",
        g.compareTo(two) >= 0
            && g.compareTo(p.subtract(two)) <= 0
    );

    checkMath(
        "Primitive root condition 1",
        !g.modPow(two, p).equals(one)
    );

    checkMath(
        "Primitive root condition 2",
        !g.modPow(q, p).equals(one)
    );

    // Проверка закрытого ключа
    checkMath(
        "Private key range",
        x.compareTo(one) >= 0
            && x.compareTo(p.subtract(two)) <= 0
    );

    // Проверка открытого компонента
    checkMath(
        "Public component range",
        y.compareTo(one) > 0
            && y.compareTo(p) < 0
    );

    checkMath(
        "Public key equation",
        y.equals(g.modPow(x, p))
    );

    // Проверка согласованности параметров
    checkMath(
        "Matching key parameters",
        publicKey.p().equals(privateKey.p())
            && publicKey.g().equals(privateKey.g())
    );

    // Проверка обработки недопустимой разрядности
    boolean invalidSizeRejected = false;

    try {
        ElGamal.generateKeyPair(64);
    } catch (IllegalArgumentException exception) {
        invalidSizeRejected = true;
    }

    checkMath(
        "Invalid bit length rejected",
        invalidSizeRejected
    );

    System.out.println();
    System.out.println("ALL KEY GENERATION TESTS PASSED");
}


    public static void runSignatureTests() {

        System.out.println();
        System.out.println("=== SIGNATURE TESTS ===");
        System.out.println();

        BigInteger one = BigInteger.ONE;
        BigInteger two = BigInteger.TWO;

        // Контрольный числовой пример
        BigInteger p = BigInteger.valueOf(23);
        BigInteger g = BigInteger.valueOf(5);
        BigInteger x = BigInteger.valueOf(7);
        BigInteger y = BigInteger.valueOf(17);
        BigInteger m = BigInteger.valueOf(3);
        BigInteger k = BigInteger.valueOf(5);

        ElGamalPrivateKey testPrivateKey =
            new ElGamalPrivateKey(p, g, x);

        ElGamalPublicKey testPublicKey =
            new ElGamalPublicKey(p, g, y);

        Signature testSignature =
            ElGamal.signHash(m, testPrivateKey, k);

        System.out.println("Control example:");
        System.out.println("Expected r = 20");
        System.out.println("Expected s = 21");

        System.out.println(
            "Actual r = " + testSignature.r()
        );

        System.out.println(
            "Actual s = " + testSignature.s()
        );

        checkMath(
            "Correct signature components",
            testSignature.r().equals(BigInteger.valueOf(20))
                && testSignature.s().equals(
                    BigInteger.valueOf(21)
                )
        );

        checkMath(
            "Control signature verification",
            ElGamal.verifyHash(
                m, testSignature, testPublicKey
            )
        );

        checkMath(
            "Modified control hash rejected",
            !ElGamal.verifyHash(
                m.add(one), testSignature, testPublicKey
            )
        );

        // Генерация ключей для функциональных тестов
        System.out.println();
        System.out.println("Generating test key pair...");

        ElGamal.KeyPair keys =
            ElGamal.generateKeyPair(128);

        ElGamalPublicKey publicKey =
            keys.publicKey();

        ElGamalPrivateKey privateKey =
            keys.privateKey();

        byte[] message =
            "Transfer 1000 rubles".getBytes(
                StandardCharsets.UTF_8
            );

        // Формирование электронной подписи
        Signature signature =
            ElGamal.sign(message, privateKey);

        System.out.println("r = " + signature.r());
        System.out.println("s = " + signature.s());
        System.out.println();

        // Проверка исходного сообщения
        checkMath(
            "Original message verification",
            ElGamal.verify(message, signature, publicKey)
        );

        // Проверка изменённого сообщения
        byte[] modifiedMessage =
            "Transfer 9000 rubles".getBytes(
                StandardCharsets.UTF_8
            );

        checkMath(
            "Modified message rejected",
            !ElGamal.verify(
                modifiedMessage, signature, publicKey
            )
        );

        // Изменение второго компонента подписи
        BigInteger modifiedS =
            signature.s().add(one);

        if (modifiedS.compareTo(
                publicKey.p().subtract(one)) >= 0) {

            modifiedS = one;
        }

        Signature modifiedSignature =
            new Signature(signature.r(), modifiedS);

        checkMath(
            "Modified signature rejected",
            !ElGamal.verify(
                message, modifiedSignature, publicKey
            )
        );

        // Проверка с другим открытым ключом
        BigInteger otherX = privateKey.x().add(one);

        if (otherX.compareTo(
                publicKey.p().subtract(two)) > 0) {

            otherX = one;
        }

        BigInteger otherY = publicKey.g().modPow(
            otherX, publicKey.p()
        );

        ElGamalPublicKey otherPublicKey =
            new ElGamalPublicKey(
                publicKey.p(), publicKey.g(), otherY
            );

        checkMath(
            "Wrong public key rejected",
            !ElGamal.verify(
                message, signature, otherPublicKey
            )
        );

        // Проверка недопустимого компонента r
        Signature invalidR = new Signature(
            BigInteger.ZERO, signature.s()
        );

        checkMath(
            "Invalid r rejected",
            !ElGamal.verify(
                message, invalidR, publicKey
            )
        );

        // Проверка недопустимого компонента s
        Signature invalidS = new Signature(
            signature.r(), publicKey.p().subtract(one)
        );

        checkMath(
            "Invalid s rejected",
            !ElGamal.verify(
                message, invalidS, publicKey
            )
        );

        // Подписание пустого сообщения
        byte[] empty = new byte[0];

        Signature emptySignature =
            ElGamal.sign(empty, privateKey);

        checkMath(
            "Empty message verification",
            ElGamal.verify(
                empty, emptySignature, publicKey
            )
        );

        // Подписание произвольных двоичных данных
        byte[] binary = {
            0, 1, 2, 127, -128, -1
        };

        Signature binarySignature =
            ElGamal.sign(binary, privateKey);

        checkMath(
            "Binary data verification",
            ElGamal.verify(
                binary, binarySignature, publicKey
            )
        );

        // Повторное подписание сообщения
        Signature secondSignature =
            ElGamal.sign(message, privateKey);

        checkMath(
            "Repeated signing verification",
            ElGamal.verify(
                message, secondSignature, publicKey
            )
        );

        System.out.println(
            "Signatures differ: "
                + !signature.equals(secondSignature)
        );

        System.out.println();
        System.out.println("ALL SIGNATURE TESTS PASSED");
    }


    public static void main(String[] args) {
        runSHA256Tests();
        runMathTests();
        runKeyGenerationTests();
        runSignatureTests();
    }

}
