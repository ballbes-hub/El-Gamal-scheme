
import java.math.BigInteger;
import java.security.SecureRandom;

public final class MathUtils {

    private static final SecureRandom RANDOM =
        new SecureRandom();

    private static final BigInteger ZERO = BigInteger.ZERO;
    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;

    // Количество раундов теста Миллера — Рабина
    private static final int ROUNDS = 40;

    // Простые числа для предварительной проверки
    private static final int[] SMALL_PRIMES = {
        2, 3, 5, 7, 11, 13, 17, 19, 23,
        29, 31, 37, 41, 43, 47, 53, 59,
        61, 67, 71, 73, 79, 83, 89, 97
    };

    private MathUtils() {
    }

    // Генерация случайного числа в диапазоне [min, max]
    public static BigInteger randomInRange(
            BigInteger min, BigInteger max) {

        if (min.compareTo(max) > 0) {
            throw new IllegalArgumentException(
                "Invalid range"
            );
        }

        BigInteger range = max.subtract(min).add(ONE);
        BigInteger result;

        do {
            result = new BigInteger(
                range.bitLength(), RANDOM
            );
        } while (result.compareTo(range) >= 0);

        return result.add(min);
    }

    // Предварительная проверка делимости
    private static boolean passesSmallPrimeFilter(
            BigInteger n) {

        if (n.compareTo(TWO) < 0) {
            return false;
        }

        for (int prime : SMALL_PRIMES) {

            BigInteger divisor =
                BigInteger.valueOf(prime);

            if (n.equals(divisor)) {
                return true;
            }

            if (n.mod(divisor).equals(ZERO)) {
                return false;
            }
        }

        return true;
    }

    // Тест Миллера — Рабина
    public static boolean isPrime(BigInteger n) {

        if (!passesSmallPrimeFilter(n)) {
            return false;
        }

        if (n.equals(TWO)
                || n.equals(BigInteger.valueOf(3))) {
            return true;
        }

        BigInteger nMinusOne = n.subtract(ONE);

        // Представление n - 1 в виде 2^s * d
        int s = nMinusOne.getLowestSetBit();
        BigInteger d = nMinusOne.shiftRight(s);

        for (int i = 0; i < ROUNDS; i++) {

            BigInteger a = randomInRange(
                TWO, n.subtract(TWO)
            );

            BigInteger x = a.modPow(d, n);

            if (x.equals(ONE)
                    || x.equals(nMinusOne)) {
                continue;
            }

            boolean passed = false;

            for (int r = 1; r < s; r++) {

                x = x.multiply(x).mod(n);

                if (x.equals(nMinusOne)) {
                    passed = true;
                    break;
                }

                if (x.equals(ONE)) {
                    return false;
                }
            }

            if (!passed) {
                return false;
            }
        }

        return true;
    }

    // Генерация безопасного простого числа p = 2q + 1
    public static BigInteger generateSafePrime(
            int bitLength) {

        if (bitLength < 5) {
            throw new IllegalArgumentException(
                "Bit length must be at least 5"
            );
        }

        while (true) {

            BigInteger q = new BigInteger(
                bitLength - 1, RANDOM
            );

            // Установка старшего и младшего битов
            q = q.setBit(bitLength - 2).setBit(0);

            BigInteger p = q.shiftLeft(1).add(ONE);

            // Быстрое исключение составных чисел
            if (!passesSmallPrimeFilter(q)
                    || !passesSmallPrimeFilter(p)) {
                continue;
            }

            if (isPrime(q) && isPrime(p)) {
                return p;
            }
        }
    }

    // Поиск первообразного корня для безопасного p
    public static BigInteger findPrimitiveRoot(
            BigInteger p) {

        BigInteger q = p.subtract(ONE).divide(TWO);

        if (!p.testBit(0)
                || !isPrime(p)
                || !isPrime(q)) {
            throw new IllegalArgumentException(
                "p must be a safe prime"
            );
        }

        while (true) {

            BigInteger g = randomInRange(
                TWO, p.subtract(TWO)
            );

            boolean condition1 =
                !g.modPow(TWO, p).equals(ONE);

            boolean condition2 =
                !g.modPow(q, p).equals(ONE);

            if (condition1 && condition2) {
                return g;
            }
        }
    }
}
