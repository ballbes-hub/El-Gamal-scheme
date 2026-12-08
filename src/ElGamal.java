
import java.math.BigInteger;

public final class ElGamal {

    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger TWO = BigInteger.TWO;

    private ElGamal() {
    }

    // Объект для хранения ключевой пары
    public record KeyPair(
        ElGamalPublicKey publicKey,
        ElGamalPrivateKey privateKey
    ) {
    }

    // Генерация открытого и закрытого ключей
    public static KeyPair generateKeyPair(int bitLength) {

        if (bitLength < 128) {
            throw new IllegalArgumentException(
                "Bit length must be at least 128"
            );
        }

        // Генерация безопасного простого числа
        BigInteger p =
            MathUtils.generateSafePrime(bitLength);

        // Поиск первообразного корня
        BigInteger g =
            MathUtils.findPrimitiveRoot(p);

        // Генерация закрытого ключа
        BigInteger x = MathUtils.randomInRange(
            ONE, p.subtract(TWO)
        );

        // Вычисление открытого компонента
        BigInteger y = g.modPow(x, p);

        // Формирование открытого ключа
        ElGamalPublicKey publicKey =
            new ElGamalPublicKey(p, g, y);

        // Формирование закрытого ключа
        ElGamalPrivateKey privateKey =
            new ElGamalPrivateKey(p, g, x);

        // Возврат ключевой пары
        return new KeyPair(publicKey, privateKey);
    }


    private static BigInteger hashToInteger(byte[] message) {

        byte[] hash = SHA256.hash(message);

        return new BigInteger(1, hash);
    }


    private static boolean inRange(
            BigInteger value,
            BigInteger min,
            BigInteger max) {

        return value.compareTo(min) >= 0
            && value.compareTo(max) <= 0;
    }


    static Signature signHash(
            BigInteger m,
            ElGamalPrivateKey privateKey,
            BigInteger k) {

        BigInteger p = privateKey.p();
        BigInteger g = privateKey.g();
        BigInteger x = privateKey.x();

        BigInteger pMinusOne = p.subtract(ONE);

        // Проверка одноразового параметра k
        if (!inRange(k, ONE, p.subtract(TWO))
                || !k.gcd(pMinusOne).equals(ONE)) {

            throw new IllegalArgumentException(
                "Invalid nonce"
            );
        }

        // Вычисление первого компонента подписи
        BigInteger r = g.modPow(k, p);

        // Вычисление обратного элемента
        BigInteger kInverse =
            k.modInverse(pMinusOne);

        // Вычисление второго компонента подписи
        BigInteger s = m.subtract(x.multiply(r))
            .multiply(kInverse)
            .mod(pMinusOne);

        return new Signature(r, s);
    }


    public static Signature sign(
            byte[] message,
            ElGamalPrivateKey privateKey) {

        BigInteger p = privateKey.p();
        BigInteger g = privateKey.g();
        BigInteger x = privateKey.x();

        BigInteger pMinusOne = p.subtract(ONE);

        // Проверка диапазонов параметров ключа
        if (!inRange(g, TWO, p.subtract(TWO))
                || !inRange(x, ONE, p.subtract(TWO))) {

            throw new IllegalArgumentException(
                "Invalid private key"
            );
        }

        // Хэширование сообщения
        BigInteger m = hashToInteger(message);

        while (true) {

            BigInteger k;

            // Генерация одноразового секретного числа
            do {
                k = MathUtils.randomInRange(
                    ONE, p.subtract(TWO)
                );
            } while (!k.gcd(pMinusOne).equals(ONE));

            Signature signature =
                signHash(m, privateKey, k);

            // При s = 0 выполняется повторная генерация
            if (signature.s().signum() != 0) {
                return signature;
            }
        }
    }


    static boolean verifyHash(
            BigInteger m,
            Signature signature,
            ElGamalPublicKey publicKey) {

        BigInteger p = publicKey.p();
        BigInteger g = publicKey.g();
        BigInteger y = publicKey.y();

        BigInteger r = signature.r();
        BigInteger s = signature.s();

        BigInteger pMinusOne = p.subtract(ONE);

        // Проверка диапазонов открытого ключа
        if (!inRange(g, TWO, p.subtract(TWO))
                || !inRange(y, TWO, pMinusOne)) {
            return false;
        }

        // Проверка допустимых компонентов ЭЦП
        if (!inRange(r, ONE, pMinusOne)
                || !inRange(s, ONE, p.subtract(TWO))) {
            return false;
        }

        // Вычисление первой части равенства
        BigInteger v1 = g.modPow(m, p);

        // Вычисление второй части равенства
        BigInteger v2 = y.modPow(r, p)
            .multiply(r.modPow(s, p))
            .mod(p);

        // Сравнение результатов
        return v1.equals(v2);
    }

    public static boolean verify(
            byte[] message,
            Signature signature,
            ElGamalPublicKey publicKey) {

        BigInteger m = hashToInteger(message);

        return verifyHash(m, signature, publicKey);
    }


}
