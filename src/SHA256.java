
import java.util.Arrays;
import java.util.HexFormat;

public final class SHA256 {

    // Начальные значения хэша
    private static final int[] INITIAL_HASH = {
        0x6a09e667, 0xbb67ae85,
        0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19
    };

    // 64 раундовые константы
    private static final int[] K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private SHA256() {
    }

    // Функция выбора Ch
    private static int ch(int x, int y, int z) {
        return (x & y) ^ (~x & z);
    }

    // Функция большинства Maj
    private static int maj(int x, int y, int z) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    // Функция Sigma 0
    private static int bigSigma0(int x) {
        return Integer.rotateRight(x, 2)
             ^ Integer.rotateRight(x, 13)
             ^ Integer.rotateRight(x, 22);
    }

    // Функция Sigma 1
    private static int bigSigma1(int x) {
        return Integer.rotateRight(x, 6)
             ^ Integer.rotateRight(x, 11)
             ^ Integer.rotateRight(x, 25);
    }

    // Функция sigma 0
    private static int smallSigma0(int x) {
        return Integer.rotateRight(x, 7)
             ^ Integer.rotateRight(x, 18)
             ^ (x >>> 3);
    }

    // Функция sigma 1
    private static int smallSigma1(int x) {
        return Integer.rotateRight(x, 17)
             ^ Integer.rotateRight(x, 19)
             ^ (x >>> 10);
    }

    // Дополнение исходного сообщения
    private static byte[] padMessage(byte[] message) {

        int originalLength = message.length;
        long bitLength = (long) originalLength * 8;

        int paddedLength = Math.toIntExact(
            ((originalLength + 9L + 63) / 64) * 64
        );

        byte[] padded = Arrays.copyOf(
            message, paddedLength
        );

        // Добавление единичного бита
        padded[originalLength] = (byte) 0x80;

        // Запись длины сообщения в последние 8 байтов
        for (int i = 0; i < 8; i++) {
            padded[paddedLength - 1 - i] =
                (byte) (bitLength >>> (8 * i));
        }

        return padded;
    }

    // Основной метод вычисления SHA-256
    public static byte[] hash(byte[] message) {

        byte[] padded = padMessage(message);

        int[] H = INITIAL_HASH.clone();
        int[] W = new int[64];

        // Последовательная обработка блоков
        for (int offset = 0;
             offset < padded.length;
             offset += 64) {

            // Первые 16 слов блока
            for (int t = 0; t < 16; t++) {

                int index = offset + t * 4;

                W[t] =
                    ((padded[index] & 0xff) << 24)
                  | ((padded[index + 1] & 0xff) << 16)
                  | ((padded[index + 2] & 0xff) << 8)
                  |  (padded[index + 3] & 0xff);
            }

            // Расширение блока до 64 слов
            for (int t = 16; t < 64; t++) {
                W[t] = smallSigma1(W[t - 2])
                     + W[t - 7]
                     + smallSigma0(W[t - 15])
                     + W[t - 16];
            }

            // Инициализация рабочих переменных
            int a = H[0];
            int b = H[1];
            int c = H[2];
            int d = H[3];
            int e = H[4];
            int f = H[5];
            int g = H[6];
            int h = H[7];

            // Выполнение 64 раундов
            for (int t = 0; t < 64; t++) {

                int T1 = h + bigSigma1(e)
                           + ch(e, f, g)
                           + K[t] + W[t];

                int T2 = bigSigma0(a)
                           + maj(a, b, c);

                h = g;
                g = f;
                f = e;
                e = d + T1;
                d = c;
                c = b;
                b = a;
                a = T1 + T2;
            }

            // Обновление состояния хэш-функции
            H[0] += a;
            H[1] += b;
            H[2] += c;
            H[3] += d;
            H[4] += e;
            H[5] += f;
            H[6] += g;
            H[7] += h;
        }

        // Формирование итогового 256-битного хэша
        byte[] result = new byte[32];

        for (int i = 0; i < 8; i++) {
            result[i * 4]     = (byte) (H[i] >>> 24);
            result[i * 4 + 1] = (byte) (H[i] >>> 16);
            result[i * 4 + 2] = (byte) (H[i] >>> 8);
            result[i * 4 + 3] = (byte) H[i];
        }

        return result;
    }

    // Представление хэша в шестнадцатеричном формате
    public static String hashHex(byte[] message) {
        return HexFormat.of().formatHex(hash(message));
    }
}
