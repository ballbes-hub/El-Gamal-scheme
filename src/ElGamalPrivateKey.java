
import java.math.BigInteger;

public record ElGamalPrivateKey(
    BigInteger p,
    BigInteger g,
    BigInteger x
) {

    // Предотвращение случайного вывода
    // закрытого ключа в терминал
    @Override
    public String toString() {
        return "ElGamalPrivateKey[hidden]";
    }
}
