
import java.math.BigInteger;

public record ElGamalPublicKey(
    BigInteger p,
    BigInteger g,
    BigInteger y
) {
}
