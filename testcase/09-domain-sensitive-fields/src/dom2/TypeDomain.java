package dom2;

/**
 * The same arithmetic on two different types.
 *
 * <p>A byte times a byte stays inside the byte range, so the product of two bytes always fits
 * an int. An int times an int does not. The two methods differ only in the DECLARED TYPE of the
 * operands, and the two answers differ in kind.
 */
public class TypeDomain {

  /** UNSAFE: two ints whose product does not fit an int. */
  public int intProduct(int a, int b) {
    return a * b;
  }

  /** SAFE: two bytes -- a byte product is at most 127 * 127, which fits an int. */
  public int byteProduct(byte x, byte y) {
    return x * y;
  }
}
