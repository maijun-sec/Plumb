package dom2;

/**
 * ONE field, TWO roles: an index in one method and an index in another.
 *
 * <p>The field holds a CONSTANT, so both uses are decidable -- but only if the analysis carries
 * the constant through the field. The two methods differ by one term of arithmetic, and the two
 * answers differ in kind: one access is in range, the other is one past the end.
 */
public class FieldTwoRoles {

  /** The field: a constant, so the analysis CAN decide both uses. */
  private int count = 2;

  /** SAFE: the index is count - 1 = 1, and the array holds 2 elements (0 and 1). */
  public String inRange() {
    String[] arr = new String[2];
    return arr[count - 1];
  }

  /** UNSAFE: the index is count = 2, and the array holds 2 elements (0 and 1). */
  public String outOfRange() {
    String[] arr = new String[2];
    return arr[count];
  }
}
