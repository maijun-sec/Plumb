package dom2;

/**
 * ONE index, TWO origins: a parameter and a constant.
 *
 * <p>Both accesses are the same operation on the same array. The difference is where the index
 * comes from, and that is the whole difference between an unchecked index and a safe one.
 */
public class ParamTwoRoles {

  /** UNSAFE: the index is a parameter -- it may come from the user. */
  public String taintedIndex(int position) {
    String[] arr = new String[2];
    return arr[position];
  }

  /** SAFE: the index is a constant, and it is in range. */
  public String constantIndex() {
    String[] arr = new String[2];
    return arr[1];
  }
}
