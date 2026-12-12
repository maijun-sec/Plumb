package res;

/**
 * A method that returns null on one path, and a caller that dereferences the result.
 *
 * <p>The null does not come from a parameter and does not come from a field: it comes from the
 * callee's own control flow, which is the only place the fact exists.
 */
public class NullDerefFromReturn {

  /** Returns null when the value is missing. */
  private String lookup(String key) {
    if (key == null) {
      return null;
    }
    return key.trim();
  }

  /** UNSAFE: the result is dereferenced without a null check. */
  public int unsafeDereference(String key) {
    return lookup(key).length();
  }

  /** SAFE: the result is checked before it is dereferenced. */
  public int safeDereference(String key) {
    String found = lookup(key);
    if (found == null) {
      return 0;
    }
    return found.length();
  }
}
