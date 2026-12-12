package ipro;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * The callee behaves differently depending on a flag the CALLER set.
 *
 * <p>The same method is safe when the flag is on and unsafe when it is off. An analysis that
 * gives every call site the same answer for the callee has to choose, and either way one of the
 * two call sites is wrong.
 */
public class CallerSetsFlag {

  /** The callee: it cleans the value only when the flag is on. */
  static class Guard {
    boolean clean;
    String value;

    void accept(String raw) {
      if (clean) {
        value = raw.replace("'", "");
      } else {
        value = raw;
      }
    }
  }

  private final Guard guard = new Guard();

  /** SAFE: the caller turns the cleaning on. */
  public void cleaningOn(Connection conn, String raw) {
    guard.clean = true;
    guard.accept(raw);
    String onValue = guard.value;
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + onValue + "'");
  }

  /** UNSAFE: the caller leaves the cleaning off. */
  public void cleaningOff(Connection conn, String raw) {
    guard.clean = false;
    guard.accept(raw);
    String offValue = guard.value;
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + offValue + "'");
  }
}
