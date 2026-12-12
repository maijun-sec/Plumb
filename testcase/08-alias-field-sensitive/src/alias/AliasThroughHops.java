package alias;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import javax.servlet.http.HttpServletRequest;

/**
 * The value travels: request -> local -> field of another object -> field of a third -> sink.
 *
 * <p>Each hop is one step the analysis has to survive. The safe variant replaces the input with
 * a constant at the first hop, so only the chain of hops differs.
 */
public class AliasThroughHops {

  /** The middle carrier. */
  static class Middle {
    String value;
  }

  /** The outer carrier. */
  static class Outer {
    Middle middle;
  }

  private final Outer outer = new Outer();

  /** SAFE: a constant travels the same path. */
  public void constantTravels(Connection conn) {
    Middle middle = new Middle();
    middle.value = "id = 1";
    outer.middle = middle;
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE " + outer.middle.value);
  }

  /** UNSAFE: the request parameter travels the same path. */
  public void inputTravels(Connection conn, HttpServletRequest request) {
    Middle middle = new Middle();
    middle.value = request.getParameter("id");
    outer.middle = middle;
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + outer.middle.value + "'");
  }
}
