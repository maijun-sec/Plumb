package alias;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import javax.servlet.http.HttpServletRequest;

/**
 * Two slots of ONE object: one takes user input, the other holds a constant.
 *
 * <p>The analysis question: the two slots sit next to each other in the same object. A
 * field-insensitive analysis confuses them and reports the clean slot; a field-sensitive one
 * does not.
 */
public class FieldSlots {

  /** The carrier. */
  static class Row {
    String fromUser;
    String fromCode = "id = 1";
  }

  /** CONTROL: both slots are in the picture, but only the clean one reaches the sink. */
  public void cleanSlotReachesSink(Connection conn, HttpServletRequest request)
      throws SQLException {
    Row row = new Row();
    row.fromUser = request.getParameter("id");
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE " + row.fromCode);
  }

  /** UNSAFE: the tainted slot reaches the sink, in the same method. */
  public void taintedSlotReachesSink(Connection conn, HttpServletRequest request)
      throws SQLException {
    Row row = new Row();
    row.fromUser = request.getParameter("id");
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + row.fromUser + "'");
  }
}
