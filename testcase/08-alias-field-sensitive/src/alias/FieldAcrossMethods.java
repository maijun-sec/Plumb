package alias;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import javax.servlet.http.HttpServletRequest;

/**
 * The same two slots, but the WRITE happens in another method.
 *
 * <p>Nothing about the program changed except where the value was put. The safe variant must
 * stay silent and the unsafe one must fire, so the pair measures exactly one thing: does a
 * value's taint survive the trip through a field and a method boundary?
 */
public class FieldAcrossMethods {

  /** The carrier. */
  static class Row {
    String fromUser;
    String fromCode = "id = 1";
  }

  private final Row row = new Row();

  /** The write happens here, on its own. */
  public void capture(HttpServletRequest request) {
    row.fromUser = request.getParameter("id");
  }

  /** SAFE: the clean slot reaches the sink. */
  public void cleanSlotReachesSink(Connection conn) throws SQLException {
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE " + row.fromCode);
  }

  /** UNSAFE: the slot that was written in another method reaches the sink. */
  public void taintedSlotReachesSink(Connection conn) throws SQLException {
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + row.fromUser + "'");
  }
}
