package ipro;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import javax.servlet.http.HttpServletRequest;

/**
 * The value comes BACK from a callee, and the caller puts it into the query.
 *
 * <p>A callee that returns what it was given is the simplest interprocedural hop there is. The
 * safe variant returns a constant instead, so only the return path differs.
 */
public class ReturnValue {

  /** UNSAFE: the callee hands the input back. */
  public String identity(String value) {
    return value;
  }

  /** SAFE: the callee hands back a constant. */
  public String constant() {
    return "id = 1";
  }

  /** UNSAFE: the returned value reaches the sink. */
  public void returnedValueReachesSink(Connection conn, HttpServletRequest request)
      throws SQLException {
    String value = identity(request.getParameter("id"));
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + value + "'");
  }

  /** SAFE: the returned value is a constant. */
  public void returnedConstantReachesSink(Connection conn) throws SQLException {
    String value = constant();
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE " + value);
  }
}
