package ipro;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * The trust boundary is crossed INSIDE the callee, and only the crossed value reaches the sink.
 *
 * <p>Parsing the raw text into a number is a documented trust boundary: the engine already knows
 * it for the direct call. Here the parsing happens in another method, so the caller has to learn
 * it from the callee. The unsafe variant keeps the raw text, and the three differ by nothing but
 * where the crossing happens.
 */
public class ParsedInCallee {

  /** The trust boundary: the raw text becomes a number. */
  private int parse(String raw) {
    return Integer.parseInt(raw);
  }

  /** SAFE: the value at the sink is a parsed number, not the raw text. */
  public void parsedInCallee(Connection conn, String raw) {
    int id = parse(raw);
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = " + id);
  }

  /** CONTROL: the same trust boundary, crossed in the caller. */
  public void parsedInCaller(Connection conn, String raw) {
    int parsed = Integer.parseInt(raw);
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = " + parsed);
  }

  /** UNSAFE: the raw text reaches the sink. */
  public void rawReachesSink(Connection conn, String raw) {
    String id = raw;
    Statement st = conn.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = '" + id + "'");
  }
}
