import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;

public class JavaMapEntryClean {

  private static final Logger LOG = Logger.getLogger(JavaMapEntryClean.class.getName());

  public static void logMapEntryClean() {
    Map<String, String> entries = new HashMap<>();
    entries.put("headline", "a constant headline");
    LOG.info(entries.get("headline"));
  }
}
