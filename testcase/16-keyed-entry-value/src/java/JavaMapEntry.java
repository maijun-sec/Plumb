import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;

public class JavaMapEntry {

  private static final Logger LOG = Logger.getLogger(JavaMapEntry.class.getName());

  public static void logMapEntry() {
    Map<String, String> entries = new HashMap<>();
    entries.put("headline", System.getenv("HEADLINE"));
    LOG.info(entries.get("headline"));
  }
}
