import java.util.logging.Logger;

public class JavaElementMember {

  private static final Logger LOG = Logger.getLogger(JavaElementMember.class.getName());

  static class SlotBox {
    private String value = "";
  }

  public static void logElementMember() {
    SlotBox[] boxes = new SlotBox[1];
    boxes[0] = new SlotBox();
    boxes[0].value = System.getenv("HEADLINE");
    LOG.info(boxes[0].value);
  }
}
