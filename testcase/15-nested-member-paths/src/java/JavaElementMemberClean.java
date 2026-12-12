import java.util.logging.Logger;

public class JavaElementMemberClean {

  private static final Logger LOG = Logger.getLogger(JavaElementMemberClean.class.getName());

  static class PlainSlotBox {
    private String value = "";
  }

  public static void logElementMemberClean() {
    PlainSlotBox[] boxes = new PlainSlotBox[1];
    boxes[0] = new PlainSlotBox();
    boxes[0].value = "a constant headline";
    LOG.info(boxes[0].value);
  }
}
