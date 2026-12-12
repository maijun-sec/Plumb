import java.util.logging.Logger;

public class JavaNestedMember {

  private static final Logger LOG = Logger.getLogger(JavaNestedMember.class.getName());

  static class DeepInner {
    private String value = "";
  }

  static class DeepOuter {
    private DeepInner inner = new DeepInner();
  }

  public static void logNestedMember() {
    DeepOuter holder = new DeepOuter();
    holder.inner.value = System.getenv("HEADLINE");
    LOG.info(holder.inner.value);
  }
}
