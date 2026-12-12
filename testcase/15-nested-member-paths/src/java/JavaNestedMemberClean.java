import java.util.logging.Logger;

public class JavaNestedMemberClean {

  private static final Logger LOG = Logger.getLogger(JavaNestedMemberClean.class.getName());

  static class FlatInner {
    private String value = "";
  }

  static class FlatOuter {
    private FlatInner inner = new FlatInner();
  }

  public static void logNestedMemberClean() {
    FlatOuter holder = new FlatOuter();
    holder.inner.value = "a constant headline";
    LOG.info(holder.inner.value);
  }
}
