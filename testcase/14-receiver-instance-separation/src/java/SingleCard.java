public class SingleCard {

  static class Note {
    private String body = "";

    void keepBody(String value) {
      this.body = value;
    }

    void printBody() {
      System.out.println(this.body);
    }
  }

  public static void publishSame() {
    Note only = new Note();
    only.keepBody(System.getenv("HEADLINE"));
    only.printBody();
  }
}
