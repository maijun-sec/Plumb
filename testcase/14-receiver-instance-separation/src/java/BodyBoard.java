public class BodyBoard {

  static class Card {
    private String body = "";

    void saveBody(String value) {
      this.body = value;
    }

    void showBody() {
      System.out.println(this.body);
    }
  }

  public static void publishOther() {
    Card first = new Card();
    Card second = new Card();
    first.saveBody(System.getenv("HEADLINE"));
    second.showBody();
  }
}
