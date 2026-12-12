package res;

import javax.servlet.http.HttpServletRequest;

/**
 * An allocation whose size comes from outside the program.
 *
 * <p>The size is bounded by nothing the program can see, so a client decides how much memory
 * the server takes. The control allocates a fixed number of elements.
 */
public class UnboundedAlloc {

  /** UNSAFE: the size is parsed out of the request. */
  public byte[] fromRequest(HttpServletRequest request) {
    int size = Integer.parseInt(request.getParameter("size"));
    return new byte[size];
  }

  /** UNSAFE: the size comes from the caller, and the caller does not bound it. */
  public byte[] fromParam(int count) {
    return new byte[count];
  }

  /** CONTROL: the size is fixed. */
  public byte[] fixedSize() {
    return new byte[1024];
  }
}
