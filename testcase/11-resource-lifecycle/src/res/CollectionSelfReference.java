package res;

import java.util.ArrayList;
import java.util.List;

/**
 * A collection that is added to itself.
 *
 * <p>Traversing it never ends, and a serialiser that walks it will not come back. The control
 * adds one collection to ANOTHER, which is the ordinary thing to do.
 */
public class CollectionSelfReference {

  /** UNSAFE: the list is added to itself. */
  public List<String> selfReferencing() {
    List<String> items = new ArrayList<>();
    items.add("first");
    items.addAll(items);
    return items;
  }

  /** CONTROL: one list added to another. */
  public List<String> twoLists() {
    List<String> items = new ArrayList<>();
    List<String> more = new ArrayList<>();
    items.add("first");
    more.addAll(items);
    return more;
  }
}
