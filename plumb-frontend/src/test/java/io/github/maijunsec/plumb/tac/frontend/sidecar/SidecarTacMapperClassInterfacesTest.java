/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.plumb.tac.frontend.sidecar;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.frontend.json.Json;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The interfaces a side car reports must be read too.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The hierarchy table holds ONE parent per class -- the class it extends -- and an interface is
 * not a superclass. The relation "this class implements that interface" therefore had nowhere to
 * go, and a call through an interface dispatched to nothing: the virtual dispatch asks which
 * classes are BELOW the class the call names, and an implementing class was not among the children
 * of the interface.
 *
 * <p>The side cars already report the relation. PHP sends the {@code implements} clause, Python its
 * second and later bases, TypeScript its {@code implements} clause -- all in the same {@code types}
 * channel that carries the superclass. The mapper read the superclass and ignored the rest.
 *
 * <h2>What the cases claim</h2>
 *
 * <ul>
 *   <li>the interfaces are read from the response;
 *   <li>a qualified name is reduced to its short name, because that is how the table is keyed;
 *   <li>a class that implements nothing contributes nothing;
 *   <li>a class that implements two interfaces keeps both;
 *   <li>a response that carries no channel gives an empty map rather than an error.
 * </ul>
 */
@DisplayName("The interfaces a sidecar reports are read from the response")
class SidecarTacMapperClassInterfacesTest {

  /** One declared type, as the wire carries it. */
  private static String type(String simpleName, String superType, String... interfaces) {
    StringBuilder declared = new StringBuilder();
    for (String name : interfaces) {
      if (declared.length() > 0) {
        declared.append(",");
      }
      declared.append("\"pkg.").append(name).append("\"");
    }
    return "{\"fqn\":\"pkg."
        + simpleName
        + "\",\"simpleName\":\""
        + simpleName
        + "\",\"superType\":"
        + (superType == null ? "null" : "\"pkg." + superType + "\"")
        + ",\"interfaces\":["
        + declared
        + "]}";
  }

  @Test
  @DisplayName("a class is read as the implementor of the interface it implements")
  void aClassIsReadAsTheImplementorOfTheInterfaceItImplements() {
    Map<String, List<String>> interfaces =
        SidecarTacMapper.toClassInterfaces(
            Json.parseObject("{\"types\":[" + type("Impl", "Base", "Runner") + "]}"));

    assertThat(interfaces)
        .as("the sidecar's declaration of what the class implements has to reach the engine")
        .containsEntry("Impl", List.of("Runner"))
        .hasSize(1);
  }

  @Test
  @DisplayName("a qualified name is reduced to its short name")
  void aQualifiedNameIsReducedToItsShortName() {
    Map<String, List<String>> interfaces =
        SidecarTacMapper.toClassInterfaces(
            Json.parseObject("{\"types\":[" + type("Impl", "Base", "Runner") + "]}"));

    assertThat(interfaces.get("Impl"))
        .as("the table is keyed by short class name, so a qualified name has to be reduced")
        .containsExactly("Runner");
  }

  @Test
  @DisplayName("a class that implements nothing contributes nothing")
  void aClassThatImplementsNothingContributesNothing() {
    Map<String, List<String>> interfaces =
        SidecarTacMapper.toClassInterfaces(
            Json.parseObject("{\"types\":[" + type("Plain", "Base") + "]}"));

    assertThat(interfaces)
        .as("a class with no interface has no entry in the interface map")
        .isEmpty();
  }

  @Test
  @DisplayName("a class that implements two interfaces keeps both")
  void aClassThatImplementsTwoInterfacesKeepsBoth() {
    Map<String, List<String>> interfaces =
        SidecarTacMapper.toClassInterfaces(
            Json.parseObject("{\"types\":[" + type("Impl", "Base", "Runner", "Closeable") + "]}"));

    assertThat(interfaces.get("Impl"))
        .as("both relations are supertypes, and the dispatch needs both")
        .containsExactly("Runner", "Closeable");
  }

  @Test
  @DisplayName("a response without the channel gives an empty map")
  void aResponseWithoutTheChannelGivesAnEmptyMap() {
    assertThat(SidecarTacMapper.toClassInterfaces(Json.parseObject("{}")))
        .as("a sidecar that sends no types declares no interfaces, and that is not an error")
        .isEmpty();
    assertThat(SidecarTacMapper.toClassInterfaces(null)).isEmpty();
  }
}
