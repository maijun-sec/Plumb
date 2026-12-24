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
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The class hierarchy a side car reports must be read.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>A side car knows which class extends which: the Python and PHP ones send it in the response's
 * {@code types} array, and the TypeScript and ArkTS ones declare the channel in their capabilities.
 * The engine has a table for the hierarchy, and the summary lookup's virtual dispatch reads it --
 * with an empty table the lookup returns before it dispatches anything, so a call on a base-class
 * reference can never run a subclass's method.
 *
 * <p>Nothing carried the hierarchy across: the front end's result had no channel for it. The
 * declarations were read by nobody, and the table stayed empty for every language whose front end
 * is a side car -- which is every language except Java.
 *
 * <h2>What the cases claim</h2>
 *
 * <ul>
 *   <li>the hierarchy is read from the response;
 *   <li>a qualified name is reduced to its short name, because that is how the table is keyed -- a
 *       qualified name and a short name have to land on the same key;
 *   <li>a class that extends nothing contributes nothing: the table maps a subclass to its
 *       superclass, and a class with no superclass has no entry in it;
 *   <li>a response that carries no channel gives an empty hierarchy rather than an error.
 * </ul>
 */
@DisplayName("The class hierarchy a sidecar reports is read from the response")
class SidecarTacMapperClassParentsTest {

  /** One declared type, as the wire carries it. */
  private static String type(String simpleName, String superType) {
    return "{\"fqn\":\"pkg."
        + simpleName
        + "\",\"simpleName\":\""
        + simpleName
        + "\",\"superType\":"
        + (superType == null ? "null" : "\"pkg." + superType + "\"")
        + "}";
  }

  @Test
  @DisplayName("a subclass is read as the child of the class it extends")
  void aSubclassIsReadAsTheChildOfTheClassItExtends() {
    Map<String, String> parents =
        SidecarTacMapper.toClassParents(
            Json.parseObject("{\"types\":[" + type("Child", "Base") + "]}"));

    assertThat(parents)
        .as("the sidecar's declaration of what the class extends has to reach the engine")
        .containsEntry("Child", "Base")
        .hasSize(1);
  }

  @Test
  @DisplayName("a qualified name is reduced to its short name")
  void aQualifiedNameIsReducedToItsShortName() {
    Map<String, String> parents =
        SidecarTacMapper.toClassParents(
            Json.parseObject("{\"types\":[" + type("Child", "Base") + "]}"));

    assertThat(parents)
        .as(
            "the engine's table is keyed by short class name, so a qualified name has to land on"
                + " the same key")
        .containsOnlyKeys("Child");
    assertThat(parents.get("Child")).isEqualTo("Base");
  }

  @Test
  @DisplayName("a class that extends nothing contributes nothing")
  void aClassThatExtendsNothingContributesNothing() {
    Map<String, String> parents =
        SidecarTacMapper.toClassParents(
            Json.parseObject(
                "{\"types\":["
                    + type("Lonely", null)
                    + ",{\"fqn\":\"pkg.Plain\",\"simpleName\":\"Plain\"}"
                    + "]}"));

    assertThat(parents)
        .as(
            "the table maps a subclass to its superclass, and a class with no superclass has no"
                + " entry in it")
        .isEmpty();
  }

  @Test
  @DisplayName("a response without the channel gives an empty hierarchy")
  void aResponseWithoutTheChannelGivesAnEmptyHierarchy() {
    assertThat(SidecarTacMapper.toClassParents(Json.parseObject("{}")))
        .as("a sidecar that sends no types declares no hierarchy, and that is not an error")
        .isEmpty();
    assertThat(SidecarTacMapper.toClassParents(null)).isEmpty();
  }

  @Test
  @DisplayName("two classes of the same name keep the first declaration")
  void twoClassesOfTheSameNameKeepTheFirstDeclaration() {
    Map<String, String> parents =
        SidecarTacMapper.toClassParents(
            Json.parseObject(
                "{\"types\":["
                    + "{\"simpleName\":\"Twin\",\"superType\":\"First\"},"
                    + "{\"simpleName\":\"Twin\",\"superType\":\"Second\"}"
                    + "]}"));

    assertThat(parents)
        .as("the engine's table keeps the first registration, and the reader has to agree with it")
        .containsEntry("Twin", "First")
        .hasSize(1);
  }
}
