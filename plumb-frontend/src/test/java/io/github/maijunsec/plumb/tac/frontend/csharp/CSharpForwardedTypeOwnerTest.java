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
package io.github.maijunsec.plumb.tac.frontend.csharp;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A type the compiler could not bind is named by the archive that forwards it.
 *
 * <p><b>Why this is a question of its own.</b> The concrete ADO.NET provider ({@code
 * System.Data.SqlClient}) ships as a NUGET PACKAGE, so a machine without that package restored
 * cannot bind the type at all. The compiler then hands back an error type that carries the SIMPLE
 * name only, and the owner of the call was {@code SqlCommand} -- a name no catalogue pattern can
 * match, because every one of them names a namespace. The call was real and the catalogue could not
 * see it.
 *
 * <p><b>Why the forwarding table answers it.</b> The shared framework's {@code System.Data}
 * assembly carries a TYPE FORWARD for every type of the package: it says where the type lives even
 * when the assembly that declares it is not referenced. Reading that table gives the full name
 * back, so the owner carries its namespace and the sink catalogue can reach the call.
 *
 * <p>The test therefore pins the OWNER NAME, which is the thing the catalogue matches on.
 */
@DisplayName("C#: a type from an absent package is named by the forwarding table")
class CSharpForwardedTypeOwnerTest {

  private static CSharpTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new CSharpTestSupport();
  }

  @AfterAll
  static void tearDown() {
    if (support != null) {
      support.close();
    }
  }

  /**
   * A construction of the provider's command type.
   *
   * <p>The package is NOT installed on the machine that runs the test, and that is the point: the
   * type cannot be bound, and the owner still has to carry the namespace the package declares.
   */
  private static final String SOURCE =
      """
      using System.Data.SqlClient;

      namespace Demo;

      public class Sink
      {
          public void Run(SqlConnection connection, string name)
          {
              SqlCommand command = new SqlCommand(name, connection);
              command.ExecuteNonQuery();
          }
      }
      """;

  @Test
  @DisplayName("the construction's owner carries the namespace the package declares")
  void theConstructionOwnerCarriesTheNamespace() {
    TacFunction function = functionNamed(support.parse(SOURCE).functions(), "Run");

    String constructor = null;
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.NEW && instruction.calleeSig != null) {
        constructor = instruction.calleeSig;
      }
    }

    assertThat(constructor)
        .as("the construction must name the class it constructs, with its namespace")
        .isEqualTo("System.Data.SqlClient.SqlCommand.<init>/2");
  }

  private static TacFunction functionNamed(List<TacFunction> functions, String name) {
    for (TacFunction function : functions) {
      if (name.equals(function.name())) {
        return function;
      }
    }
    throw new AssertionError(
        "no function named '"
            + name
            + "' in "
            + functions.stream().map(TacFunction::name).toList());
  }
}
