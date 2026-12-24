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
package io.github.maijunsec.plumb.tac.translate;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.tac.ir.MergedProgram;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A lambda's identity is its class plus its name, and the name alone is not an identity.
 *
 * <h2>Why this is pinned here</h2>
 *
 * <p>The merged view keys a function on {@code "<enclosing class> :: <signature>"}, and the merged
 * view is what the analysis runs on. A lambda body is lowered to a synthetic function named {@code
 * lambda$N}, and the counter is a PROGRAM-WIDE counter of the TRANSLATOR -- and the translator is
 * one per FILE. So the first lambda of every file of a directory is called {@code lambda$0}.
 *
 * <p>The lambda carried no enclosing class, so its key was the bare signature, and every file's
 * first lambda wanted the same key. The merge kept one of them and DROPPED the rest, with no drop
 * record and no problem to say so: a whole directory's lambda bodies never reached the analysis.
 * The one that survived answered every lambda call in the project, so a tainted value could flow
 * into another file's lambda body -- and into a sink that file never wrote.
 *
 * <p>The measured cost on the Java corpus was 225 dropped lambda bodies across six suites, ten of
 * them holding a sink.
 */
@DisplayName("Java: a lambda carries the class that declares it")
class LambdaIdentityKeepsItsClassTest {

  /** A class with one method, in the package the source declares, and a lambda in that method. */
  private static String sourceIn(String packageName, String className) {
    return "package "
        + packageName
        + ";\n\n"
        + "public class "
        + className
        + " {\n"
        + "  public String toString() {\n"
        + "    java.util.function.Function<String,String> f = s -> s.trim();\n"
        + "    return f.apply(\"helper\");\n"
        + "  }\n"
        + "}\n";
  }

  /** Parse a source file and lower it into a program. */
  private static TacProgram lower(Path dir, String fileName, String source) throws IOException {
    Path file = dir.resolve(fileName);
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    return new TacTranslator(parsed).translate();
  }

  /** The functions whose name is a lambda's, in the order the program holds them. */
  private static List<TacFunction> lambdas(TacProgram program) {
    return program.functions().stream().filter(fn -> fn.name().startsWith("lambda$")).toList();
  }

  @Test
  @DisplayName("a lambda carries the class whose method holds it")
  void aLambdaCarriesTheClassThatHoldsIt(@TempDir Path dir) throws IOException {
    TacProgram program = lower(dir, "Helper.java", sourceIn("pkg.one", "Helper"));

    assertThat(lambdas(program)).as("the lambda is lowered to a function").hasSize(1);
    assertThat(lambdas(program).get(0).enclosingClass())
        .as(
            "the declaring class is what tells this lambda from another file's lambda of the same"
                + " name -- without it the merge keeps one of them and drops the other")
        .isEqualTo("pkg.one.Helper");
  }

  @Test
  @DisplayName("a lambda in a nested class carries the nested class")
  void aLambdaInANestedClassCarriesTheNestedClass(@TempDir Path dir) throws IOException {
    String source =
        """
        package pkg.one;

        public class Outer {
          static class Inner {
            public String toString() {
              java.util.function.Function<String,String> f = s -> s.trim();
              return f.apply("helper");
            }
          }
        }
        """;
    TacProgram program = lower(dir, "Outer.java", source);

    assertThat(lambdas(program)).as("the lambda is lowered to a function").hasSize(1);
    assertThat(lambdas(program).get(0).enclosingClass())
        .as("a nested class's lambda belongs to the nested class, not to the outer one")
        .isEqualTo("pkg.one.Outer$Inner");
  }

  @Test
  @DisplayName("two files with a lambda each keep both lambdas")
  void twoFilesWithALambdaEachKeepBothLambdas(@TempDir Path dir) throws IOException {
    TacProgram one = lower(dir, "HelperOne.java", sourceIn("pkg.one", "HelperOne"));
    TacProgram two = lower(dir, "HelperTwo.java", sourceIn("pkg.two", "HelperTwo"));

    assertThat(lambdas(one)).as("the first file holds one lambda").hasSize(1);
    assertThat(lambdas(two)).as("the second file holds one lambda").hasSize(1);
    assertThat(lambdas(one).get(0).signature())
        .as("both lambdas are named by a per-file counter, so they share a signature")
        .isEqualTo(lambdas(two).get(0).signature());

    MergedProgram merged = new MergedProgram(List.of(one, two));

    assertThat(lambdas(merged.asProgram()))
        .as(
            "the two lambdas share a name AND a signature, so only the declaring class tells them"
                + " apart -- without it one of the two bodies is dropped from the analysis")
        .hasSize(2);
    assertThat(lambdas(merged.asProgram()))
        .extracting(TacFunction::enclosingClass)
        .containsExactlyInAnyOrder("pkg.one.HelperOne", "pkg.two.HelperTwo");
  }

  @Test
  @DisplayName("a lambda's call names the class that declares it")
  void aLambdaCallNamesTheClassThatDeclaresIt(@TempDir Path dir) throws IOException {
    TacProgram program = lower(dir, "Helper.java", sourceIn("pkg.one", "Helper"));

    List<String> callees = new java.util.ArrayList<>();
    for (TacFunction fn : program.functions()) {
      for (TacInstruction ins : fn.instructions()) {
        if (ins.kind != TacInstruction.Kind.CALL || ins.calleeSig == null) {
          continue;
        }
        if (!ins.calleeSig.contains("lambda$")) {
          continue;
        }
        callees.add(ins.calleeSig);
      }
    }

    assertThat(callees)
        .as(
            "the call has to name the declaring class: the engine resolves a call by name and"
                + " arity, and a project of many files has many lambdas named lambda$0")
        .containsExactly("pkg.one.Helper.lambda$0/1");
  }
}
