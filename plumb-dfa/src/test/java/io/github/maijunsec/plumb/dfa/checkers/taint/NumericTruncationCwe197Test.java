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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CWE-197: a narrowing cast of a tainted value silently drops the high bits.
 *
 * <p><b>Why this class exists.</b> The truncation checker asked the tainted-variable table for the
 * variable's NAME, while the table is keyed by the variable itself. A name is never equal to a
 * variable, so the lookup always missed and the rule could not fire on anything at all: Juliet's
 * CWE197 family (about two thousand vulnerable methods) had zero findings, and the rule looked like
 * a rule that was registered but never reached.
 *
 * <p><b>What is pinned here.</b> The rule has to fire on the shape the corpus uses -- a value read
 * from the outside, narrowed, and written out -- and it has to stay quiet on the four shapes that
 * are not a truncation: a hardcoded value, a cast that does not narrow, a widening cast, and a
 * value whose range was checked first.
 *
 * <p>Every case is a whole source file run through the real parser and translator, so what is
 * pinned is the engine's answer, not the checker's answer on hand-built IR.
 */
class NumericTruncationCwe197Test {

  private static final String RULE_ID = "dfa-taint-numeric-truncation";

  /** A value read from the outside, narrowed to a byte: the shape the corpus uses. */
  private static final String READ_THEN_NARROW =
      """
      class T1 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          byte b = (byte) data;
          System.out.println(b);
        }
      }
      """;

  /** A long read from the outside, narrowed to a byte: 64 bits into 8. */
  private static final String LONG_THEN_NARROW =
      """
      class T2 {
        void go(java.io.BufferedReader reader) throws Exception {
          long data = Long.parseLong(reader.readLine().trim());
          byte b = (byte) data;
          System.out.println(b);
        }
      }
      """;

  /**
   * The tainted value reaches the cast through a copy.
   *
   * <p>Without this one, "the rule read the source at the cast" and "the rule read the variable the
   * source happened to be named" look the same.
   */
  private static final String COPY_THEN_NARROW =
      """
      class T3 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          int copy = data;
          byte b = (byte) copy;
          System.out.println(b);
        }
      }
      """;

  /** A hardcoded value: nothing outside the program reaches the cast. */
  private static final String HARDCODED_THEN_NARROW =
      """
      class T4 {
        void go() {
          int data = 42;
          byte b = (byte) data;
          System.out.println(b);
        }
      }
      """;

  /** A cast that keeps the width: nothing is dropped. */
  private static final String SAME_WIDTH_CAST =
      """
      class T5 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          int b = (int) data;
          System.out.println(b);
        }
      }
      """;

  /** A widening cast: the value grows, it is not truncated. */
  private static final String WIDENING_CAST =
      """
      class T6 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          long b = (long) data;
          System.out.println(b);
        }
      }
      """;

  /**
   * A long narrowed to an int.
   *
   * <p>Java's own {@code (int)} on a long keeps the low 32 bits, so this <b>is</b> a truncation,
   * even though the target type looks wide compared to a byte. The width that decides is the width
   * of the SOURCE.
   */
  private static final String LONG_TO_INT =
      """
      class T9 {
        void go(java.io.BufferedReader reader) throws Exception {
          long data = Long.parseLong(reader.readLine().trim());
          int b = (int) data;
          System.out.println(b);
        }
      }
      """;

  /**
   * A value whose range was checked before the cast: the fix the CWE asks for.
   *
   * <p>This is the case the rule has to stay quiet on. A rule that fires here is worse than a rule
   * that never fires.
   */
  private static final String RANGE_CHECKED_THEN_NARROW =
      """
      class T7 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          if (data >= Byte.MIN_VALUE && data <= Byte.MAX_VALUE) {
            byte b = (byte) data;
            System.out.println(b);
          }
        }
      }
      """;

  /**
   * The control case: the range check is on <b>another</b> variable.
   *
   * <p>Without this one, "the range check silenced the report" and "the checker never entered the
   * if body" look exactly the same.
   */
  private static final String RANGE_CHECK_ON_ANOTHER_VARIABLE =
      """
      class T8 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          int other = Integer.parseInt(reader.readLine().trim());
          if (other >= Byte.MIN_VALUE && other <= Byte.MAX_VALUE) {
            byte b = (byte) data;
            System.out.println(b);
          }
        }
      }
      """;

  /**
   * The truncated value is still the attacker's value, so narrowing it again truncates again.
   *
   * <p>A cast is a MOVE for the taint state: the byte the cast produced still carries the taint of
   * the int it came from. A rule that stops tracking the value at the first truncation would miss
   * the second one.
   */
  private static final String NARROWED_TWICE =
      """
      class T10 {
        void go(java.io.BufferedReader reader) throws Exception {
          int data = Integer.parseInt(reader.readLine().trim());
          byte b = (byte) data;
          int c = b;
          byte d = (byte) c;
          System.out.println(d);
        }
      }
      """;

  @TempDir Path tmp;

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new NumericTruncationChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE_ID.equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  @Test
  void aNarrowingCastOfATaintedValueIsReported() throws Exception {
    List<Finding> found = scan(READ_THEN_NARROW, "T1.java");
    assertThat(found).as("CWE-197：读自外部的值收窄成 byte 会丢掉高位").hasSize(1);
    assertThat(found.get(0).cwe()).as("规则 id 与 CWE 必须一致").isEqualTo("CWE-197");
    assertThat(found.get(0).message()).as("finding 必须点名被收窄的那个变量").contains("data");
    assertThat(found.get(0).message()).as("finding 必须点名目标类型").contains("byte");
  }

  @Test
  void aNarrowingCastOfATaintedLongIsReported() throws Exception {
    assertThat(scan(LONG_THEN_NARROW, "T2.java")).as("CWE-197：long 收窄成 byte 同样丢高位").hasSize(1);
  }

  @Test
  void theTaintSurvivesACopyBeforeTheCast() throws Exception {
    assertThat(scan(COPY_THEN_NARROW, "T3.java")).as("CWE-197：污点经过一次赋值仍然到达收窄转换").hasSize(1);
  }

  @Test
  void aHardcodedValueIsNotReported() throws Exception {
    assertThat(scan(HARDCODED_THEN_NARROW, "T4.java")).as("常量不是外部输入，收窄它不构成 CWE-197").isEmpty();
  }

  @Test
  void aCastThatKeepsTheWidthIsNotReported() throws Exception {
    assertThat(scan(SAME_WIDTH_CAST, "T5.java")).as("int 转 int 没有丢位，不是截断").isEmpty();
  }

  @Test
  void aWideningCastIsNotReported() throws Exception {
    assertThat(scan(WIDENING_CAST, "T6.java")).as("int 转 long 是变宽，不是截断").isEmpty();
  }

  @Test
  void aLongNarrowedToAnIntIsReported() throws Exception {
    assertThat(scan(LONG_TO_INT, "T9.java")).as("long 转 int 只保留低 32 位，同样是丢高位，所以必须报").hasSize(1);
  }

  @Test
  void aRangeCheckedValueIsNotReported() throws Exception {
    assertThat(scan(RANGE_CHECKED_THEN_NARROW, "T7.java"))
        .as("先校验取值范围再收窄，正是 CWE-197 要求的修法，所以不能报")
        .isEmpty();
  }

  @Test
  void aRangeCheckOnAnotherVariableDoesNotSilenceTheReport() throws Exception {
    assertThat(scan(RANGE_CHECK_ON_ANOTHER_VARIABLE, "T8.java"))
        .as("`other` 上的范围校验对 `data` 说明不了任何事")
        .hasSize(1);
  }

  @Test
  void aValueNarrowedTwiceIsReportedTwice() throws Exception {
    assertThat(scan(NARROWED_TWICE, "T10.java"))
        .as("截断出来的那个 byte 仍然是外部来的值，再收窄一次就是第二次截断，两次都要报")
        .hasSize(2);
  }
}
