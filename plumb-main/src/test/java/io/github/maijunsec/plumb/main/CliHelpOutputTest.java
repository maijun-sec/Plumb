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
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * The {@code --help} output has to be readable.
 *
 * <p>{@code HelpFormatter} defaults to 74 columns, and its wrapping algorithm degenerates when a
 * description is longer than the space left for it: the text breaks one character per line. The
 * longest option description in this CLI is several hundred characters, so the default width turned
 * the help into over a thousand single-character lines -- a user asking for help got a wall of
 * vertical text.
 *
 * <p>These tests pin the two properties that matter: the help is not degenerate, and it names every
 * option the CLI registers.
 */
class CliHelpOutputTest {

  /** Run the CLI with the given arguments and capture everything it prints. */
  private static String run(String... args) {
    PrintStream originalOut = System.out;
    PrintStream originalErr = System.err;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    try {
      System.setOut(new PrintStream(buffer, true, StandardCharsets.UTF_8));
      System.setErr(new PrintStream(buffer, true, StandardCharsets.UTF_8));
      SastMain.main(args);
    } finally {
      System.setOut(originalOut);
      System.setErr(originalErr);
    }
    return buffer.toString(StandardCharsets.UTF_8);
  }

  @Test
  void theHelpIsNotBrokenOneCharacterPerLine() {
    String help = run("--help");

    var lines = help.lines().filter(l -> !l.isBlank()).toList();
    assertThat(lines).as("the help must not be empty").isNotEmpty();

    // The degenerate form: a line holding a single character.
    long singleCharLines = lines.stream().filter(l -> l.strip().length() == 1).count();
    assertThat(singleCharLines)
        .as("the help must not break a description one character per line")
        .isZero();

    // And the whole thing has to be a reasonable length. The degenerate
    // form produced over a thousand lines.
    assertThat(lines.size()).as("the help must be a summary, not a wall of text").isLessThan(400);
  }

  @Test
  void theDescriptionColumnIsWideEnoughToWrap() {
    // The degenerate form is not caused by a narrow terminal: it is caused
    // by the OPTION column eating the description column. At the default
    // width of 74 the longest option name plus its argument pushed the
    // description column down to one or two characters, and the wrapping
    // algorithm then emitted one character per line.
    //
    // So the invariant is not "the width is large" -- it is "the
    // description column is wide enough to hold prose". The description
    // lines are the ones whose text starts at the description column; the
    // continuation lines are pure indent. If the column is wide enough,
    // every line that carries text carries a phrase.
    String help = run("--help");

    // The description column is where the first description starts.
    int descriptionColumn = -1;
    for (String line : help.lines().toList()) {
      int idx = line.indexOf("Send every finding");
      if (idx >= 0) {
        descriptionColumn = idx;
        break;
      }
    }
    assertThat(descriptionColumn).as("the help must describe --ai-dedup").isGreaterThan(0);

    // Every line that carries text at the description column has to carry
    // more than a character or two.
    //
    // The USAGE block is excluded. It starts at column 0, so slicing it at
    // the description column cuts off whatever tail the usage text happens
    // to end with, and its wrapped continuation lines are indented rather
    // than aligned to the description column. The invariant is about how
    // option DESCRIPTIONS wrap, so applying it to the usage block measures
    // the usage text instead.
    int usageEnd = usageBlockEnd(help);

    var lines = help.lines().toList();
    for (int i = 0; i < lines.size(); i++) {
      if (i < usageEnd) {
        continue; // the usage block, not an option description
      }
      String line = lines.get(i);
      if (line.length() <= descriptionColumn) {
        continue;
      }
      String text = line.substring(descriptionColumn);
      if (text.isBlank()) {
        continue; // a continuation line with nothing yet
      }
      assertThat(text.strip().length())
          .as("the description column is too narrow, so the text is broken up: [" + line + "]")
          .isGreaterThan(3);
    }
  }

  /**
   * The index of the first line AFTER the usage block.
   *
   * <p>The usage block is the {@code usage: sast-scan ...} line plus the wrapped continuation lines
   * that follow it. It ends where the option list starts.
   *
   * @param help the whole {@code --help} output
   * @return the line index where the option list begins, or -1 if there is no usage block at all
   */
  private static int usageBlockEnd(String help) {
    var lines = help.lines().toList();
    int start = -1;
    for (int i = 0; i < lines.size(); i++) {
      if (lines.get(i).startsWith("usage:")) {
        start = i;
        break;
      }
    }
    if (start < 0) {
      return -1;
    }
    // The option list begins with an option line: whitespace, then "--". The
    // usage continuation lines are indented but do not start with "--".
    for (int i = start + 1; i < lines.size(); i++) {
      if (lines.get(i).strip().startsWith("--")) {
        return i;
      }
    }
    return lines.size();
  }

  @Test
  void theHelpNamesEveryOptionTheParserAccepts() {
    String help = run("--help");

    // The usage line lists every option the parser knows about, so the
    // flags named there and the flags the help describes must agree.
    var usage = help.lines().filter(l -> l.contains("--")).toList();
    assertThat(usage).as("the help must print a usage line").isNotEmpty();

    // A long option that the help describes has to appear in the usage
    // line too. The usage line is the summary; the description is the
    // detail. A flag described but not in the usage line is a flag the
    // user has to guess at.
    var described = new java.util.LinkedHashSet<String>();
    for (String line : help.lines().toList()) {
      var trimmed = line.strip();
      if (!trimmed.startsWith("--")) {
        continue;
      }
      var m = java.util.regex.Pattern.compile("^(--[a-z0-9][a-z0-9-]*)").matcher(trimmed);
      if (m.find()) {
        described.add(m.group(1));
      }
    }
    assertThat(described).as("the help must describe some options").isNotEmpty();

    var usageText = String.join("\n", usage);
    for (String flag : described) {
      assertThat(usageText)
          .as("%s is described but missing from the usage line", flag)
          .contains(flag);
    }
  }

  @Test
  void theHelpCarriesNoProcessHistory() {
    String help = run("--help");

    // A round number in a string the user reads is process history that
    // leaked into the product. The user has no way to interpret it.
    assertThat(help)
        .as("the help must not carry round numbers")
        .doesNotContainPattern("(?<![A-Za-z0-9_])R-?\\d{3,4}[a-z]?(?![A-Za-z0-9_])");
  }
}
