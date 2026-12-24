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
package io.github.maijunsec.plumb.dfa.integration;

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.TreeSet;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

/**
 * Dump the unique CALL signatures actually emitted by TAC for a Juliet CWE file. Helps identify
 * which sink patterns are missing from sink-families.yaml.
 */
@Disabled(
    "This class DUMPS: it prints the CALL signatures TAC emits for a corpus file so the sink"
        + " catalogue can be checked by hand. It never tested a finding, so a green here says"
        + " nothing about the engine -- which is why it is not a CI guard. The old reason (a"
        + " TacProgram import drift) was false: the import is"
        + " io.github.maijunsec.plumb.tac.ir.TacProgram and that type exists. Run it explicitly"
        + " when the signatures are wanted.")
class R505CweSigDump {

  @Test
  void dump134() throws Exception {
    dump(
        "CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__connect_tcp_format_01.java");
  }

  @Test
  void dump80() throws Exception {
    dump("CWE80_XSS/s01/CWE80_XSS__CWE182_Servlet_connect_tcp_01.java");
  }

  @Test
  void dump113() throws Exception {
    dump(
        "CWE113_HTTP_Response_Splitting/s01/CWE113_HTTP_Response_Splitting__connect_tcp_setHeader_01.java");
  }

  @Test
  void dump643() throws Exception {
    dump("CWE643_Xpath_Injection/s01/CWE643_Xpath_Injection__connect_tcp_compile_01.java");
  }

  @Test
  void dump90() throws Exception {
    dump("CWE90_LDAP_Injection/CWE90_LDAP_Injection__connect_tcp_01.java");
  }

  @Test
  void dump23() throws Exception {
    dump("CWE23_Relative_Path_Traversal/CWE23_Relative_Path_Traversal__connect_tcp_01.java");
  }

  @Test
  void dump601() throws Exception {
    dump("CWE601_Open_Redirect/s01/CWE601_Open_Redirect__connect_tcp_sendRedirect_01.java");
  }

  @Test
  void dump789() throws Exception {
    dump(
        "CWE789_Uncontrolled_Mem_Alloc/s01/CWE789_Uncontrolled_Mem_Alloc__connect_tcp_readLine_01.java");
  }

  @Test
  void dump36() throws Exception {
    dump("CWE36_Absolute_Path_Traversal/CWE36_Absolute_Path_Traversal__connect_tcp_01.java");
  }

  private void dump(String relPath) throws Exception {
    Path p = Paths.get("D:/work/tmp/Juliet_Java/src/testcases/" + relPath);
    if (!Files.isRegularFile(p)) {
      System.out.println("R505 " + relPath + ": file not found");
      return;
    }
    ParsedSource src = new JavaSourceParser().parse(p);
    TacProgram prog = new TacTranslator(src).translate();
    TreeSet<String> sigs = new TreeSet<>();
    for (TacFunction fn : prog.functions()) {
      for (TacInstruction ins : fn.instructions()) {
        if (ins.calleeSig != null) sigs.add(ins.calleeSig);
      }
    }
    System.out.println("R505 " + relPath + " (unique sigs=" + sigs.size() + ")");
    for (String s : sigs) {
      // Show everything but skip CWE80 internal helper classes
      if (s.contains("IO.")) continue;
      System.out.println("    " + s);
    }
  }
}
