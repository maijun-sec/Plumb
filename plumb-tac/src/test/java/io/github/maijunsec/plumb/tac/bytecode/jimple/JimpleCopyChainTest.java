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
package io.github.maijunsec.plumb.tac.bytecode.jimple;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import sootup.core.jimple.common.Local;
import sootup.core.types.PrimitiveType;

/**
 * The copy-chain walk that finds the allocation behind a constructor call has to terminate.
 *
 * <p>The chain is built from whatever the class file contains, and a cast assignment can point a
 * local at itself or at a local that points back. The walk used to follow {@code copyOf} with no
 * bound, so such a body hung the conversion -- and the scanner reads class files it did not
 * compile, which is the whole point of the bytecode path.
 */
class JimpleCopyChainTest {

  private static Local local(String name) {
    return new Local(name, PrimitiveType.getInt());
  }

  @Test
  @Timeout(20)
  void localThatIsNotACopyIsItsOwnRoot() {
    Map<Local, Local> copyOf = new HashMap<>();
    Local base = local("r0");
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, base)).isSameAs(base);
  }

  @Test
  @Timeout(20)
  void acyclicChainResolvesToItsRoot() {
    Local r0 = local("r0");
    Local r1 = local("r1");
    Local r2 = local("r2");
    Map<Local, Local> copyOf = new HashMap<>();
    copyOf.put(r2, r1);
    copyOf.put(r1, r0);
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, r2)).isSameAs(r0);
  }

  @Test
  @Timeout(20)
  void selfCopyIsCyclic() {
    Local r1 = local("r1");
    Map<Local, Local> copyOf = new HashMap<>();
    copyOf.put(r1, r1);
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, r1)).isNull();
  }

  @Test
  @Timeout(20)
  void twoLocalCycleIsCyclic() {
    Local r1 = local("r1");
    Local r2 = local("r2");
    Map<Local, Local> copyOf = new HashMap<>();
    copyOf.put(r1, r2);
    copyOf.put(r2, r1);
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, r1)).isNull();
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, r2)).isNull();
  }

  @Test
  @Timeout(20)
  void cycleBehindATailIsStillCyclic() {
    Local r0 = local("r0");
    Local r1 = local("r1");
    Local r2 = local("r2");
    Local r3 = local("r3");
    Map<Local, Local> copyOf = new HashMap<>();
    copyOf.put(r3, r2); // tail into the cycle
    copyOf.put(r2, r1);
    copyOf.put(r1, r2); // the cycle
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, r3)).isNull();
    assertThat(JimpleToTacConverter.resolveCopyRoot(copyOf, r0)).isSameAs(r0);
  }

  @Test
  @Timeout(20)
  void nullBaseIsNull() {
    assertThat(JimpleToTacConverter.resolveCopyRoot(new HashMap<>(), null)).isNull();
  }
}
