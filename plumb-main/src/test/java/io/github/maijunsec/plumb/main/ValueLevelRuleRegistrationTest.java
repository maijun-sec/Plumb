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

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The value-level rules have to be visible to the engine, not only to the findings.
 *
 * <p><b>What this pins.</b> A checker that builds its finding inline -- rather than going through
 * the taint framework -- declares its own rule metadata, and that declaration is what the rule id
 * -&gt; CWE map and the {@code --rule} filter are built from. A rule that reports findings but
 * declares nothing is invisible to both: it cannot be selected on its own and it does not appear in
 * the rule list.
 *
 * <p>The three rules here are the ones that judge the primitive a program picks: a broken hash, a
 * broken cipher, a predictable generator.
 */
class ValueLevelRuleRegistrationTest {

  @Test
  @DisplayName("the value-level rules are in the engine's rule map with their CWE")
  void theValueLevelRulesAreInTheRuleMap() {
    ScanRunner runner = new ScanRunner(new ScanConfig());
    Map<String, List<String>> map = runner.liveRuleCweMap();

    assertThat(map)
        .as("a rule that reports findings has to be in the map the engine reads")
        .containsKey("dfa-value-weak-hash")
        .containsKey("dfa-value-weak-cipher")
        .containsKey("dfa-value-predictable-random");

    assertThat(map.get("dfa-value-weak-hash")).contains("CWE-328");
    assertThat(map.get("dfa-value-weak-cipher")).contains("CWE-327");
    assertThat(map.get("dfa-value-predictable-random")).contains("CWE-330");
  }

  @Test
  @DisplayName("the value-level rules are on by default")
  void theValueLevelRulesAreOnByDefault() {
    ScanConfig config = new ScanConfig();
    assertThat(config.runValueWeakHash).as("a new rule is on unless someone turns it off").isTrue();
    assertThat(config.runValueWeakCipher).isTrue();
    assertThat(config.runValuePredictableRandom).isTrue();
  }
}
