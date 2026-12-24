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
package io.github.maijunsec.plumb.dfa.checkers;

import io.github.maijunsec.plumb.tac.ir.TacInstruction;

/**
 * What counts as a call the ORM rules may read.
 *
 * <p><b>Why a black-box call counts.</b> A framework accessor -- Doctrine's {@code EntityManager},
 * SQLAlchemy's {@code Session}, TypeORM's {@code EntityManager} -- has its implementation in a
 * LIBRARY, not in the program being analysed. The front end therefore cannot resolve it and lowers
 * it as an {@link TacInstruction.Kind#UNINTERPRETED} rather than a {@link
 * TacInstruction.Kind#CALL}: the call's effect is unknown, but its NAME and its OWNER are known.
 *
 * <p>Those two are exactly what the ORM rules read. A rule that only looked at {@code CALL} would
 * therefore speak about the application's OWN repository classes and stay silent about the ORM
 * framework the application actually queries -- which is the half that matters. So the rules read
 * both, and the ORM evidence still decides whether the owner is an ORM at all.
 *
 * <p><b>Why the black-box call is still gated.</b> Reading a black box widens the set of calls the
 * rules consider; it does not widen the set of calls they fire on. The owner still has to be an ORM
 * accessor by the shared evidence, and the method name still has to be one the language's ORM uses.
 * A {@code Map.get} on an unresolved map is a black-box call with the name {@code get} and the
 * owner {@code java.util.Map}, and the evidence says the owner is a platform type -- so the rule
 * stays quiet.
 */
public final class OrmCalls {

  private OrmCalls() {}

  /**
   * Is this instruction a call the ORM rules may read?
   *
   * @param ins the instruction to read
   * @return whether the instruction is a call of a kind the rules read
   */
  public static boolean isCall(TacInstruction ins) {
    if (ins == null) return false;
    return ins.kind == TacInstruction.Kind.CALL || ins.kind == TacInstruction.Kind.UNINTERPRETED;
  }
}
