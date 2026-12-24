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
package io.github.maijunsec.plumb.tac.ir;

/**
 * The owner and the method name of a callee signature.
 *
 * <p><b>Why this is a pair and not two strings.</b> A caller that reads a callee signature usually
 * wants the method name -- "is this call to {@code equals}?" -- but a caller that reasons about
 * <em>which</em> method it is wants the owner as well: "is this call on the enclosing class?".
 * Cutting the signature once and handing both parts back is what keeps the two answers describing
 * the same cut.
 *
 * <p><b>What the owner is when there is none.</b> A signature that names no owner at all ({@code
 * "run/1"}) has an empty owner, not a missing one: the owner is the part BEFORE the separator, and
 * there was no separator. A caller that treats "no owner" and "an empty owner" as the same thing is
 * right; one that treats them as different is asking a question the signature does not answer.
 *
 * @param owner the part before the owner separator; empty when the signature names no owner
 * @param method the method name
 */
public record CalleeOwnerMethod(String owner, String method) {}
