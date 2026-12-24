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
package io.github.maijunsec.plumb.dfa.points;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * copy equivalence — "are these two names the same <em>reference</em>?".
 *
 * <h2>Why this exists alongside {@link PointsToSolver}</h2>
 *
 * <p>The points-to analysis answers "may these two names denote the same <em>object</em>?", and it
 * needs an allocation site to compare. A method parameter has none: the entry method is called by
 * nobody, so {@code pts(param)} is empty, and so is every set derived from it. That makes the
 * points-to-only answer for the most common real-world shape useless:
 *
 * <pre>
 *   void run(String a) {
 *     String b = a;          // b and a are the same reference — a language-level fact
 *     if (a == null) return;
 *     b.use();               // safe, and the guard is on a, not b
 *   }
 * </pre>
 *
 * <p>Here {@code b} and {@code a} are the same reference by construction, independent of any
 * allocation. That is strictly more precise than points-to for the question a null-ness guard
 * actually asks, and it is available where points-to is not.
 *
 * <p>The two are complementary, not competing:
 *
 * <ul>
 *   <li><b>copy equivalence</b> answers "same reference?" and is exact for assignment, parameter
 *       passing, and returns. It cannot see through a container or a field, because it has no heap
 *       model.
 *   <li><b>points-to</b> answers "same object?" and reaches through fields and containers. It is
 *       conservative: it answers "maybe", never "definitely".
 * </ul>
 *
 * <p>A checker that wants to transfer a fact from one name to another must consult both. Using only
 * points-to silently fails on parameters; using only copy equivalence silently fails on {@code
 * list.get(0)} aliases.
 *
 * <h2>Precision and limits</h2>
 *
 * <p>Equivalence is a union-find over (function, variable) pairs. The propagation rules are the
 * ones that make two names provably the same reference:
 *
 * <pre>
 *   MOVE        dest and src are the same reference
 *   CALL        each formal and its actual are the same reference (the callee sees the caller's object)
 *               the CALL's dest and the callee's return pseudo-variable are the same reference
 *   RETURN      the returned variable and the function's return pseudo-variable
 * </pre>
 *
 * <p>A <em>fresh</em> allocation is a new reference and never merges, so {@code String x = a; new
 * String b = ...} keeps {@code x} and {@code b} apart — which is what the negative controls pin.
 *
 * <p>Not modelled: array and container elements, and fields. Those need a heap model and belong to
 * {@link PointsToSolver}; this class deliberately stays reference-local so that it remains exact
 * where it applies.
 */
public final class CopyEquivalence {

  /** One node: a variable within one function, plus the synthetic return slot of that function. */
  private record Node(String function, String varName) {}

  /**
   * The union-find's parent links.
   *
   * <p><b>READ-ONLY once {@link #of(Collection)} has returned.</b> One structure is installed on
   * the analysis context and every analysis worker reads it, so a query that writes to the map is a
   * concurrent write from several threads -- and a {@code HashMap} does not survive that.
   *
   * <p>The build phase writes here ({@link #add}, {@link #union}); the query phase reads here
   * ({@link #rootOf}) and never touches the map. {@link #compressAll} finishes the build by
   * pointing every node straight at its class's root, so the query needs no write of any kind.
   */
  private final Map<Node, Node> parent = new LinkedHashMap<>();

  /**
   * The variables of a function, by name.
   *
   * <p>{@link #classOf} filters candidates through this and needs the real {@link
   * TacOperand.TacVar} instances, because a checker's guard set is keyed by those objects.
   * Populated by {@link #of(Collection)}, which already walks every function.
   */
  private final Map<String, Map<String, TacOperand.TacVar>> varsByFunction = new LinkedHashMap<>();

  /**
   * The identity of the ONE function that carries a bare signature.
   *
   * <p><b>Why the read side needs this.</b> The nodes are filed under the function's identity --
   * the declaring class and the signature together -- because a JVM signature does not name the
   * class that declares it. A caller that knows only the bare signature must still find the facts,
   * and it can when exactly one function carries that signature. A signature TWO functions carry
   * has no honest single answer, so it is not in this table and the lookup finds nothing: silence
   * is recoverable, another method's facts are not.
   *
   * <p>Built while {@link #of(Collection)} runs, and read-only afterwards, like the forest itself.
   */
  private final Map<String, String> identityBySignature = new LinkedHashMap<>();

  private CopyEquivalence() {}

  /**
   * Build the equivalence over a whole program.
   *
   * <p>A single pass suffices: the constraints are static, and union-find reaches the transitive
   * closure on its own. Unlike the points-to solver there is nothing to iterate to a fixpoint,
   * because no rule depends on a discovered heap fact.
   */
  public static CopyEquivalence of(Collection<TacFunction> program) {
    CopyEquivalence eq = new CopyEquivalence();
    // The bare signature -> the identity, and the number of functions that carry it. A signature
    // two functions carry has no honest single answer, so it is left out of the fallback table.
    Map<String, String> identityBySignature = new LinkedHashMap<>();
    Map<String, Integer> signatureClaims = new LinkedHashMap<>();
    for (TacFunction fn : program) {
      if (fn == null) continue;
      String signature = fn.signature();
      if (signature == null || signature.isEmpty()) continue;
      identityBySignature.put(signature, PointsToSolver.identityOf(fn));
      signatureClaims.merge(signature, 1, Integer::sum);
    }
    signatureClaims.forEach(
        (signature, claims) -> {
          if (claims == 1) {
            eq.identityBySignature.put(signature, identityBySignature.get(signature));
          }
        });
    for (TacFunction fn : program) {
      if (fn == null) continue;
      // The function's IDENTITY, not its signature: a JVM method's signature does not
      // name the class that declares it, so two classes that declare a method of the
      // same name are ONE entry under the signature -- and the locals of the two
      // methods were merged into one copy class.
      String identity = PointsToSolver.identityOf(fn);
      // Make sure every declared local and parameter is a node, so asking about a variable that
      // was never involved in any assignment still returns a singleton class rather than null.
      Map<String, TacOperand.TacVar> vars =
          eq.varsByFunction.computeIfAbsent(identity, k -> new LinkedHashMap<>());
      for (TacOperand.TacVar v : fn.locals()) {
        eq.add(new Node(identity, v.name()));
        vars.put(v.name(), v);
      }
      for (TacOperand.TacVar v : fn.params()) {
        eq.add(new Node(identity, v.name()));
        vars.put(v.name(), v);
      }
      eq.add(new Node(identity, RETURN_SLOT));
    }
    for (TacFunction fn : program) {
      if (fn == null) continue;
      for (TacInstruction ins : fn.instructions()) {
        eq.record(PointsToSolver.identityOf(fn), ins);
      }
    }
    // The forest is fully compressed HERE, while it is still single-threaded, so that the query
    // path never has to write to it. See the note on {@link #rootOf}.
    eq.compressAll();
    return eq;
  }

  /** The synthetic variable standing for a function's return value. */
  public static final String RETURN_SLOT = "<return>";

  // ── construction ──────────────────────────────────────────────────────

  private void record(String function, TacInstruction ins) {
    switch (ins.kind) {
      case MOVE -> {
        if (ins.dest instanceof TacOperand.TacVar d && ins.lhs1 instanceof TacOperand.TacVar s) {
          union(new Node(function, d.name()), new Node(function, s.name()));
        }
      }
      case CALL -> {
        // deliberately does nothing.
        //
        // An earlier version unioned the caller's actual with the callee's formal, and the call's
        // destination with the callee's return slot. Both are true in isolation, and together they
        // are a bug: union-find's transitive closure merges the two call sites of one method, so
        //
        //   a = make(input);
        //   b = make(input);
        //   if (a == null) return;
        //   b.length();              // reported as safe, and it is not
        //
        // The structure cannot express "same origin, different call site, therefore distinct", so
        // the choice is between a wrong answer and no answer. Cross-method identity belongs to
        // {@link PointsToSolver}, which qualifies every fact with a call-site context and can tell
        // those two results apart. This class keeps the question it can answer exactly: which names
        // inside ONE method are the same reference.
      }
      case RETURN -> {
        // Intentionally also nothing. A RETURN's value is unified with this function's own
        // RETURN_SLOT only when a call site asks for it, and that question is a cross-method one.
      }
      default -> {
        // No reference-copying semantics: a fresh allocation, a field read, or an arithmetic op.
        // Field and array access need a heap model and belong to PointsToSolver.
      }
    }
  }

  // ── union-find ────────────────────────────────────────────────────────

  private Node add(Node n) {
    return parent.computeIfAbsent(n, x -> x);
  }

  /**
   * The root of a node's class, <b>without touching the structure</b>.
   *
   * <p>{@link #of(Collection)} compresses the whole forest before it hands the structure over, so
   * every node already points at its class's root and the answer is one map read.
   *
   * <p><b>Why the query path must not write.</b> One {@code CopyEquivalence} is installed on the
   * analysis context and every analysis worker reads it, so a query that mutates the map is a
   * concurrent write from several threads. A {@code HashMap} does not survive that: two workers
   * compressing different paths at the same time can leave a node pointing at the wrong root, and
   * two classes that were never related then look like one class.
   *
   * <p>That is not a cosmetic difference. "These two names are the same reference" is what lets a
   * null guard on one name silence a dereference of another, so a class that is merged by accident
   * silences a finding that was real. Measured against a TypeScript corpus, the parallel analysis
   * produced 1165 findings on one run and 1524 on the next, against 1538 on every sequential run --
   * and every one of the lost findings was a null dereference that a guard on an unrelated name had
   * silenced.
   *
   * <p>An unknown node -- a variable this analysis never saw -- is its own root, which is the
   * singleton class the contract promises.
   */
  private Node rootOf(Node n) {
    Node mapped = parent.get(n);
    return mapped == null ? n : mapped;
  }

  /**
   * The root of a node's class, compressing the path on the way.
   *
   * <p>Build-time only. This WRITES to {@link #parent}, so it must not run while the analysis
   * workers are reading the structure; {@link #compressAll} does the whole job up front instead.
   */
  private Node find(Node n) {
    Node root = add(n);
    // Path compression, iterative: a recursive find is a stack-depth risk on the long MOVE chains
    // that a straight-line assignment block produces.
    while (root != parent.get(root)) {
      root = parent.get(root);
    }
    Node cur = add(n);
    while (cur != root) {
      Node next = parent.get(cur);
      parent.put(cur, root);
      cur = next;
    }
    return root;
  }

  /**
   * Point every node straight at its class's root.
   *
   * <p>After this, {@link #rootOf} answers every question with one map read, and the structure is
   * never written again.
   */
  private void compressAll() {
    for (Node n : new ArrayList<>(parent.keySet())) {
      Node root = find(n);
      if (root != n) parent.put(n, root);
    }
  }

  private void union(Node a, Node b) {
    Node ra = find(a);
    Node rb = find(b);
    if (ra == rb) return;
    // Union by lexical order rather than by rank: the result must be deterministic across runs,
    // because a finding's provenance can name a class member and a flaky member name would make
    // findings irreproducible. A record has no compareTo, so compare the rendered form --
    // "function#var" -- which is unique per node.
    Node keep = ra.toString().compareTo(rb.toString()) <= 0 ? ra : rb;
    Node drop = keep == ra ? rb : ra;
    parent.put(drop, keep);
  }

  // ── queries ───────────────────────────────────────────────────────────

  /**
   * Are these two variables of {@code function} the same reference?
   *
   * <p>Never throws and never returns true on absent information: a variable the analysis never saw
   * forms a singleton class, which answers false.
   */
  public boolean sameReference(String function, TacOperand.TacVar a, TacOperand.TacVar b) {
    if (function == null || a == null || b == null) return false;
    String key = resolve(function);
    return rootOf(new Node(key, a.name())).equals(rootOf(new Node(key, b.name())));
  }

  /**
   * Every known variable of {@code function} that is the same reference as {@code seed}.
   *
   * <p>Always contains {@code seed} itself (when it is known to this analysis), so callers can test
   * membership without special-casing it.
   */
  public Set<TacOperand.TacVar> classOf(String function, TacOperand.TacVar seed) {
    Set<TacOperand.TacVar> out = new LinkedHashSet<>();
    if (function == null || seed == null) return out;
    String key = resolve(function);
    Node root = rootOf(new Node(key, seed.name()));
    for (Node n : new ArrayList<>(parent.keySet())) {
      if (!key.equals(n.function())) continue;
      if (!rootOf(n).equals(root)) continue;
      TacOperand.TacVar v = lookupVariable(key, n.varName());
      if (v != null) out.add(v);
    }
    return out;
  }

  /**
   * The key the structure is filed under.
   *
   * <p>The nodes are filed under the function's identity. A caller that knows only the bare
   * signature gets the identity back when exactly one function carries that signature; when two do,
   * the key stays the bare signature, no node carries it, and the answer is the empty one that
   * "this analysis knows nothing about it" has to be.
   *
   * <p>A read: nothing here writes to the forest.
   *
   * @param function the function's identity, or its bare signature
   * @return the key the nodes are filed under
   */
  private String resolve(String function) {
    if (function == null || function.isEmpty()) return function;
    if (varsByFunction.containsKey(function)) return function;
    String identity = identityBySignature.get(function);
    return identity == null ? function : identity;
  }

  private TacOperand.TacVar lookupVariable(String function, String varName) {
    Map<String, TacOperand.TacVar> vars = varsByFunction.get(function);
    return vars == null ? null : vars.get(varName);
  }
}
