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
package io.github.maijunsec.plumb.dfa.cg;

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Build a {@link CallGraph} from a {@link GlobalTACStore} (which can span multiple TUs).
 *
 * <p>Mirror of Fathom's {@code org.fathom.dfa.cg.GlobalCallGraphBuilder}.
 *
 * <h2>Why this is needed</h2>
 *
 * <p>The TU-local {@link CallGraphBuilder} operates on a single {@link TacProgram} (one TU = one
 * .java file). That model breaks down for any program that has more than one source file: a call
 * from {@code com.example.A.m} to {@code com.example.B.n} (where {@code B} lives in a different
 * .java file) is an unresolved callee in the TU-local graph, so the dataflow walk cannot follow it
 * across the compilation-unit boundary.
 *
 * <h2>Construction</h2>
 *
 * <ol>
 *   <li>Walk every function registered in the {@link GlobalTACStore} (across all TUs). For each
 *       {@link TacInstruction.Kind#CALL} emit one {@link CallSite}.
 *   <li>Resolve the callee signature. A signature that is present in the store is a real call
 *       target; a signature that is missing stays as a placeholder node (so the dataflow walk can
 *       still report "callee not modelled" without crashing).
 *   <li>Hand the call-site list to {@link CallGraph}, which computes RPO / entry points / stats in
 *       one pass.
 * </ol>
 *
 * <h2>Library filtering</h2>
 *
 * <p>Library calls (e.g. {@code java.lang.String#length}) are filtered out by default; pass {@link
 * #withIncludeLibraries(boolean)} to retain them. The filter is a prefix check against the
 * well-known {@code java.*}/{@code javax.*}/{@code com.sun.*} packages.
 *
 * <h2>Inner-class signatures</h2>
 *
 * <p>Functions defined inside a Java inner class have signatures like {@code
 * Outer$Inner#compute(int):int}. The {@link GlobalTACStore} registers them under the same string.
 * Call sites that reference them carry the same string in {@code calleeSig}, so resolution works
 * transparently : no special-casing is needed.
 */
public final class GlobalCallGraphBuilder {

  private static final Logger LOG = LoggerFactory.getLogger(GlobalCallGraphBuilder.class);

  /**
   * How many owner mismatches are listed one by one before the log falls back to the total alone. A
   * corpus that wires thousands of calls wrong would otherwise bury the scan's own output; the
   * count in the audit line is always complete.
   */
  private static final int OWNER_MISMATCH_LOG_LIMIT = 50;

  private final GlobalTACStore store;
  private boolean includeLibraries = false;

  public GlobalCallGraphBuilder(GlobalTACStore store) {
    this.store = store;
  }

  public GlobalCallGraphBuilder withIncludeLibraries(boolean v) {
    this.includeLibraries = v;
    return this;
  }

  /**
   * Build a {@link CallGraph} over every function registered in the store. The store should be
   * {@link GlobalTACStore#freeze() frozen} before calling this method so the iteration is stable.
   */
  public CallGraph build() {
    Set<FunctionNode> nodes = new LinkedHashSet<>();
    Map<FunctionNode, List<CallSite>> forward = new LinkedHashMap<>();
    Map<FunctionNode, List<CallSite>> reverse = new LinkedHashMap<>();
    // Build the bare-name :         // canonical sig map across
    // every function in the
    // store. The Global store may
    // contain functions from
    // multiple TUs / programs; the
    // map is built once across all
    // of them so a bare-name
    // {@code calleeSig} from a
    // call in TU A can resolve to
    // the canonical sig of a
    // function in TU B.
    //
    // The "global" lookup differs
    // from the per-program
    // {@code CallGraphBuilder.resolveCalleeSigStatic}
    // helper used by CHA / RTA /
    // VTA / OneCFA : those
    // strategies have a single
    // {@link TacProgram} to check
    // "is the raw calleeSig a
    // real function in the
    // program", and they do that
    // check via
    // {@code program.function(sig)}.
    // For Global we use
    // {@link GlobalTACStore#functionBySignature}
    // for the same purpose: it
    // returns a hit if any TU
    // registered a function with
    // that exact sig. The original
    // design looked up the caller's
    // program via
    // {@code TacFunction.origin()}
    // but {@code origin()} only
    // returns the {@link
    // io.github.maijunsec.plumb.tac.ir.SourceOrigin}
    // enum (SOURCE / LIBRARY /
    // SYSTEM_LIBRARY), not a
    // {@link TacProgram} reference.
    // The cleanest fix is to drop
    // the per-caller program
    // resolution entirely and let
    // the global map + the
    // store-wide sig lookup do the
    // work : this is sound because
    // the global map already
    // covers every function
    // regardless of which TU it
    // came from.
    java.util.Map<String, java.util.List<String>> bareNameToCanonical = new HashMap<>();
    for (TacFunction fn : store.allFunctions()) {
      String bare = CallGraphBuilder.bareNameAndArity(fn.signature());
      if (bare != null) {
        bareNameToCanonical.computeIfAbsent(bare, k -> new ArrayList<>()).add(fn.signature());
      }
    }
    // The OWNER-AWARE index, the same one the per-TU builder uses. A cross-language call names
    // its callee as "owner.method/arity" while the callee is registered under its own
    // signature, so the bare-name map cannot connect them. The owner is matched by SIMPLE NAME,
    // because a Java declaration's owner is the short class name ("JavaSink") while a Kotlin
    // call's owner is fully qualified ("demo.JavaSink") -- the same class, two spellings.
    java.util.Map<String, java.util.List<String>> ownerKeyToCanonical = new HashMap<>();
    for (TacFunction fn : store.allFunctions()) {
      for (String key : CallGraphBuilder.ownerKeysOf(fn)) {
        ownerKeyToCanonical.computeIfAbsent(key, k -> new ArrayList<>()).add(fn.signature());
      }
    }
    // The OWNER-AWARE index that keeps the CLASS of the callee.
    //
    // The index above answers with the callee's SIGNATURE, and a signature does not name a class:
    // two classes that declare a method of the same name and arity share it. The global store
    // keeps ONE function per signature, so a lookup of a shared signature returns whichever class
    // the store happened to hold -- and a call that NAMED its owner would then be wired to a
    // different class's method.
    //
    // The effect is not a wrong summary under a right key: it is a call graph edge that points at
    // the wrong method. The real callee becomes a node nobody calls, so it is analysed AFTER its
    // caller, and the caller's lookup finds no summary for it at all. The taint that the callee
    // produces never crosses the call, and the finding is missing from the file that holds the
    // sink.
    //
    // This index answers with the callee's MERGED KEY, which names the class as well as the
    // signature, so an owner-aware match is exact.
    java.util.Map<String, java.util.List<String>> ownerKeyToMerged = new HashMap<>();
    for (TacFunction fn : store.allFunctions()) {
      for (String key : CallGraphBuilder.ownerKeysOf(fn)) {
        ownerKeyToMerged.computeIfAbsent(key, k -> new ArrayList<>()).add(mergedKey(fn));
      }
    }

    // How many call sites named an owner and resolved to a DIFFERENT class. See the owner audit
    // in the loop below.
    int ownerMismatches = 0;

    // Every class the store declares a function in. A call that names a TYPE this set does not
    // hold reaches no function here, so it must not be answered with a same-named method of
    // another class. See CallGraphBuilder.namesAbsentOwnerType.
    Set<String> knownClasses = CallGraphBuilder.knownClassNames(store.allFunctions());

    for (TacFunction fn : store.allFunctions()) {
      // use the MergedProgram's merged key
      // (enclosingClass :: signature) as the FunctionNode
      // id so {@code program.function(nodeSig)} in
      // {@link io.github.maijunsec.plumb.dfa.engine.DfaEngine#orderedFunctions}
      // resolves to the same TacFunction. Previously the
      // bare signature was used, but MergedProgram indexes
      // by merged key : the lookup returned null for every
      // cross-method / cross-file Juliet CWE789/400 variant
      // (V21/V22/V42/V45/V52/V66-V75/V81), silently dropping
      // the worklist's bottom-up analysis order so callees
      // (e.g. {@code bad_source()}) ran AFTER their callers
      // (e.g. {@code bad()}) and the cross-function
      // summary-fold missed the taint propagation.
      String callerMk = mergedKey(fn);
      FunctionNode caller = new FunctionNode(callerMk);
      nodes.add(caller);
      forward.computeIfAbsent(caller, k -> new ArrayList<>());

      int callCount = 0;
      List<TacInstruction> insns = fn.instructions();
      for (TacInstruction insn : insns) if (insn.kind == TacInstruction.Kind.CALL) callCount++;
      // ( dbg instrumentation removed before bulk re-scan)
      for (int i = 0; i < insns.size(); i++) {
        TacInstruction ins = insns.get(i);
        // A CALL is a call. An UNINTERPRETED is a call the front end could not
        // MODEL -- and the front end of a script language only knows the
        // declarations of the file it is lowering, so a call to a function in
        // another file arrives here as UNINTERPRETED. Whether that call is one
        // of ours is a question the global store can answer, and it is asked
        // below, once the callee is resolved.
        boolean blackBox = ins.kind == TacInstruction.Kind.UNINTERPRETED;
        if (ins.kind != TacInstruction.Kind.CALL && !blackBox) continue;
        String calleeSig = ins.calleeSig;
        if (calleeSig == null || calleeSig.isEmpty()) continue;
        if (!includeLibraries && isLibrary(calleeSig)) continue;
        // prefer same-enclosing-class match over the
        // global bare-name map. Without this, a call like
        // {@code bad_source()} from 16 different V21 files
        // would all resolve to the FIRST candidate with that
        // bare-name (insertion-order in the global map),
        // silently collapsing 15 of 16 callers onto the same
        // callee node and breaking the cross-fn summary fold.
        String nodeSig =
            r723ResolveCalleeSigGlobal(
                calleeSig,
                callerMk,
                bareNameToCanonical,
                ownerKeyToCanonical,
                ownerKeyToMerged,
                knownClasses,
                ins.args);

        // normalize to MergedProgram merged key so
        // {@link io.github.maijunsec.plumb.dfa.engine.DfaEngine#orderedFunctions}
        // can resolve the FunctionNode back to a TacFunction.
        // The store keys by bare signature, so look up the
        // function body and rebuild the merged key here.
        if (nodeSig != null && !isMergedKey(nodeSig)) {
          TacFunction calleeBody = store.functionBySignature(nodeSig).orElse(null);
          if (calleeBody != null) {
            // The merged key is the merged view's OWN key, so it is taken from
            // there rather than spelled out here. A function's owner is its
            // declaring class -- or the scope that declares it when no class
            // does -- and a local copy of that rule is a rule that drifts.
            nodeSig = io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(calleeBody);
          }
        }

        // A call the front end could not model becomes an edge only when the
        // callee is a function THIS PROJECT declares. A third-party call keeps
        // its placeholder node: the callee has no body here, so there is
        // nothing to analyse and nothing to wait for.
        if (blackBox && !isDeclaredHere(nodeSig)) {
          continue;
        }

        FunctionNode callee = new FunctionNode(nodeSig);
        nodes.add(callee);
        forward.computeIfAbsent(callee, k -> new ArrayList<>());
        reverse.computeIfAbsent(callee, k -> new ArrayList<>());

        // The owner audit. A call that NAMES its owner says which class it means, and the edge
        // has to end at that class's method. When it does not, the edge points at another
        // class's same-named method: the real callee becomes a node nobody calls, it is analysed
        // after its caller, and the caller's lookup finds no summary for it -- so the taint the
        // callee produces never crosses the call. The symptom is a finding missing from the file
        // that holds the sink, and it grows with the corpus (more files, more same-named
        // methods), which is why a whole-library scan can report LESS than a chunked one.
        //
        // This is the runtime witness for that: the number of call sites that named one owner and
        // resolved to another, and the candidates the named owner actually has.
        String namedOwner = ownerAsSpelled(calleeSig);
        if (namedOwner != null && !namedOwner.isEmpty()) {
          String resolvedClass = enclosingClassOf(nodeSig);
          if (resolvedClass != null
              && !resolvedClass.isEmpty()
              && !sameOwner(namedOwner, resolvedClass)) {
            ownerMismatches++;
            if (ownerMismatches <= OWNER_MISMATCH_LOG_LIMIT) {
              LOG.warn(
                  "call site names owner {} but the edge resolves to {} (caller {}, callee {},"
                      + " candidates for the named owner {})",
                  namedOwner,
                  resolvedClass,
                  callerMk,
                  calleeSig,
                  CallGraphBuilder.ownerCandidatesFor(calleeSig, ownerKeyToMerged));
            }
          }
        }

        CallSite cs = new CallSite(caller, callee, i, ins.line, CallSite.Kind.DIRECT);
        forward.get(caller).add(cs);
        reverse.get(callee).add(cs);
      }
    }

    CallGraph cg = CallGraphBuilder.buildFromMaps(nodes, forward, reverse);
    LOG.info(
        "GlobalCallGraph built: {} functions across {} source files, {} call sites, {} entry"
            + " points",
        store.size(),
        store.allSourceFiles().size(),
        sumSizes(forward),
        cg.entryPoints().size());
    LOG.info(
        "GlobalCallGraph owner audit: {} call site(s) named an owner and resolved to another"
            + " class{}",
        ownerMismatches,
        ownerMismatches > OWNER_MISMATCH_LOG_LIMIT
            ? " (only the first " + OWNER_MISMATCH_LOG_LIMIT + " are listed above)"
            : "");
    return cg;
  }

  /**
   * Do the two owner spellings name the same class?
   *
   * <p>The call may spell the owner fully qualified ({@code demo.JavaSink}) while the declaration
   * records the short name ({@code JavaSink}), or the other way round, so the comparison is by
   * SIMPLE name -- the same rule the owner-aware index uses.
   */
  private static boolean sameOwner(String asSpelled, String asDeclared) {
    if (asSpelled == null || asDeclared == null) return false;
    String a = asSpelled.substring(asSpelled.lastIndexOf('.') + 1);
    String b = asDeclared.substring(asDeclared.lastIndexOf('.') + 1);
    return a.equals(b);
  }

  /**
   * Global variant of {@code CallGraphBuilder.resolveCalleeSigStatic}.
   *
   * <p>Resolves a {@code calleeSig} emitted by the IR builder to a canonical signature that matches
   * a function in the store. The logic mirrors the per-program helper:
   *
   * <ol>
   *   <li>If the raw sig already matches a real function in the store, keep it as-is.
   *   <li>Otherwise, extract the {@code bare-name/arity} and look it up in the pre-built {@code
   *       bareNameToCanonical} map. The first candidate wins (overload-disambiguation note: without
   *       param types at the call site, we can't pick a more specific overload).
   *   <li>If neither lookup hits, return the raw {@code calleeSig} unchanged : the {@link
   *       FunctionNode} will become a placeholder that the dataflow walk can still report as
   *       "callee not modelled".
   * </ol>
   */
  /**
   * variant of {@link #r45ResolveCalleeSigGlobal} that prefers a candidate whose enclosing class
   * matches the caller's enclosing class. Without this preference, a call like {@code bad_source()}
   * from a file in package X resolves to the FIRST registered function with the bare name, even if
   * that function lives in package Y. That collapses all cross-file variants onto one callee node
   * and breaks the per-file summary fold (V21 CWE789 etc.).
   */
  private String r723ResolveCalleeSigGlobal(
      String calleeSig,
      String callerMergedKey,
      java.util.Map<String, java.util.List<String>> bareNameToCanonical,
      java.util.Map<String, java.util.List<String>> ownerKeyToCanonical,
      java.util.Map<String, java.util.List<String>> ownerKeyToMerged,
      Set<String> knownClasses,
      List<TacOperand> args) {
    // A call that NAMES its owner is resolved against the owner-aware index that keeps the
    // CLASS of the callee.
    //
    // This has to come first, because the resolution below answers with the callee's bare
    // signature, and a bare signature does not say which class it belongs to. Two classes that
    // declare a method of the same name and arity share that signature, and the global store
    // keeps one function per signature -- so the class the edge ends up pointing at would be
    // decided by the store's slot rather than by the call site. The real callee would then be a
    // node nobody calls, analysed after its caller, and the caller's lookup would find no
    // summary for it: the taint the callee produces never crosses the call.
    String byNamedOwner = resolveByNamedOwner(calleeSig, ownerKeyToMerged);
    if (byNamedOwner != null) return byNamedOwner;
    // The owner-aware index has nothing for the named owner. Before falling back to the bare
    // name, ask whether the call named a TYPE the store does not have at all: such a call
    // reaches no function here, and the bare-name fallback would wire it to a same-named method
    // of another class. The raw signature is returned instead, which is this builder's existing
    // spelling of "not resolved" -- the callee becomes a placeholder node.
    if (CallGraphBuilder.namesAbsentOwnerType(calleeSig, args, knownClasses)) {
      return calleeSig;
    }
    // Delegate to existing core for the basic resolution.
    String resolved =
        CallGraphBuilder.r48ResolveCalleeSigCore(
            sig -> store.functionBySignature(sig).isPresent(),
            calleeSig,
            bareNameToCanonical,
            ownerKeyToCanonical,
            args);
    if (resolved == null
        || isMergedKey(resolved)
        || !store.functionBySignature(resolved).isPresent()) {
      return resolved;
    }
    // The resolved sig is bare (no "::"). Prefer a function
    // whose enclosing class matches the caller's enclosing class.
    String callerEnc = enclosingClassOf(callerMergedKey);
    if (callerEnc == null || callerEnc.isEmpty()) {
      return resolved;
    }
    String bare = CallGraphBuilder.bareNameAndArity(calleeSig);
    if (bare == null) return resolved;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(bare);
    // The owner is stripped only when the signature carries an arity AND names an
    // owner: a signature that names none is already a bare name.
    if (parts != null && parts.hasArity() && !parts.owner().isEmpty()) {
      bare = parts.methodAndArity();
    }
    // Compare each candidate's bare-name form (signature may be
    // "name():int" while bare is "name/0"; startsWith would never match).
    //
    // ONLY THE CALLER'S OWN CLASS IS SEARCHED. The call site names a
    // method, and the method it can reach is the one the caller's class
    // declares. Walking every function in the store for every call site
    // is O(calls x functions) -- and a corpus of many files that each
    // declare the same method name makes the store large enough that the
    // scan stops finishing at all.
    for (TacFunction candidate : store.functionsOfClass(callerEnc)) {
      if (!candidate.enclosingClass().equals(callerEnc)) continue;
      String candBare = CallGraphBuilder.bareNameAndArity(candidate.signature());
      if (!bare.equals(candBare)) continue;
      return mergedKey(candidate);
    }
    return resolved;
  }

  /**
   * Resolve a call that NAMES its owner against the owner-aware index that keeps the class.
   *
   * <p>The index is keyed by "owner.method/arity" and answers with merged keys, so a hit names the
   * class the method is declared in -- which a bare signature cannot.
   *
   * <p>When the call names its owner by its SIMPLE name and two classes of that name exist in the
   * program, the call does not say which of them it means. No answer is returned then, and the
   * caller falls back to its own resolution: guessing here would be the very defect this method
   * exists to remove.
   *
   * @param calleeSig the call's callee signature
   * @param ownerKeyToMerged the owner-aware index that keeps the class
   * @return the merged key of the named method, or null when the call names no owner or the owner
   *     is ambiguous
   */
  private static String resolveByNamedOwner(
      String calleeSig, java.util.Map<String, java.util.List<String>> ownerKeyToMerged) {
    if (calleeSig == null || ownerKeyToMerged == null || ownerKeyToMerged.isEmpty()) return null;
    java.util.List<String> candidates =
        CallGraphBuilder.ownerCandidatesFor(calleeSig, ownerKeyToMerged);
    if (candidates == null || candidates.isEmpty()) return null;
    if (candidates.size() == 1) return candidates.get(0);
    // Several classes share the simple name the call used. The call may have spelled the owner
    // in full, and then the full name decides.
    String owner = ownerAsSpelled(calleeSig);
    if (owner != null && owner.indexOf('.') >= 0) {
      for (String merged : candidates) {
        if (owner.equals(enclosingClassOf(merged))) return merged;
      }
    }
    return null;
  }

  /**
   * The owner of a call, spelled the way the call spelled it.
   *
   * @param calleeSig the call's callee signature
   * @return the owner, or null when the call names none
   */
  private static String ownerAsSpelled(String calleeSig) {
    if (calleeSig == null) return null;
    String canonical =
        io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer.canonicalCalleeKey(calleeSig);
    if (canonical == null) return null;
    int slash = canonical.lastIndexOf('/');
    String qualified = slash < 0 ? canonical : canonical.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    if (dot < 0) return null;
    return qualified.substring(0, dot);
  }

  /**
   * Is this merged key a function THIS PROJECT declares?
   *
   * <p>The store holds the functions of the scan and nothing else, so a hit is the answer: the
   * callee has a body here, and the call is one of ours.
   *
   * @param mergedKey the callee's merged key; may be {@code null}
   * @return true when the scan declares that function
   */
  private boolean isDeclaredHere(String mergedKey) {
    return mergedKey != null && store.functionByMergedKey(mergedKey).isPresent();
  }

  /**
   * Is this string already a merged key?
   *
   * <p>The merged key is {@code enclosingClass + " :: " + signature} -- see {@link
   * io.github.maijunsec.plumb.tac.ir.MergedProgram#mergedKey(io.github.maijunsec.plumb.tac.ir.TacFunction)}.
   * The separator has SPACES around it, and that is load-bearing: a test on {@code "::"} alone
   * cannot tell a merged key from a PHP qualified name, because PHP writes a member of a class as
   * {@code Ns\Class::member} -- two colons, no spaces.
   *
   * <p><b>Why the confusion is not cosmetic.</b> A callee node whose id is a bare signature is not
   * found by {@code MergedProgram.function(id)}, which indexes by merged key. The callee is then
   * missing from the reverse-post-order walk, so it is analysed AFTER its caller and the bottom-up
   * cross-function summary fold misses the propagation. The symptom is not "a finding is missing":
   * it is "a finding is missing from the file that actually contains the sink".
   *
   * @param sig the string to test; may be {@code null}
   * @return true when the string carries the merged-key separator
   */
  private static boolean isMergedKey(String sig) {
    return sig != null && sig.contains(" :: ");
  }

  private static String enclosingClassOf(String mergedKey) {
    if (mergedKey == null) return null;
    int sep = mergedKey.indexOf(" :: ");
    return sep < 0 ? "" : mergedKey.substring(0, sep);
  }

  private String r45ResolveCalleeSigGlobal(
      String calleeSig,
      java.util.Map<String, java.util.List<String>> bareNameToCanonical,
      List<TacOperand> args) {
    // Delegate to the shared
    // arg-type-aware overload
    // disambiguation core. The
    // per-TU and Global code paths
    // differ only in the
    // function-existence predicate
    // (program.function(sig) vs
    // store.functionBySignature(sig));
    // the resolution logic is
    // identical. Previously,
    // Global had its own copies
    // of extractParamTypes,
    // tacOperandTypeName, and the
    // arg-type walk, with the
    // Global versions being a
    // strict subset (only String
    // was normalized, not the
    // full set of primitive
    // wrappers). Sharing the
    // helper is a strict
    // improvement.
    return CallGraphBuilder.r48ResolveCalleeSigCore(
        sig -> store.functionBySignature(sig).isPresent(), calleeSig, bareNameToCanonical, args);
  }

  private static boolean isLibrary(String sig) {
    // Anything in java.*, javax.*, com.sun.*,
    // jdk.*, sun.* is treated as opaque library
    // code. We also keep the explicit prefixes
    // from the TU-local builder for backwards
    // compatibility with the original tests.
    if (sig.startsWith("java.")
        || sig.startsWith("javax.")
        || sig.startsWith("com.sun.")
        || sig.startsWith("jdk.")
        || sig.startsWith("sun.")) {
      return true;
    }
    if (sig.startsWith("java/lang/")
        || sig.startsWith("javax/")
        || sig.startsWith("Ljava/")
        || sig.startsWith("Ljavax/")) {
      return true;
    }
    return false;
  }

  private static int sumSizes(Map<FunctionNode, List<CallSite>> m) {
    int s = 0;
    for (List<CallSite> l : m.values()) s += l.size();
    return s;
  }

  /**
   * build a MergedProgram-style merged key for a {@link TacFunction} so the FunctionNode id matches
   * the key {@link io.github.maijunsec.plumb.tac.ir.MergedProgram} uses to index its {@code
   * function} map. Without this, lookups via {@code program.function(nodeSig)} in {@code
   * DfaEngine.orderedFunctions} silently return null for every cross-method / cross-file Juliet
   * CWE789/400 variant (V21/V22/V42/V45/V52/V66-V75/V81) so the cross-function summary-fold missed
   * the taint propagation.
   *
   * <p>The rule is the merged view's own, so it is taken from there rather than spelled out here: a
   * local copy of the rule is a rule that drifts, and a drifted key addresses no function at all.
   */
  private static String mergedKey(final TacFunction fn) {
    return io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn);
  }

  /**
   * Convenience: build a {@link GlobalTACStore} from a list of programs, then build the call graph.
   * Equivalent to {@code new GlobalCallGraphBuilder(GlobalTACStore.of(programs)).build()}.
   */
  public static CallGraph buildFromPrograms(List<TacProgram> programs) {
    return new GlobalCallGraphBuilder(GlobalTACStore.of(programs)).build();
  }
}
