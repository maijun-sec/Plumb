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
package io.github.maijunsec.plumb.dfa.summary;

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * The summary-cache keys one call site may find its callee's summary under.
 *
 * <h2>Why the class is part of the key</h2>
 *
 * <p>A summary describes ONE method. Two methods of the same name and arity in two classes are two
 * different methods, so a key that leaves the class out addresses both of them at once. Whichever
 * summary was written last (or first) is the one that comes back, and the caller gets another
 * method's facts.
 *
 * <p>That is not a theoretical hazard. A merged scan of a corpus that has one file per test case
 * holds dozens of classes that each declare a method with the same name -- {@code bad_source()} is
 * the classic one -- and every one of them writes its summary under the same bare key. The bare key
 * therefore holds ONE class's summary, and every other class's call site reads it.
 *
 * <h2>What the two ends of a lookup have to agree on</h2>
 *
 * <p>The engine writes a summary under the class that DECLARES the method, spelled the way the IR
 * spells the declaring class. The call site has to ask under the same string, or it finds nothing.
 * So:
 *
 * <ul>
 *   <li>the write end uses the declaring class verbatim -- its package included, because that is
 *       what the declaration says;
 *   <li>the read end uses the class it can actually name. A call that names no class at all names
 *       the caller's own class, and the caller knows that one. A call that names its receiver's
 *       class by its simple name cannot be resolved to a package here, so the simple name is used
 *       as far as it goes.
 * </ul>
 *
 * <p>The order the candidates are tried in is the whole point: the most specific key first, so the
 * ambiguous ones are only reached when the specific one is absent.
 *
 * <h2>Why this lives in one place</h2>
 *
 * <p>Four checkers read the summary cache, and each of them used to spell its own fallback chain. A
 * chain written four times is a chain that drifts four ways, and the drift is invisible: the scan
 * still succeeds, it just answers a question about a different method. So the candidate list is
 * built here, once, and every reader uses it.
 */
public final class CalleeSummaryKeys {

  /**
   * How many ancestors the hierarchy walk follows.
   *
   * <p>A class hierarchy is a finite chain in practice; the bound is here so that a table that
   * loops back on itself cannot make the lookup spin.
   */
  private static final int MAX_HIERARCHY_DEPTH = 16;

  private CalleeSummaryKeys() {}

  /**
   * A summary a call site resolved to, and the key it was found under.
   *
   * <p>The key matters as much as the summary: it is what the context-sensitive projection is
   * cached under, so two call sites that reach DIFFERENT methods of the same name keep their
   * projections apart.
   *
   * @param key the cache key the summary was found under, or null when nothing was found
   * @param summary the summary, never null
   */
  public record Resolution(String key, FunctionSummary summary) {

    /** Whether the resolution carries no usable summary. */
    public boolean isEmpty() {
      // A summary that CLAIMS a body is the engine's copy under an alias key. It
      // carries no facts, but it is still the right answer: the method is here,
      // and this is its summary. Treating it as "nothing found" would let the
      // lookup fall through to the bare key, which holds whichever class wrote
      // it first -- possibly a different method entirely.
      return summary == null
          || (summary.isTrivial() && !summary.hasBody() && !summary.claimsBody());
    }
  }

  /**
   * The key the engine stores a summary under when the function has an ALIAS name.
   *
   * <p>The alias is the method's name and arity ({@code setData/1}); the class that declares it
   * goes in front of it, separated by {@code " :: "}. The class is spelled the way the IR spells
   * the declaring class -- with its package -- because that is the identity of the class, and the
   * package is what tells two same-named classes apart.
   *
   * @param enclosingClass the declaring class, or null/empty when the function has no class
   * @param alias the method's name and arity
   * @return the cache key
   */
  public static String aliasKey(String enclosingClass, String alias) {
    if (enclosingClass == null || enclosingClass.isEmpty()) return alias;
    return enclosingClass + " :: " + alias;
  }

  /**
   * The key the engine stores a summary under when the key names the class and the method.
   *
   * @param className the declaring class, or null/empty when there is none
   * @param methodAndArity the method's name and arity
   * @return the cache key
   */
  public static String qualifiedKey(String className, String methodAndArity) {
    if (className == null || className.isEmpty()) return methodAndArity;
    return className + "." + methodAndArity;
  }

  /**
   * The candidate keys a call site may find its callee's summary under, most specific first.
   *
   * <p>The order is:
   *
   * <ol>
   *   <li>the call site's own spelling, when it carries a parameter list -- such a signature names
   *       the declaration itself, so nothing can be more specific than it;
   *   <li>the class-qualified keys, with the class spelled as fully as the call site can spell it;
   *   <li>the class-qualified keys, with the class reduced to its simple name -- these address
   *       every class of that name in every package, so they come after the specific ones;
   *   <li>the bare key, which addresses every method of that name and arity in every class.
   * </ol>
   *
   * <p>A call that names no class is a call to a method of the CALLER's own class -- that is what
   * an unqualified call means -- so the caller's class is the class the lookup asks under. That is
   * the only way a call site can name its own class precisely, and it is what keeps two classes
   * that each declare a method of the same name from reading each other's summary.
   *
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @return the candidate keys, most specific first
   */
  public static List<String> keysFor(String calleeSig, String callerEnclosingClass) {
    return keysFor(calleeSig, callerEnclosingClass, java.util.Map.of());
  }

  /**
   * The candidate keys a call site may find its callee's summary under, most specific first.
   *
   * <p>This is the hierarchy-aware form of {@link #keysFor(String, String)}: it also asks under the
   * classes the receiver's class INHERITS from.
   *
   * <p><b>Why the ancestors have to be in the chain.</b> A call to an inherited method names the
   * receiver's class, but the method is DECLARED in a superclass. The receiver's own keys therefore
   * name a class that does not declare the method, and the lookup would fall through to the bare
   * key -- the one key that every class of that method name shares, and the one whose owner is
   * decided by which method the engine happened to write first. Asking under the declaring class
   * instead makes the answer depend on the PROGRAM rather than on the schedule.
   *
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @return the candidate keys, most specific first
   */
  public static List<String> keysFor(
      String calleeSig, String callerEnclosingClass, java.util.Map<String, String> classToParent) {
    return keysFor(calleeSig, callerEnclosingClass, classToParent, java.util.Map.of());
  }

  /**
   * The candidate keys a call site may find its callee's summary under, most specific first.
   *
   * <p>This is the form that knows the hierarchy as a GRAPH. A class that extends a class AND
   * implements an interface inherits from both, and the method it inherits from the base class and
   * the method it inherits from the interface are DIFFERENT methods: asking under only one of the
   * two supertypes misses the other, and the lookup then falls through to the bare key -- the one
   * key every class of that method name shares, whose owner is decided by which method the engine
   * happened to write first.
   *
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @param classEdges every supertype of every class, keyed by the child; may be empty
   * @return the candidate keys, most specific first
   */
  public static List<String> keysFor(
      String calleeSig,
      String callerEnclosingClass,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classEdges) {
    if (calleeSig == null || calleeSig.isEmpty()) return List.of();
    LinkedHashSet<String> keys = new LinkedHashSet<>();

    // A signature that names the declaration itself is the most specific spelling there is:
    // one that carries its parameter list ("run(java.lang.String):void") or that names the
    // declaring class with a hash ("pkg.Class#run(int):void"). Nothing can be more exact than
    // that, so it comes first.
    if (calleeSig.indexOf('(') >= 0 || calleeSig.indexOf('#') >= 0) keys.add(calleeSig);

    String canonical = CalleeKeyNormalizer.canonicalCalleeKey(calleeSig);
    if (canonical == null) return List.copyOf(keys);
    String bare = CalleeKeyNormalizer.bareCalleeKey(canonical);
    if (bare == null || bare.isEmpty()) return List.copyOf(keys);

    String owner = ownerOf(canonical);
    String callerClass = blankToNull(callerEnclosingClass);
    String callerSimple = simpleName(callerClass);

    if (owner == null) {
      // The call names no class: the callee is a method of the caller's own class.
      addClassKeys(keys, callerClass, bare);
      addClassKeys(keys, callerSimple, bare);
      // An unqualified call may reach a method the caller's class INHERITS.
      addAncestorClassKeys(keys, callerSimple, bare, classToParent, classEdges);
    } else {
      String ownerSimple = simpleName(owner);
      // An owner that carries a package names the class exactly.
      if (owner.indexOf('.') >= 0) {
        addClassKeys(keys, owner, bare);
      }
      addClassKeys(keys, ownerSimple, bare);
      // The method may be declared in a SUPERCLASS of the receiver's class.
      addAncestorClassKeys(keys, ownerSimple, bare, classToParent, classEdges);
      // A call whose receiver is the caller's own class names it by its simple name, so the
      // caller's own class is the one the lookup has to ask under.
      if (callerClass != null && ownerSimple != null && ownerSimple.equals(callerSimple)) {
        addClassKeys(keys, callerClass, bare);
        addAncestorClassKeys(keys, callerSimple, bare, classToParent, classEdges);
      }
    }
    // The bare key addresses every method of that name and arity, in every class. It is the last
    // resort, because whichever class wrote it first owns it.
    keys.add(bare);
    return List.copyOf(keys);
  }

  /**
   * Add the keys of the classes a class INHERITS from, nearest ancestor first.
   *
   * <p>The hierarchy is a GRAPH, not a chain: a class that extends a class AND implements an
   * interface has two supertypes, and the method it inherits from the base class and the method it
   * inherits from the interface are different methods. The walk therefore asks under EVERY
   * supertype, and follows each of them.
   *
   * <p>The hierarchy table is keyed by SHORT class name, so the walk starts from the short name and
   * every ancestor is asked under its short name. The walk is bounded: a hierarchy that loops back
   * on itself would otherwise spin forever.
   *
   * @param keys the key set to add to
   * @param className the class whose ancestors to ask, by short name
   * @param bare the bare method key
   * @param classToParent the class hierarchy, keyed by short class name
   * @param classEdges every supertype of every class, keyed by the child
   */
  private static void addAncestorClassKeys(
      LinkedHashSet<String> keys,
      String className,
      String bare,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classEdges) {
    if (className == null || className.isEmpty()) return;
    if (isHierarchyEmpty(classToParent, classEdges)) return;
    java.util.Set<String> seen = new java.util.LinkedHashSet<>();
    java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
    queue.add(className);
    seen.add(className);
    for (int depth = 0; depth < MAX_HIERARCHY_DEPTH && !queue.isEmpty(); ++depth) {
      String current = queue.poll();
      for (String parent : supertypesOf(current, classToParent, classEdges)) {
        addClassKeys(keys, parent, bare);
        String next = simpleName(parent);
        if (next == null || next.isEmpty()) continue;
        if (seen.add(next)) queue.add(next);
      }
    }
  }

  /**
   * The supertypes of a class: the one the parent slot holds, and every edge the edge set holds.
   *
   * <p>The parent slot holds the SUPERCLASS -- the one the upward walks used to follow -- and the
   * edge set holds the interfaces beside it. A class that has both is asked under both.
   *
   * @param className the class, by short name
   * @param classToParent the class hierarchy, keyed by short class name
   * @param classEdges every supertype of every class, keyed by the child
   * @return the supertypes, the parent slot first
   */
  public static java.util.List<String> supertypesOf(
      String className,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classEdges) {
    java.util.List<String> out = new java.util.ArrayList<>();
    if (className == null || className.isEmpty()) return out;
    if (classToParent != null) {
      String slot = classToParent.get(className);
      if (slot != null && !slot.isEmpty()) out.add(slot);
    }
    if (classEdges != null) {
      for (String edge : classEdges.getOrDefault(className, java.util.List.of())) {
        if (edge == null || edge.isEmpty()) continue;
        if (!out.contains(edge)) out.add(edge);
      }
    }
    return out;
  }

  /**
   * Whether the hierarchy holds no relation at all.
   *
   * @param classToParent the class hierarchy, keyed by short class name
   * @param classEdges every supertype of every class, keyed by the child
   * @return true when neither table says anything
   */
  private static boolean isHierarchyEmpty(
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classEdges) {
    boolean noParents = classToParent == null || classToParent.isEmpty();
    boolean noEdges = classEdges == null || classEdges.isEmpty();
    return noParents && noEdges;
  }

  /**
   * The arity a callee signature declares, or -1 when it carries none.
   *
   * <p>The arity is the number after the signature's last slash. It counts the callee's own
   * parameters, and a receiver is not one of them -- an instance call passes one more argument than
   * the arity, and a static call passes exactly the arity.
   *
   * @param calleeSig the callee signature as the IR spells it
   * @return the declared arity, or -1
   */
  public static int declaredArityOf(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return -1;
    String canonical = CalleeKeyNormalizer.canonicalCalleeKey(calleeSig);
    if (canonical == null) return -1;
    int slash = canonical.lastIndexOf('/');
    if (slash < 0) return -1;
    try {
      return Integer.parseInt(canonical.substring(slash + 1).trim());
    } catch (NumberFormatException e) {
      return -1;
    }
  }

  /**
   * The class a callee signature names, or null when the signature names no class.
   *
   * <p>A signature that names no class describes a method of the CALLER's own class -- that is what
   * an unqualified call means -- so there is no class to dispatch on.
   *
   * @param calleeSig the callee signature as the IR spells it
   * @return the owner class, or null
   */
  public static String ownerClassOf(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return null;
    String canonical = CalleeKeyNormalizer.canonicalCalleeKey(calleeSig);
    if (canonical == null) return null;
    return ownerOf(canonical);
  }

  /**
   * The summary a call site resolves to when the callee may be OVERRIDDEN.
   *
   * <p><b>Why a virtual call needs more than the static type's summary.</b> A call names the
   * receiver's STATIC type, and the static type's implementation is the one the lookup finds: the
   * key says {@code Base.run/0} and the base class's method is what that names. But the object may
   * be a subclass, and a subclass that overrides the method runs ITS OWN body. The base's summary
   * says nothing about that body, so the value the subclass returns never reaches the caller.
   *
   * <p><b>What the answer is.</b> The union of the static type's summary and the summaries of the
   * classes that may actually run the call. The union is what {@link FunctionSummary#merge}
   * computes.
   *
   * <p><b>Which classes may run the call.</b> That is the question the runtime type answers:
   *
   * <ul>
   *   <li>the receiver's runtime type is KNOWN -- the points-to solver says which object the
   *       receiver holds -- then only that object's class may run the call. A call on an object
   *       that was allocated as a {@code Middle} runs {@code Middle}'s implementation, not a
   *       grandchild's;
   *   <li>the receiver's runtime type is UNKNOWN -- then every subclass of the static type may run
   *       the call. That is the CHA answer, the same one the call graph itself uses.
   * </ul>
   *
   * <p><b>Why the hierarchy and not every same-named method.</b> Two classes that share a method
   * name but not an inheritance do not take part in the dispatch: the call cannot reach the one
   * that is not a subclass. The hierarchy is what tells them apart, and it is the only thing that
   * does.
   *
   * @param cache the summary cache to read
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @param classToChildren the reverse hierarchy: for each parent, the classes that extend it; may
   *     be empty
   * @param receiverTypes the classes the receiver may be at run time; empty when the runtime type
   *     is unknown, and then every subclass of the static type may run the call; null when the call
   *     has no receiver at all, and then nothing is dispatched
   * @return the resolution; never null, and the summary is never null
   */
  public static Resolution lookupVirtual(
      FunctionSummaryCache cache,
      String calleeSig,
      String callerEnclosingClass,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classToChildren,
      java.util.Set<String> receiverTypes) {
    return lookupVirtual(
        cache,
        calleeSig,
        callerEnclosingClass,
        classToParent,
        classToChildren,
        receiverTypes,
        java.util.Map.of());
  }

  /**
   * The summary a virtual call resolves to, with the hierarchy known as a graph.
   *
   * <p>The edge set is what lets the lookup ask under a class's INTERFACE as well as under the
   * class it extends: the two are different supertypes, and the method they declare may be
   * different methods.
   *
   * @param cache the summary cache to read
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @param classToChildren the reverse hierarchy: for each parent, the classes that extend it; may
   *     be empty
   * @param receiverTypes the classes the receiver may be at run time; empty when the runtime type
   *     is unknown, and then every subclass of the static type may run the call; null when the call
   *     has no receiver at all, and then nothing is dispatched
   * @param classEdges every supertype of every class, keyed by the child; may be empty
   * @return the resolution; never null, and the summary is never null
   */
  public static Resolution lookupVirtual(
      FunctionSummaryCache cache,
      String calleeSig,
      String callerEnclosingClass,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classToChildren,
      java.util.Set<String> receiverTypes,
      java.util.Map<String, java.util.List<String>> classEdges) {
    Resolution primary = lookup(cache, calleeSig, callerEnclosingClass, classToParent, classEdges);
    if (cache == null || classToChildren == null || classToChildren.isEmpty()) return primary;
    if (calleeSig == null || calleeSig.isEmpty()) return primary;
    String canonical = CalleeKeyNormalizer.canonicalCalleeKey(calleeSig);
    if (canonical == null) return primary;
    String bare = CalleeKeyNormalizer.bareCalleeKey(canonical);
    String owner = ownerOf(canonical);
    if (owner == null || bare == null || bare.isEmpty()) return primary;
    // The hierarchy is keyed by the SHORT class name, so a receiver named by its qualified name is
    // reduced before the walk starts.
    String receiver = simpleName(owner);
    if (receiver == null) return primary;

    // A call with no receiver is not a virtual call: a static method is not overridden, and a
    // call that names no class is a call to the caller's own method.
    if (receiverTypes == null) return primary;

    java.util.Set<String> candidates = new java.util.LinkedHashSet<>();
    if (receiverTypes.isEmpty()) {
      // The runtime type is unknown: every subclass may run the call.
      candidates.addAll(descendantsOf(receiver, classToChildren));
    } else {
      // The runtime type is known: only the object's own class may run the call.
      for (String type : receiverTypes) {
        String simple = simpleName(type);
        if (simple != null && !simple.isEmpty()) candidates.add(simple);
      }
    }
    if (candidates.isEmpty()) return primary;

    FunctionSummary merged = primary.summary();
    for (String candidate : candidates) {
      // The candidate is asked under ITS OWN name. A candidate that does not declare the method
      // inherits it, and the lookup finds the declaring ancestor's summary -- which is the one
      // already merged, so the union does not change.
      FunctionSummary summary = lookupDeclared(cache, candidate, bare, classToParent, classEdges);
      if (summary == null) continue;
      if (summary.isTrivial() && !summary.hasBody() && !summary.claimsBody()) continue;
      FunctionSummary next = merged.merge(summary);
      if (next != merged) merged = next;
    }
    if (merged == primary.summary()) return primary;
    return new Resolution(primary.key(), merged);
  }

  /**
   * The summary a class DECLARES for a method, without the bare-key fallback.
   *
   * <p>The bare key -- {@code run/0} -- addresses EVERY class that declares a method of that name
   * and arity, and the one it holds is whichever class wrote it first. It is the right last resort
   * for the call site's own lookup, where any answer beats none; it is the wrong answer here, where
   * the question is "does THIS class declare the method". A class that does not declare it must
   * contribute nothing rather than another class's facts.
   *
   * @param cache the summary cache to read
   * @param className the class to ask, by simple name
   * @param bare the bare method key
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @return the summary, or null when this class declares no such method
   */
  private static FunctionSummary lookupDeclared(
      FunctionSummaryCache cache,
      String className,
      String bare,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classEdges) {
    if (cache == null || className == null || className.isEmpty()) return null;
    if (bare == null || bare.isEmpty()) return null;
    FunctionSummary first = null;
    for (String key : keysFor(className + "." + bare, null, classToParent, classEdges)) {
      if (key.equals(bare)) continue;
      FunctionSummary candidate = cache.get(key);
      if (candidate == null) continue;
      if (!candidate.isTrivial() || candidate.hasBody() || candidate.claimsBody()) return candidate;
      if (first == null) first = candidate;
    }
    // The DOUBLE-COLON spellings. A front end that writes "Class::method" publishes
    // the declaration's summary under that spelling, and the dotted form never finds
    // it -- so asking the class for its own method would answer "this class declares
    // no such method", which is wrong.
    for (String key : doubleColonSpellings(className, bare)) {
      if (key.equals(bare)) continue;
      FunctionSummary candidate = cache.get(key);
      if (candidate == null) continue;
      if (!candidate.isTrivial() || candidate.hasBody() || candidate.claimsBody()) return candidate;
      if (first == null) first = candidate;
    }
    return first;
  }

  /**
   * The keys a class's own method is published under when the front end spells the class and the
   * method with a double colon.
   *
   * <p>The three spellings are the ones the engine itself writes: the front end's own key, the
   * class-qualified key of that key, and the alias key of it. A front end that spells the separator
   * with a dot writes none of them, so the extra lookups find nothing and cost nothing.
   *
   * @param className the class to ask, by the name the front end spells
   * @param bare the bare method key
   * @return the keys to ask under
   */
  private static java.util.List<String> doubleColonSpellings(String className, String bare) {
    java.util.List<String> keys = new java.util.ArrayList<>();
    String method = className + "::" + bare;
    keys.add(method);
    keys.add(qualifiedKey(className, method));
    keys.add(aliasKey(className, method));
    return keys;
  }

  /**
   * The classes that inherit from a class, nearest first.
   *
   * <p>The walk follows the whole chain, not only the direct children: a call through a base class
   * may dispatch to a grandchild's override.
   *
   * @param className the class whose descendants are wanted, by short name
   * @param classToChildren the reverse hierarchy: for each parent, the classes that extend it
   * @return the descendants, nearest first; empty when there are none
   */
  private static java.util.List<String> descendantsOf(
      String className, java.util.Map<String, java.util.List<String>> classToChildren) {
    java.util.List<String> out = new java.util.ArrayList<>();
    if (className == null || className.isEmpty()) return out;
    java.util.Set<String> seen = new java.util.LinkedHashSet<>();
    seen.add(className);
    java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
    queue.add(className);
    for (int depth = 0; depth < MAX_HIERARCHY_DEPTH && !queue.isEmpty(); ++depth) {
      String current = queue.poll();
      for (String child : classToChildren.getOrDefault(current, java.util.List.of())) {
        if (child == null || child.isEmpty()) continue;
        if (!seen.add(child)) continue;
        out.add(child);
        queue.add(child);
      }
    }
    return out;
  }

  /**
   * The summary a call site resolves to, and the key it was found under.
   *
   * <p>The candidates are tried in order, and the first one that holds a usable summary wins. A
   * summary is usable when it carries facts, when it knows it has a body, or when it claims a body:
   * the second is the getter / setter / passthrough shape, whose facts are needed even though it
   * carries none, and the third is the engine's copy under an alias key, which carries no facts at
   * all and says only that the method is here.
   *
   * @param cache the summary cache to read
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @return the resolution; never null, and the summary is never null
   */
  public static Resolution lookup(
      FunctionSummaryCache cache, String calleeSig, String callerEnclosingClass) {
    return lookup(cache, calleeSig, callerEnclosingClass, java.util.Map.of());
  }

  /**
   * The summary a call site resolves to, and the key it was found under.
   *
   * <p>This is the hierarchy-aware form of {@link #lookup(FunctionSummaryCache, String, String)}:
   * the candidates also include the classes the receiver's class inherits from, so a call to an
   * inherited method finds the summary of the class that DECLARES it rather than the one key that
   * every class of that method name shares.
   *
   * @param cache the summary cache to read
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @return the resolution; never null, and the summary is never null
   */
  public static Resolution lookup(
      FunctionSummaryCache cache,
      String calleeSig,
      String callerEnclosingClass,
      java.util.Map<String, String> classToParent) {
    return lookup(cache, calleeSig, callerEnclosingClass, classToParent, java.util.Map.of());
  }

  /**
   * The summary a call site resolves to, with the hierarchy known as a graph.
   *
   * @param cache the summary cache to read
   * @param calleeSig the callee signature as the IR spells it
   * @param callerEnclosingClass the class of the function the call sits in, or null when it has
   *     none
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @param classEdges every supertype of every class, keyed by the child; may be empty
   * @return the resolution; never null, and the summary is never null
   */
  public static Resolution lookup(
      FunctionSummaryCache cache,
      String calleeSig,
      String callerEnclosingClass,
      java.util.Map<String, String> classToParent,
      java.util.Map<String, java.util.List<String>> classEdges) {
    if (cache == null) return new Resolution(null, FunctionSummary.empty());
    FunctionSummary first = null;
    String firstKey = null;
    for (String key : keysFor(calleeSig, callerEnclosingClass, classToParent, classEdges)) {
      FunctionSummary candidate = cache.get(key);
      if (candidate == null) continue;
      // A candidate is usable when it carries facts, when it knows it has a body,
      // or when it CLAIMS a body -- the last one is the engine's copy under an
      // alias key, and it is the answer that keeps this call site from reading
      // another class's summary under the bare key.
      if (!candidate.isTrivial() || candidate.hasBody() || candidate.claimsBody()) {
        return new Resolution(key, candidate);
      }
      if (first == null) {
        first = candidate;
        firstKey = key;
      }
    }
    if (first != null) return new Resolution(firstKey, first);
    // A signature shape the canonicaliser does not know still gets one chance under the spelling
    // the call site used, so an unusual callee is not lost.
    return new Resolution(calleeSig, cache.get(calleeSig));
  }

  /** Add the two ways a class-qualified key is written: the alias form and the dotted form. */
  private static void addClassKeys(LinkedHashSet<String> keys, String className, String bare) {
    if (className == null || className.isEmpty()) return;
    keys.add(aliasKey(className, bare));
    keys.add(qualifiedKey(className, bare));
  }

  /**
   * The owner of a canonical key, or null when the key names no class.
   *
   * @param canonical the canonical callee key
   * @return the owner, or null
   */
  private static String ownerOf(String canonical) {
    int slash = canonical.lastIndexOf('/');
    String qualified = slash < 0 ? canonical : canonical.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    return dot < 0 ? null : qualified.substring(0, dot);
  }

  /**
   * The simple name of a class: the last dot-separated segment.
   *
   * <p>The last DOT, not the last {@code '$'}: a nested class is {@code Outer$Inner}, and the
   * engine's own keys spell it that way, so the simple form has to match it.
   *
   * @param qualified the class name, qualified or not
   * @return the simple name, or null when there is no name to reduce
   */
  public static String simpleName(String qualified) {
    if (qualified == null || qualified.isEmpty()) return null;
    int dot = qualified.lastIndexOf('.');
    String simple = dot < 0 ? qualified : qualified.substring(dot + 1);
    return simple.isEmpty() ? null : simple;
  }

  private static String blankToNull(String value) {
    return value == null || value.isEmpty() ? null : value;
  }
}
