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

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

// IR-serializable: this class participates in the disk-cache contract.
// Instances are written via IrSerializer (ObjectOutputStream) and read
// back via IrSerializer.read(...). Field additions are backwards
// compatible; renaming or removing fields needs a serialVersionUID bump.
/**
 * Top-level TAC container: one per Java compilation unit. Holds (synthetic) global state and the
 * list of {@link TacFunction}s.
 *
 * <p>For Java, "globals" are essentially {@code static} fields; we keep the door open for them but
 * the current translator does not emit any (Java puts class-level state behind accessor calls,
 * which already go through {@code FIELDLOAD} / {@code FIELDSTORE}).
 */
public final class TacProgram implements java.io.Serializable {
  private static final long serialVersionUID = 1L;

  /**
   * A problem the translator could not get past.
   *
   * <p><b>Why this is serialisable.</b> The IR can be written to disk and analysed later, on
   * another machine, with no source available. That only works if the gaps travel with it: a
   * consumer that loads the IR must be able to see that the analysis was incomplete. A record that
   * did not implement {@code Serializable} would be dropped on the round-trip, and the consumer
   * would silently believe a partial IR is a complete one -- the exact failure this type exists to
   * prevent.
   *
   * <p><b>Directional rule.</b> A problem is a statement about the <i>analysis</i>, not about the
   * <i>program</i>: "the analyser could not fully model this" says nothing about whether the code
   * is vulnerable. It must never be reported as a finding, and it must never be used to suppress
   * one either -- it means the analysis is <i>less</i> complete, not more.
   *
   * @param functionName the function the problem occurred in
   * @param kind one of {@code PARSE_PROBLEM}, {@code TRANSLATION_ERROR}, {@code UNHANDLED_NODE}
   * @param message a human-readable description
   * @param nodeClass the simple class name of the AST node that caused it
   * @param line the source line, or -1 if unknown
   * @param column the source column, or -1 if unknown
   */
  public record FunctionProblem(
      String functionName,
      String kind, // PARSE_PROBLEM | TRANSLATION_ERROR | UNHANDLED_NODE
      String message,
      String nodeClass,
      int line,
      int column)
      implements java.io.Serializable {
    private static final long serialVersionUID = 1L;

    public FunctionProblem {
      Objects.requireNonNull(kind, "kind");
    }

    @Override
    public String toString() {
      String loc = line > 0 ? " (" + line + ":" + column + ")" : "";
      String fn = (functionName == null || functionName.isEmpty()) ? "<global>" : functionName;
      return "["
          + kind
          + "] "
          + fn
          + loc
          + " : "
          + message
          + (nodeClass == null ? "" : " <" + nodeClass + ">");
    }
  }

  /**
   * {@link Path} does not implement {@link java.io.Serializable} on any JDK we target. We mark the
   * field {@code transient} and use a custom {@link #writeObject} / {@link #readObject} to
   * round-trip the path as a {@link String}. The cache file's <em>name</em> ({@code
   * <sha1-of-path>.tac}) is the source of truth on disk; this field is just the in-memory pointer
   * used for finding per-source outputs.
   *
   * <p>Note: this field is deliberately <b>not</b> {@code final} (despite the rest of the class
   * being effectively immutable): {@code final} + {@code transient} + {@code readObject} is a known
   * JDK-17+ footgun, and the value should round-trip to the same effective path anyway.
   */
  private transient Path sourcePath;

  private final String typeName;

  /**
   * The functions, keyed by the MERGED key: the declaring class AND the signature.
   *
   * <p><b>Why the class is part of the key.</b> A top-level class's method signature does not carry
   * the class name -- two top-level classes in one file that both declare {@code handle(String)}
   * produce two functions whose signatures are the same string. Keyed by the signature alone, the
   * second one replaced the first, and the first one's BODY was never analysed: a sink inside it is
   * a finding that is never reported, and nothing says so -- the file looks analysed and clean.
   *
   * <p>The merged program already keys this way (see {@link MergedProgram}), but the merge happens
   * AFTER the per-file program has dropped one of the two, so the merge never sees it. Keying here
   * as well is what makes the per-file and the merged views agree.
   */
  private final Map<String, TacFunction> functions = new LinkedHashMap<>();

  /**
   * The reverse index: a function's signature to the key it is stored under.
   *
   * <p>The LAST writer wins, so {@link #function(String)} answers exactly as it did when the map
   * was keyed by the signature alone: a lookup by signature finds the same function it found
   * before. What changes is that the function it used to REPLACE is no longer dropped.
   */
  private Map<String, String> signatureToKey = new LinkedHashMap<>();

  private final List<FunctionProblem> programProblems = new ArrayList<>();

  /**
   * The losses that are about the PROGRAM rather than about one function.
   *
   * <p>A file that could not be parsed, a dependency that could not be resolved, a source-level
   * capability the engine does not have -- these are not properties of any one function, so they
   * have nowhere else to go.
   *
   * <p>Never null. Mutable, like {@link #programProblems()}: a frontend discovers these while it
   * walks the program.
   */
  private List<TacDrop> programDrops = new ArrayList<>();

  private final SourceMap sourceMap = new SourceMap();

  /**
   * Simple class-hierarchy table. Key is the short class name as it appears in {@link
   * TacFunction#enclosingClass()} (e.g. {@code "MyBase"}, {@code "MyDerived"}); value is the
   * immediate parent class's short name (also looked up in this map recursively), or {@code null}
   * for the class at the top of the hierarchy (e.g. {@code Object}). Empty map by default.
   *
   * <p><b>Who reads it.</b> The summary lookup resolves a virtual call with it: a call names the
   * receiver's STATIC type, but the body that runs is the one the object's class declares, so the
   * lookup asks along this hierarchy for the subclasses that may run the call (see {@link
   * io.github.maijunsec.plumb.dfa.summary.CalleeSummaryKeys#lookupVirtual}). The CHA call-graph
   * strategy ({@link io.github.maijunsec.plumb.dfa.cg.ChaCallGraphStrategy}) still resolves a
   * virtual call by matching the callee's simple name and arity against the program's functions; it
   * does not walk these edges.
   */
  private final Map<String, String> classToParent = new java.util.HashMap<>();

  /**
   * Reverse class-hierarchy table -- for each parent, the list of direct children that {@code
   * extends} it. Maintained alongside {@link #classToParent} inside {@link #registerClassParent} so
   * a hierarchy-aware resolver can ask "what classes implement this abstract method?" without
   * scanning the whole program. Keyed by short class name exactly like {@link #classToParent}.
   * Empty by default.
   *
   * <p>Like {@link #classToParent}, this table is read by the summary lookup's virtual dispatch --
   * see that field's note.
   */
  private final Map<String, List<String>> classToChildren = new java.util.HashMap<>();

  /**
   * EVERY class-hierarchy edge, keyed by the child: for each class, the supertypes it was declared
   * to have.
   *
   * <p><b>Why the parent slot is not enough.</b> {@link #classToParent} holds ONE parent per class
   * -- the superclass, when there is one -- because the upward walks follow a single chain. A class
   * that extends a class AND implements an interface has two supertypes and one slot, so the second
   * edge lives here and nowhere else.
   *
   * <p><b>Why this table has to survive the merge.</b> The merged program is the view the engine
   * reads, and it used to be built from the parent slot alone. Every edge that did not win that
   * slot was therefore dropped on the way, and the virtual dispatch -- which walks the children
   * table DOWNWARD -- found nothing below an interface. The interface edge is exactly the edge that
   * does not win the slot, so the one relation the dispatch most needs was the one it always lost.
   */
  private final Map<String, List<String>> classEdges = new java.util.HashMap<>();

  /**
   * Lambda binding table: maps a user-visible var name to the synthetic {@code lambda$N} function
   * signature that the var holds. Filled by the translator when a lambda is assigned to a local /
   * field. The inter-procedural taint engine uses this to follow {@code f.apply(...)} into the
   * lambda body.
   */
  private final Map<String, String> lambdaBindings = new java.util.HashMap<>();

  /**
   * Field annotations, keyed by DECLARING class, then by field name.
   *
   * <p>This table exists because {@link TacFunction#fieldAnnotations()} cannot carry the
   * information. A function's field annotations describe the fields of the class that DECLARES the
   * function, and they are only recorded when that class happens to emit a synthetic {@code
   * <clinit>} or {@code <init>} -- which needs a static field or an initialized instance field. A
   * request bean is the shape that breaks this:
   *
   * <pre>
   *   public class Parameters {
   *     &#64;RestQuery("customer")
   *     public String customer;      // no initializer, no methods
   *   }
   * </pre>
   *
   * <p>That class emits NO function at all, so its {@code @RestQuery} was invisible to the whole
   * engine: the endpoint that reads {@code params.customer} had no way to learn that the field was
   * bound to the request.
   *
   * <p>The key is the DECLARING class's short name, matching {@link TacFunction#enclosingClass()}
   * and {@link #classToParent}. The inner value maps the field name to its annotation simple names.
   */
  private final Map<String, Map<String, List<String>>> classFieldAnnotations =
      new LinkedHashMap<>();

  public TacProgram(Path sourcePath, String typeName) {
    this.sourcePath = sourcePath;
    this.typeName = typeName;
  }

  public Path sourcePath() {
    return sourcePath;
  }

  public String typeName() {
    return typeName;
  }

  public void addFunction(TacFunction fn) {
    String key = mergedKey(fn);
    functions.put(key, fn);
    signatureToKey.put(fn.signature(), key);
  }

  /**
   * The key a function is stored under: the scope that declares it and its signature.
   *
   * <p>The same key the merged program uses, so the per-file view and the merged view agree on
   * which functions are the same method.
   *
   * <p><b>Why the scope is part of the key.</b> A function's signature does not name the class that
   * declares it, so two classes that each declare {@code run():void} are one entry in a table keyed
   * by the signature alone -- and the merge keeps one of them and drops the other. The declaring
   * class is what tells them apart. A TOP-LEVEL function has no class, so the scope that declares
   * it -- the file that holds it -- is what tells two files' {@code run()} apart. Without it the
   * file that lost the merge is never analysed, and its findings are gone without a word.
   *
   * @param fn the function
   * @return the key
   */
  public static String mergedKey(TacFunction fn) {
    if (fn == null) return "";
    String owner = fn.enclosingClass();
    if (owner == null || owner.isEmpty()) {
      owner = fn.declaringScope();
    }
    if (owner == null || owner.isEmpty()) {
      return fn.signature();
    }
    return owner + " :: " + fn.signature();
  }

  /**
   * Add a function under a caller-supplied key, bypassing the {@link TacFunction#signature()}-based
   * last-writer-wins. The merged-program view uses this to keep two functions with the same
   * signature but different enclosing classes (e.g. two concrete subclasses of an abstract base,
   * both implementing the abstract {@code action(String)} method) in the same synthetic program.
   * The default {@link #addFunction} collapses them to a single entry, which loses the "bad"
   * variant when the "goodG2B" variant is added second.
   */
  public void addFunctionByKey(String key, TacFunction fn) {
    functions.put(key, fn);
  }

  /**
   * Look up a function.
   *
   * <p><b>Why two spellings answer.</b> The functions are keyed by the merged key (the declaring
   * class AND the signature), and the engine's worklist addresses a function by the key the call
   * graph gives it -- which is the merged key. A lookup that only knew the signature would find
   * nothing there, and the engine would analyse no function at all: the scan would come back with
   * no findings and no summary, which is indistinguishable from clean code.
   *
   * <p>So the key the function is stored under answers first, and the signature answers through the
   * reverse index, where the LAST writer wins -- the same function the old signature-keyed map
   * answered with.
   *
   * @param signature the function's signature, or the key it is stored under
   * @return the function, or null when the program does not hold it
   */
  public TacFunction function(String signature) {
    TacFunction stored = functions.get(signature);
    if (stored != null) return stored;
    if (signatureToKey == null) return null;
    String key = signatureToKey.get(signature);
    return key == null ? null : functions.get(key);
  }

  public List<TacFunction> functions() {
    return Collections.unmodifiableList(new ArrayList<>(functions.values()));
  }

  /**
   * The functions, WITHOUT copying them into a new list.
   *
   * <p>{@link #functions()} is deliberately defensive: it hands back a fresh unmodifiable list so a
   * caller cannot mutate the program. That copy costs O(n) in the number of functions, which is
   * fine once and ruinous in a loop.
   *
   * <p>The DFA engine's parameter-origin fixpoint iterates the functions once per round, and the
   * round bound is itself derived from the function count. On a large corpus -- Juliet's CWE-190 is
   * 7,047 files, so roughly 50,000 functions -- that is 50,000 rounds each copying 50,000 entries:
   * about 2.5 billion list copies before any analysis happens. The scan does not get slow, it stops
   * finishing.
   *
   * <p>So the hot paths use this view. It is unmodifiable, so the same guarantee holds; the only
   * difference is that it is a VIEW, so a caller must not hold it across a mutation of the program.
   * The engine's loops do not.
   */
  public java.util.Collection<TacFunction> functionView() {
    return Collections.unmodifiableCollection(functions.values());
  }

  /**
   * Register a binding: the user var {@code varName} holds the function value of the synthetic
   * {@code lambdaSignature}.
   */
  public void bindLambda(String varName, String lambdaSignature) {
    if (varName != null && lambdaSignature != null) {
      lambdaBindings.put(varName, lambdaSignature);
    }
  }

  /**
   * Look up the lambda signature bound to {@code varName}, or {@code null} if the var is not a
   * known lambda.
   */
  public String lambdaFor(String varName) {
    return lambdaBindings.get(varName);
  }

  /** All lambda bindings (for debugging / testing). */
  public Map<String, String> lambdaBindings() {
    return Collections.unmodifiableMap(lambdaBindings);
  }

  /**
   * Deferred-target table: maps a user-visible var name to the callee signature of the method it
   * holds as a <em>method reference</em> (e.g. {@code String::trim} held by {@code f} maps to
   * {@code java.lang.String.trim/1}).
   *
   * <p>A method reference is a deferred invocation: the referenced method is not called where the
   * reference is written, it is called when the functional interface is applied. The table lets the
   * translator rewrite the application site into the call it actually is:
   *
   * <pre>
   *   Function&lt;String, String&gt; f = String::trim;
   *   f.apply(userInput);          //==  String.trim(userInput)
   * </pre>
   *
   * <p>That rewrite is what makes the taint survive: without it the application is modelled as a
   * call to an opaque {@code Function.apply/1}, the argument's taint stops at the call, and the
   * analysis reports a clean program for code that hands attacker-controlled input to the operating
   * system.
   *
   * <p>The arity recorded here is the referenced method's arity, which is what the application site
   * must supply.
   */
  private final Map<String, String> deferredTargets = new java.util.HashMap<>();

  /**
   * Register a deferred target: the user var {@code varName} holds a method reference to the method
   * named {@code calleeSig}.
   */
  public void bindDeferredTarget(String varName, String calleeSig) {
    if (varName != null && calleeSig != null) {
      deferredTargets.put(varName, calleeSig);
    }
  }

  /**
   * Look up the deferred target bound to {@code varName}, or {@code null} when the var does not
   * hold a known method reference.
   */
  public String deferredTargetFor(String varName) {
    return deferredTargets.get(varName);
  }

  /** All deferred-target bindings (for debugging / testing). */
  public Map<String, String> deferredTargets() {
    return Collections.unmodifiableMap(deferredTargets);
  }

  public SourceMap sourceMap() {
    return sourceMap;
  }

  /**
   * Record that the class {@code className} declares a field {@code fieldName} carrying the
   * annotation simple names {@code annotations}.
   *
   * <p>Called by the translator for EVERY declared class, whether or not the class has methods, so
   * that an annotation-only request bean is still representable in the IR.
   */
  public void addClassFieldAnnotations(
      String className, String fieldName, List<String> annotations) {
    if (className == null || fieldName == null || annotations == null || annotations.isEmpty()) {
      return;
    }
    Map<String, List<String>> byField =
        classFieldAnnotations.computeIfAbsent(className, k -> new LinkedHashMap<>());
    List<String> existing = byField.computeIfAbsent(fieldName, k -> new ArrayList<>());
    for (String annotation : annotations) {
      if (annotation != null && !annotation.isEmpty() && !existing.contains(annotation)) {
        existing.add(annotation);
      }
    }
  }

  /**
   * The annotation simple names on {@code fieldName} of {@code className}, or an empty list when
   * the class or the field is unknown.
   *
   * <p>An empty list means UNKNOWN, never "no annotations": a missing class is a missing fact, not
   * a proof that the field carries no binding annotation.
   */
  public List<String> fieldAnnotationsOf(String className, String fieldName) {
    if (className == null || fieldName == null) {
      return List.of();
    }
    Map<String, List<String>> byField = classFieldAnnotations.get(className);
    if (byField == null) {
      return List.of();
    }
    List<String> annotations = byField.get(fieldName);
    return annotations == null ? List.of() : List.copyOf(annotations);
  }

  /**
   * The whole field-annotation table, keyed by declaring class then field name. The map is
   * unmodifiable; the inner lists are copies.
   */
  public Map<String, Map<String, List<String>>> classFieldAnnotations() {
    Map<String, Map<String, List<String>>> copy = new LinkedHashMap<>();
    for (Map.Entry<String, Map<String, List<String>>> entry : classFieldAnnotations.entrySet()) {
      Map<String, List<String>> inner = new LinkedHashMap<>();
      for (Map.Entry<String, List<String>> field : entry.getValue().entrySet()) {
        inner.put(field.getKey(), List.copyOf(field.getValue()));
      }
      copy.put(entry.getKey(), Collections.unmodifiableMap(inner));
    }
    return Collections.unmodifiableMap(copy);
  }

  /**
   * Register that {@code child} is a subtype of {@code parent}: it extends the parent, or it
   * implements the parent as an interface. Both names are short class names as they appear in
   * {@link TacFunction#enclosingClass()}.
   *
   * <p><b>Why the parent slot keeps only the FIRST call.</b> The parent map is one entry per class,
   * and the first parent declared is the one the upward walks follow: the superclass, when there is
   * one. A class that extends one class AND implements an interface has two supertypes and only one
   * slot, and the superclass is the more meaningful of the two.
   *
   * <p><b>Why the children table takes EVERY edge.</b> The children table is the one the virtual
   * dispatch walks: it asks "which classes are below this one?" and takes the answer as the set of
   * classes whose method may run the call. A class that implements an interface IS below that
   * interface, so the edge belongs there even when the parent slot was already taken. Losing it is
   * what made a call through an interface dispatch to nothing.
   */
  public void registerClassParent(String child, String parent) {
    if (child == null || parent == null) return;
    if (child.equals(parent)) return;
    classToParent.putIfAbsent(child, parent);
    // Using a list (not a set) preserves registration order so output is
    // deterministic in tests. A child is listed under a parent once, however
    // many times the edge was declared.
    java.util.List<String> children =
        classToChildren.computeIfAbsent(parent, k -> new java.util.ArrayList<>());
    if (!children.contains(child)) {
      children.add(child);
    }
    // The edge itself is kept as well: the parent slot holds one of a class's supertypes, and the
    // others -- an interface beside a superclass -- would otherwise not exist anywhere.
    java.util.List<String> parents =
        classEdges.computeIfAbsent(child, k -> new java.util.ArrayList<>());
    if (!parents.contains(parent)) {
      parents.add(parent);
    }
  }

  /**
   * The simple class-hierarchy table. See {@link #registerClassParent}. The map is unmodifiable.
   */
  public Map<String, String> classToParent() {
    return java.util.Collections.unmodifiableMap(classToParent);
  }

  /**
   * Reverse class-hierarchy table. Key is the parent short class name, value is the list of direct
   * children (in registration order). The map is unmodifiable. Returns an empty map if no {@link
   * #registerClassParent} call has populated a given parent.
   */
  public Map<String, List<String>> classToChildren() {
    return java.util.Collections.unmodifiableMap(classToChildren);
  }

  /**
   * Every class-hierarchy edge, keyed by the child: for each class, the supertypes it was declared
   * to have, in registration order.
   *
   * <p>This is the table that survives the merge intact: the parent slot keeps one supertype per
   * class, and the edges that did not win that slot -- an interface a class implements alongside
   * its superclass -- are here.
   *
   * @return the edges; the map is unmodifiable
   */
  public Map<String, List<String>> classEdges() {
    return java.util.Collections.unmodifiableMap(classEdges);
  }

  public void addProgramProblem(FunctionProblem p) {
    Objects.requireNonNull(p, "FunctionProblem");
    programProblems.add(p);
  }

  /**
   * The program-level drops -- the losses that are not a property of any single function.
   *
   * <p>Never null.
   */
  public List<TacDrop> programDrops() {
    // A program read from a cache written before the drop channel existed has a null
    // list here: Java deserialization does not run the field initialiser. "Nothing was
    // lost" is the right answer for such a program.
    return programDrops == null ? List.of() : programDrops;
  }

  /**
   * Records a program-level drop.
   *
   * <p>Convenience for the common case: the impact is SEMANTICS (the program's meaning is not fully
   * known) and the scope is PROGRAM.
   */
  public void addProgramDrop(String construct, String detail) {
    programDrops.add(
        new TacDrop(construct, detail, TacDrop.Impact.SEMANTICS, 0, 0, TacDrop.Scope.PROGRAM));
  }

  /** Records a program-level drop with an explicit impact. */
  public void addProgramDrop(String construct, String detail, TacDrop.Impact impact) {
    programDrops.add(new TacDrop(construct, detail, impact, 0, 0, TacDrop.Scope.PROGRAM));
  }

  /**
   * Records a program-level drop that already exists.
   *
   * <p><b>Why this exists.</b> The string form above invents a drop: it has no source position and
   * a fixed impact. A drop that came from a sidecar has all of that already, and throwing it away
   * would lose the position the sidecar knew. The scope is forced to PROGRAM: this is the
   * program-level channel, so a drop that arrives here is a program-level drop whatever scope the
   * wire gave it.
   *
   * @param drop the drop to record; null is ignored
   */
  public void addProgramDrop(TacDrop drop) {
    if (drop == null) {
      return;
    }
    programDrops.add(drop.withScope(TacDrop.Scope.PROGRAM));
  }

  public List<FunctionProblem> programProblems() {
    return Collections.unmodifiableList(programProblems);
  }

  public boolean hasProblems() {
    return !programProblems.isEmpty();
  }

  /**
   * Custom {@link java.io.Serializable} hook. The {@code Path} field is {@code transient}; we write
   * its string form (or {@code null}) and read it back via {@link Path#of(String, String...)}.
   * Anything else serialises via the default mechanism.
   */
  private void writeObject(java.io.ObjectOutputStream out) throws java.io.IOException {
    out.defaultWriteObject();
    out.writeObject(sourcePath == null ? null : sourcePath.toString());
  }

  /**
   * See {@link #writeObject}. Restores {@code sourcePath} from its string form. {@code null} is
   * allowed (e.g. for synthetic programs the translator builds without a real source file) -- the
   * field stays {@code null} in that case and the cache file name is the source of truth on disk.
   */
  private void readObject(java.io.ObjectInputStream in)
      throws java.io.IOException, ClassNotFoundException {
    in.defaultReadObject();
    // The drop channel did not exist when an older cache was written, so the list
    // arrives null. It is restored to an empty one: that program recorded no drops.
    if (programDrops == null) {
      programDrops = new ArrayList<>();
    }
    // The signature index needs no rebuilding: it is an ordinary field, so it
    // travels with the program. A cache file written by an older version has
    // no index at all -- and its functions are keyed by their signature, so
    // the direct lookup finds them and the missing index is never consulted.
    Object raw = in.readObject();
    if (raw == null) {
      this.sourcePath = null;
      return;
    }
    this.sourcePath = Path.of((String) raw);
  }

  @Override
  public String toString() {
    return "TacProgram(" + typeName + ", " + functions.size() + " fns)";
  }
}
