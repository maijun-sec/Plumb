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

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

// IR-serializable: this class participates in the disk-cache contract.
// Instances are written via IrSerializer (ObjectOutputStream) and read
// back via IrSerializer.read(...). Field additions are backwards
// compatible; renaming or removing fields needs a serialVersionUID bump.
/**
 * One method (or constructor / static initializer) lowered to TAC.
 * A function owns its {@link TacInstruction} stream in source order and
 * the {@link TacVar} parameters / locals.
 *
 * <p>The instruction list is the linear stream emitted by the AST
 * translator. The CFG builder partitions it into basic blocks; the
 * DFA engine reads the CFG.</p>
 *
 * <p><b>Annotation metadata.</b> {@code TacFunction} also
 * carries three lists of annotation names: the
 * <em>class-level</em> annotations (e.g. {@code @RestController},
 * {@code @Configuration}), the <em>method-level</em> annotations
 * (e.g. {@code @PreAuthorize}, {@code @RequestMapping}), a
 * map of <em>field-level</em> annotations
 * ({@code fieldName -> [annotation, ...]}, e.g.
 * {@code password -> [@Value("${app.password}")]), and a map of
 * <em>parameter-level</em> annotations
 * ({@code paramName -> [annotation, ...]}, e.g.
 * {@code id -> [@RequestParam, @Valid]}). These lists are filled
 * by the translator from the JavaParser AST and are consulted by
 * class-aware checkers (MISSING_AUTHZ, MISSING_INPUT_VALIDATION,
 * @Value suppression, servlet entry-point classification, etc.) to
 * make decisions the data-flow engine alone can't make.</p>
 *
 * <p>The annotation names are stored as their simple form
 * (e.g. {@code "PreAuthorize"} rather than
 * {@code "org.springframework.security.access.prepost.PreAuthorize"}).
 * The simple form is what most catalog-style patterns need
 * (e.g. "matches if the class has any of @RestController,
 * @Controller, @Service, @Component"). A small set of aliases
 * is also captured when the source uses the fully-qualified
 * name; the deduplication happens at fill time.</p>
 */
public final class TacFunction implements java.io.Serializable {
  private static final long serialVersionUID = 1L;

  private final String name;
  private final String signature;
  private final TacType returnType;
  private final List<TacOperand.TacVar> params;
  private final List<TacOperand.TacVar> locals;
  private final List<TacInstruction> instructions;
  // Enclosing class short name (e.g. "MyThread"). Filled
  // by the translator; null for functions emitted outside of
  // a type declaration (synthetic <clinit>, lambdas whose
  // scope didn't carry a class). Distinguishes two
  // same-named methods on different classes, so the merged
  // program can keep both instead of collapsing them into one
  // last-writer-wins entry.
  private final String enclosingClass;
  // The scope that DECLARES this function when no class does: the file
  // (or the module) that holds a top-level function.
  //
  // A top-level function has no class, so its SIGNATURE is its whole
  // identity -- and two files that each declare a function of the same
  // name are ONE entry in every table keyed by it. The merge then keeps
  // one of them and drops the other, and the dropped file's body is
  // never analysed: the findings in it are gone, and the scan says
  // nothing about the file it dropped.
  //
  // The scope is what tells them apart: it names the file that declares
  // the function, and a file declares one function of a name.
  //
  // Null means "no scope was declared": a method (the enclosing class
  // names it), or a front end that does not say.
  private final String declaringScope;
  // Where this function's body came from. Default
  // SOURCE for everything the AST translator emits; the
  // bytecode front-end sets LIBRARY for class-file input
  // and SYSTEM_LIBRARY for explicit JDK stubs. The DFA
  // engine consults this along with
  // {@code TuningConfig.analysedOrigins} to decide whether
  // to run a checker on this function.
  private final SourceOrigin origin;
  // The language this function was written in. Default JAVA, because every
  // pre-existing frontend produces Java. A checker consults this to decide
  // whether a language-specific rule applies (e.g. a Kotlin-only sink) and
  // whether a language-specific false positive can be suppressed.
  //
  // Directional rule: this may SELECT a rule or SUPPRESS a finding. It must
  // never be used to PROVE that code is safe.
  private final SourceLanguage sourceLanguage;
  // The module this function belongs to: the id of the source root it was read from.
  //
  // It is what makes a single-module analysis expressible. The engine reports findings for the
  // functions of the SELECTED module, and reads the other modules' functions to keep the call
  // graph whole -- a callee in a dependency module still has to resolve, or the edge across the
  // module boundary disappears and the taint never crosses it.
  //
  // Null means "no module boundary": a single-file scan, or the bytecode path.
  private final String module;
  // How much of the original source semantics survived the lowering. Default
  // SOURCE_FULL. A checker consults this before trusting a precision-dependent
  // fact (e.g. "this value is non-null because the type system says so").
  //
  // Directional rule: precision may SUPPRESS a false positive. It must never be
  // used to PROVE safety -- see IrPrecision's javadoc for why.
  private final IrPrecision irPrecision;

  /**
   * The constructs in this function that could not be lowered faithfully.
   *
   * <p>Never null; empty when nothing was lost. See {@link TacDrop} for what a drop means and why
   * the loss has to be recorded rather than passed over in silence.
   *
   * <p>The precision of this function is DERIVED from these (see {@link #derivePrecision}), so a
   * frontend does not get to state its own precision and a drop can never be quietly ignored.
   */
  private final List<TacDrop> drops;

  // Annotation metadata. Class / method annotations are
  // captured as a flat list of simple names; field annotations
  // are a name-keyed map; parameter annotations use the same
  // shape — a name-keyed map indexed by parameter
  // name. The four annotation channels (class / method / field
  // / parameter) collectively let a checker ask "is X annotated
  // with Y?" at any granularity the IR exposes.
  private final List<String> classAnnotations;
  private final List<String> methodAnnotations;
  private final Map<String, List<String>> fieldAnnotations;
  private final Map<String, List<String>> paramAnnotations;

  /**
   * The VALUES carried by this function's annotations, keyed by the annotation's simple name.
   *
   * <p><b>Why the names alone are not enough.</b> The annotation <i>name</i> says WHAT is declared;
   * the annotation <i>value</i> says what it says. {@code @Value("${app.password}")} and
   * {@code @Value("${app.username}")} are the same annotation by name and completely different
   * facts. {@code @PreAuthorize("hasRole('ADMIN')")} names a role. A checker that can only see the
   * name cannot answer "does this endpoint require the ADMIN role?" -- it can only answer "is this
   * endpoint annotated with PreAuthorize?", which is a much weaker question, and the weaker
   * question is easy to get wrong in both directions.
   *
   * <p><b>What a value looks like.</b> A string literal is the value itself. An array literal
   * ({@code @SuppressWarnings({"a", "b"})}) contributes each element. A nested annotation
   * ({@code @Foo(@Bar("x"))}) contributes the inner annotation's own values, flattened with a
   * dotted prefix. A value that is not a compile-time constant (an array of enum constants, a class
   * literal) contributes its textual form, so the key exists and the consumer can tell that a value
   * was present but not statically resolved.
   *
   * <p><b>Directional rule.</b> Like the annotation names, this is METADATA. It can enable a
   * checker to suppress a false positive, or let a checker recognise a role. It must never be used
   * to prove that the program is safe: the value came from the source text, not from a runtime
   * observation.
   *
   * <p>Empty map when the function carries no annotation with a value. The key is the annotation's
   * simple name, matching {@link #classAnnotations()} and {@link #methodAnnotations()}.
   */
  private final Map<String, List<String>> annotationValues;

  // Try / catch / finally regions. Each region carries the
  // range of instruction indices that the try block covers, the
  // range covered by the catch handlers (catches; their rethrow
  // exits are *not* in this range — the rethrow jumps straight to
  // the finally region via the exception-flow edges), and the
  // optional finally-block range. The labels of the catch-handler
  // entry points and the finally-block entry point are recorded
  // so the CFG builder can wire up exception-flow edges: any block
  // inside the try range (or catch range) gets extra successors
  // pointing to the matching catch handlers and the finally
  // block. A block inside a catch range also has a normal
  // successor into the finally block (catch handler fall-through
  // after handling). Used by the DFA engine to walk exception
  // paths so taint / null facts propagate through catch handlers
  // instead of being silently dropped when a throw fires.
  private final List<TryRegion> tryRegions;
  // Whether the COMPILER generated this function rather than the programmer
  // writing it.
  //
  // This is the IR-level statement of "synthetic". It exists because a
  // compiler-synthesized method has no source location and no author intent:
  //
  //   - Java record accessors (the `x()` of `record Point(int x)`)
  //   - Kotlin data class `componentN` / `copy` / `copy$default`
  //   - Scala case class `copy` / `apply` / `unapply`
  //
  // A checker that reports "this method is never called" must not report it for a
  // synthetic method: nobody wrote it, and nobody is expected to call it. The
  // bytecode path can only guess this from naming conventions (`componentN`,
  // `$default`, `access$`), which is fragile; the SOURCE path knows it exactly.
  //
  // Directional rule: this may SUPPRESS a finding about a synthetic method. It
  // must never be used to PROVE that a call is safe -- a synthetic method is
  // still a real method that a real call can reach.
  private final boolean synthetic;

  /**
   * What kind of member this function is, or {@code null} when the front end did not say.
   *
   * <p>{@code null} and {@link TacMemberKind#UNKNOWN} are different facts: the first means "nobody
   * said", the second means "somebody said something this build does not know". See {@link
   * TacMemberKind}.
   */
  private final TacMemberKind memberKind;

  /**
   * The places a suspended execution of this function may continue from.
   *
   * <p>Empty for an ordinary function. A generator or a coroutine has one entry per state it can be
   * resumed in; see {@link TacResumePoint}.
   */
  private final List<TacResumePoint> resumePoints;

  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        List.<String>of(),
        List.<String>of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.<TryRegion>of());
  }

  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.<TryRegion>of());
  }

  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        null,
        SourceOrigin.SOURCE,
        List.<TryRegion>of());
  }

  /**
   * Full constructor. Adds the {@code enclosingClass} parameter that lets the merged program
   * distinguish two same-named methods on different classes.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        SourceOrigin.SOURCE,
        List.of());
  }

  /**
   * Full constructor. Adds the {@code origin} parameter that distinguishes user-source code from
   * user-supplied library code from JDK runtime code. The DFA engine consults this together with
   * {@code TuningConfig.analysedOrigins} to decide whether to run a checker on this function.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        List.of());
  }

  /**
   * Full constructor. Adds the {@code tryRegions} parameter that records the try / catch / finally
   * structure so the CFG builder can wire up exception-flow edges. Each region covers the try-block
   * range, the catch-handlers range, the catch-handler entry labels, and the optional finally-block
   * range + entry label. See {@link TryRegion} for the semantics of each field.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions) {
    this.name = Objects.requireNonNull(name);
    this.signature = signature == null ? name : signature;
    this.returnType = returnType == null ? TacType.VOID : returnType;
    this.params = List.copyOf(params);
    this.locals = List.copyOf(locals);
    this.instructions = List.copyOf(instructions);
    this.classAnnotations = List.copyOf(classAnnotations);
    this.methodAnnotations = List.copyOf(methodAnnotations);
    this.fieldAnnotations =
        fieldAnnotations == null ? Map.of() : Collections.unmodifiableMap(fieldAnnotations);
    this.paramAnnotations =
        paramAnnotations == null ? Map.of() : Collections.unmodifiableMap(paramAnnotations);
    this.annotationValues = Map.of();
    this.enclosingClass = enclosingClass;
    this.declaringScope = null;
    this.origin = origin == null ? SourceOrigin.SOURCE : origin;
    this.tryRegions = tryRegions == null ? List.of() : List.copyOf(tryRegions);
    this.sourceLanguage = SourceLanguage.JAVA;
    this.irPrecision = IrPrecision.SOURCE_FULL;
    this.synthetic = false;
    this.module = null;
    this.drops = List.of();
    this.memberKind = null;
    this.resumePoints = List.of();
  }

  /**
   * Full constructor including the language and precision dimensions.
   *
   * <p>The two new fields default to {@link SourceLanguage#JAVA} and {@link
   * IrPrecision#SOURCE_FULL} in the older constructor, so existing callers keep their exact
   * behaviour and the default Java analysis is unchanged.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        false,
        Map.of());
  }

  /**
   * The full constructor, including the synthetic flag.
   *
   * <p>Every other constructor delegates here with {@code synthetic = false}, so a hand-written
   * method is never mistaken for a compiler-generated one. The source frontends that CAN know the
   * difference (Java records, Kotlin data classes, Scala case classes) pass {@code true}.
   *
   * <p>The annotation VALUES are empty here. Use {@link #TacFunction(String, String, TacType, List,
   * List, List, List, List, Map, Map, String, SourceOrigin, List, SourceLanguage, IrPrecision,
   * boolean, Map)} to supply them.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        synthetic,
        Map.of());
  }

  /**
   * The full constructor, including the annotation VALUES.
   *
   * <p>This is the one a source frontend uses: it is the only way to record what an annotation
   * SAYS, not just which annotation it is. The shorter overloads above all end with an empty value
   * map, so a caller that has no annotation values is unaffected.
   *
   * <p>The values map comes LAST on purpose. Every other constructor in this class was published
   * before the values channel existed, and their parameter lists are load-bearing for existing call
   * sites. Putting the new parameter at the end keeps every existing signature byte-for-byte intact
   * -- inserting it in the middle would have silently changed which overload a call site binds to.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic,
      Map<String, List<String>> annotationValues) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        synthetic,
        annotationValues,
        null);
  }

  /**
   * The full constructor, including the MODULE the function belongs to.
   *
   * <p>The module is the id of the source root the function was read from. It is what makes a
   * single-module analysis possible: the engine needs to know which functions are IN the module
   * (those it reports findings for) and which are merely VISIBLE (those it reads to keep the call
   * graph whole).
   *
   * <p>The module is {@code null} when the function did not come from a named module, which is the
   * case for a single-file scan and for the bytecode path. A {@code null} module means "no module
   * boundary", not "outside every module".
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic,
      Map<String, List<String>> annotationValues,
      String module) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        synthetic,
        annotationValues,
        module,
        List.<TacDrop>of());
  }

  /**
   * The full constructor, including the DROPS.
   *
   * <p>The drops parameter comes LAST, for the same reason every other addition here comes last:
   * the parameter lists of the older constructors are load-bearing for existing call sites, and
   * inserting a parameter in the middle would silently change which overload a call site binds to.
   * An older caller that does not know about drops gets an empty list.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic,
      Map<String, List<String>> annotationValues,
      String module,
      List<TacDrop> drops) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        synthetic,
        annotationValues,
        module,
        drops,
        null);
  }

  /**
   * The full constructor, including the MEMBER KIND.
   *
   * <p>Like every other addition here, the parameter comes LAST, so the older signatures stay
   * byte-for-byte intact and no existing call site changes which overload it binds to.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic,
      Map<String, List<String>> annotationValues,
      String module,
      List<TacDrop> drops,
      TacMemberKind memberKind) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        synthetic,
        annotationValues,
        module,
        drops,
        memberKind,
        List.<TacResumePoint>of());
  }

  /**
   * The full constructor, including the RESUME POINTS.
   *
   * <p>Like every other addition here, the parameter comes LAST, so the older signatures stay
   * byte-for-byte intact and no existing call site changes which overload it binds to.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic,
      Map<String, List<String>> annotationValues,
      String module,
      List<TacDrop> drops,
      TacMemberKind memberKind,
      List<TacResumePoint> resumePoints) {
    this(
        name,
        signature,
        returnType,
        params,
        locals,
        instructions,
        classAnnotations,
        methodAnnotations,
        fieldAnnotations,
        paramAnnotations,
        enclosingClass,
        origin,
        tryRegions,
        sourceLanguage,
        irPrecision,
        synthetic,
        annotationValues,
        module,
        drops,
        memberKind,
        resumePoints,
        null);
  }

  /**
   * The full constructor, including the RESUME POINTS and the DECLARING SCOPE.
   *
   * <p>The scope is the scope that declares a function no class declares: the file that holds a
   * top-level function. It is the other half of the function's identity, so it comes LAST here for
   * the same reason every other addition does.
   */
  public TacFunction(
      String name,
      String signature,
      TacType returnType,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      List<TacInstruction> instructions,
      List<String> classAnnotations,
      List<String> methodAnnotations,
      Map<String, List<String>> fieldAnnotations,
      Map<String, List<String>> paramAnnotations,
      String enclosingClass,
      SourceOrigin origin,
      List<TryRegion> tryRegions,
      SourceLanguage sourceLanguage,
      IrPrecision irPrecision,
      boolean synthetic,
      Map<String, List<String>> annotationValues,
      String module,
      List<TacDrop> drops,
      TacMemberKind memberKind,
      List<TacResumePoint> resumePoints,
      String declaringScope) {
    this.name = Objects.requireNonNull(name);
    this.signature = signature == null ? name : signature;
    this.returnType = returnType == null ? TacType.VOID : returnType;
    this.params = List.copyOf(params);
    this.locals = List.copyOf(locals);
    this.instructions = List.copyOf(instructions);
    this.classAnnotations = List.copyOf(classAnnotations);
    this.methodAnnotations = List.copyOf(methodAnnotations);
    this.fieldAnnotations =
        fieldAnnotations == null ? Map.of() : Collections.unmodifiableMap(fieldAnnotations);
    this.paramAnnotations =
        paramAnnotations == null ? Map.of() : Collections.unmodifiableMap(paramAnnotations);
    this.annotationValues =
        annotationValues == null ? Map.of() : Collections.unmodifiableMap(annotationValues);
    this.enclosingClass = enclosingClass;
    this.declaringScope = declaringScope;
    this.origin = origin == null ? SourceOrigin.SOURCE : origin;
    this.tryRegions = tryRegions == null ? List.of() : List.copyOf(tryRegions);
    this.sourceLanguage = sourceLanguage == null ? SourceLanguage.JAVA : sourceLanguage;
    this.irPrecision = irPrecision == null ? IrPrecision.SOURCE_FULL : irPrecision;
    this.synthetic = synthetic;
    this.module = module;
    this.drops = drops == null ? List.of() : List.copyOf(drops);
    this.memberKind = memberKind;
    this.resumePoints = resumePoints == null ? List.of() : List.copyOf(resumePoints);
  }

  /**
   * The places a suspended execution of this function may continue from.
   *
   * <p>Never null; empty for an ordinary function. A generator or a coroutine has one entry per
   * state it can be resumed in.
   *
   * <p>A function read from a cache written before this field existed carries none: Java
   * deserialization does not run the constructor. Read it through this accessor, not through the
   * field.
   */
  public List<TacResumePoint> resumePoints() {
    return resumePoints == null ? List.of() : resumePoints;
  }

  /**
   * What kind of member this function is, or {@code null} when the front end did not say.
   *
   * <p>Read it through this accessor, not through the field: a function read from a cache written
   * before the field existed carries none, and Java deserialization does not run the constructor.
   */
  public TacMemberKind memberKind() {
    return memberKind;
  }

  /**
   * Whether the compiler generated this function.
   *
   * <p>See the field's javadoc for what this is for and the directional rule it obeys.
   */
  public boolean isSynthetic() {
    return synthetic;
  }

  /** The language this function was written in. Never null. */
  public SourceLanguage sourceLanguage() {
    return sourceLanguage;
  }

  /**
   * The module this function belongs to, or {@code null} when there is no module boundary.
   *
   * @see #module
   */
  public String module() {
    return module;
  }

  /** How much of the original source semantics survived the lowering. Never null. */
  public IrPrecision irPrecision() {
    return irPrecision;
  }

  /**
   * The constructs in this function that could not be lowered faithfully.
   *
   * <p>Never null; empty when nothing was lost.
   */
  public List<TacDrop> drops() {
    // A function read from a cache written before the drop channel existed has a null
    // list here: Java deserialization does not run the constructor. "Nothing was lost"
    // is the right answer for such a function, and null would make every caller guess.
    return drops == null ? List.of() : drops;
  }

  /**
   * The precision of a FILE: the worst precision any of its functions carries.
   *
   * <p>One degraded function makes the FILE degraded, because the file's finding set is only as
   * trustworthy as its least trustworthy function.
   *
   * <p>The bytecode levels are NOT ranked against the source levels: a bytecode function and a
   * source-degraded function lose different things, and saying which is "worse" would be a
   * judgement the engine has no basis for. A bytecode base level is therefore kept as it is, and a
   * bytecode function is skipped -- its loss is reported through its drops instead.
   *
   * @param base the frontend's stated precision for the file
   * @param functions the functions the file lowered to
   * @return the precision the file should be reported with
   */
  public static IrPrecision aggregatePrecision(IrPrecision base, List<TacFunction> functions) {
    if (base == IrPrecision.BYTECODE || base == IrPrecision.BYTECODE_SYNTHETIC) {
      return base;
    }
    IrPrecision precision = base;
    if (functions == null) {
      return precision;
    }
    for (TacFunction fn : functions) {
      if (fn == null) {
        continue;
      }
      IrPrecision fnPrecision = fn.irPrecision();
      if (fnPrecision == null) {
        continue;
      }
      if (fnPrecision == IrPrecision.BYTECODE || fnPrecision == IrPrecision.BYTECODE_SYNTHETIC) {
        continue;
      }
      if (fnPrecision.sourceRank() > precision.sourceRank()) {
        precision = fnPrecision;
      }
    }
    return precision;
  }

  /**
   * The precision implied by a set of drops.
   *
   * <p>This is the ONE rule by which precision is decided, and it is deliberately not the
   * frontend's to state:
   *
   * <ul>
   *   <li>a {@link TacDrop.Impact#SEMANTICS} drop ⇒ {@link IrPrecision#SOURCE_DEGRADED}
   *   <li>otherwise a {@link TacDrop.Impact#STRUCTURE} drop ⇒ {@link IrPrecision#SOURCE_LOWERED}
   *   <li>otherwise ⇒ {@link IrPrecision#SOURCE_FULL}
   * </ul>
   *
   * <p>A {@link TacDrop.Impact#VALUE} or {@link TacDrop.Impact#TYPE} drop does NOT lower the
   * precision. That is the point of having those two impacts: an unknown VALUE (the result of
   * {@code eval}) and an unknown TYPE (a type-level computation) are facts about one value, not
   * about what the function does.
   */
  public static IrPrecision derivePrecision(List<TacDrop> drops) {
    boolean semantics = false;
    boolean structure = false;
    if (drops != null) {
      for (TacDrop drop : drops) {
        if (drop == null) {
          continue;
        }
        if (drop.impact() == TacDrop.Impact.SEMANTICS) {
          semantics = true;
        } else if (drop.impact() == TacDrop.Impact.STRUCTURE) {
          structure = true;
        }
      }
    }
    if (semantics) {
      return IrPrecision.SOURCE_DEGRADED;
    }
    if (structure) {
      return IrPrecision.SOURCE_LOWERED;
    }
    return IrPrecision.SOURCE_FULL;
  }

  /**
   * The precision a function ends up with, given what a frontend stated and what it dropped.
   *
   * <p>The two are combined, not overridden: a frontend may state a precision that is LOWER than
   * its drops imply (a Kotlin {@code when} flattened into a branch chain is SOURCE_LOWERED even
   * with no drop at all), and the drops may imply a precision LOWER than the stated one. The worse
   * of the two wins, so a loss can never be talked up.
   *
   * <p>The bytecode levels are handled separately on purpose. A bytecode function and a
   * source-degraded function lose DIFFERENT things, so ranking one against the other would be a
   * judgement with no basis. When the stated precision is a bytecode level it is kept as-is and the
   * drops are reported alongside it.
   */
  public static IrPrecision combine(IrPrecision stated, List<TacDrop> drops) {
    IrPrecision derived = derivePrecision(drops);
    if (stated == null) {
      return derived;
    }
    if (stated == IrPrecision.BYTECODE || stated == IrPrecision.BYTECODE_SYNTHETIC) {
      return stated;
    }
    return stated.sourceRank() >= derived.sourceRank() ? stated : derived;
  }

  public String name() {
    return name;
  }

  public String signature() {
    return signature;
  }

  public TacType returnType() {
    return returnType;
  }

  public List<TacOperand.TacVar> params() {
    return params;
  }

  public List<TacOperand.TacVar> locals() {
    return locals;
  }

  public List<TacInstruction> instructions() {
    return instructions;
  }

  /** Class-level annotation names (simple form), e.g. {@code RestController}. */
  public List<String> classAnnotations() {
    return classAnnotations;
  }

  /** Method-level annotation names, e.g. {@code PreAuthorize}. */
  public List<String> methodAnnotations() {
    return methodAnnotations;
  }

  /**
   * Field-level annotation map. The key is the field name as it appears in {@code
   * FIELDSTORE.fieldName}; the value is the list of annotation simple names on that field. Empty
   * map if no field annotations were captured.
   */
  public Map<String, List<String>> fieldAnnotations() {
    return fieldAnnotations;
  }

  /**
   * Parameter-level annotation map. The key is the parameter name as it appears in {@code
   * params()}; the value is the list of annotation simple names on that parameter (e.g. {@code id
   * -> [RequestParam, Valid]}). Empty map if no parameter annotations were captured.
   */
  public Map<String, List<String>> paramAnnotations() {
    return paramAnnotations;
  }

  /**
   * The VALUES this function's annotations carry, keyed by the annotation's simple name.
   *
   * <p>See the field's javadoc for what this channel is for and the directional rule it obeys.
   *
   * <p>Example: a method annotated {@code @PreAuthorize("hasRole('ADMIN')")} has {@code
   * annotationValues().get("PreAuthorize")} equal to {@code ["hasRole('ADMIN')"]}.
   */
  public Map<String, List<String>> annotationValues() {
    return annotationValues;
  }

  /**
   * The values of one annotation, or an empty list when the annotation is absent or carries no
   * value.
   *
   * <p>Convenience for the common checker question: "what does this one annotation say?".
   */
  public List<String> annotationValue(String annotationName) {
    if (annotationName == null) return List.of();
    List<String> values = annotationValues.get(annotationName);
    return values == null ? List.of() : values;
  }

  /**
   * Short name of the enclosing class (e.g. {@code "MyThread"}) for the function's declaring type,
   * or {@code null} if the function was emitted outside of a type declaration (synthetic {@code
   * <clinit>}, free functions, …). Distinguishes two same-named methods on different classes, so
   * the merged program can keep both instead of collapsing them into one entry.
   */
  public String enclosingClass() {
    return enclosingClass;
  }

  /**
   * The scope that declares this function when no class does: the file (or module) that holds a
   * top-level function, or {@code null} when the function is a member of a class or when the front
   * end declared no scope.
   *
   * <p>This is the other half of a function's identity. The declaring class names a method, and the
   * scope names a top-level function, so two files that each declare {@code run()} are two
   * functions rather than one entry in a table keyed by the signature alone.
   *
   * <p>Read it through this accessor, not through the field: a function read from a cache written
   * before this field existed carries none, and Java deserialization does not run the constructor.
   */
  public String declaringScope() {
    return declaringScope;
  }

  /**
   * Where this function's body came from (user source, user-supplied library, or JDK runtime).
   * Default {@link SourceOrigin#SOURCE} for code emitted by the AST translator; the bytecode
   * front-end overrides this for class-file input. The DFA engine consults this together with
   * {@code TuningConfig.analysedOrigins} to decide whether to run a checker on this function.
   */
  public SourceOrigin origin() {
    return origin;
  }

  /**
   * Convenience -- is this function's origin in the given set? Returns true for an empty / null set
   * so callers that don't filter by origin get all functions (matches the earlier behavior).
   */
  public boolean hasOriginIn(java.util.Set<SourceOrigin> allowed) {
    if (allowed == null || allowed.isEmpty()) return true;
    return allowed.contains(this.origin);
  }

  public int instructionCount() {
    return instructions.size();
  }

  public TacInstruction instructionAt(int i) {
    return instructions.get(i);
  }

  /**
   * Try / catch / finally regions emitted by the translator / bytecode front-end. Empty list for
   * functions that contain no try statements. The CFG builder reads this list to wire up
   * exception-flow edges.
   */
  public List<TryRegion> tryRegions() {
    return tryRegions;
  }

  /** Human-readable one-liner used by {@code toString} and printer. */
  public String displayName() {
    return signature;
  }

  @Override
  public String toString() {
    return "function " + signature + " (" + instructionCount() + " insns)";
  }

  /**
   * A single try / catch / finally region within a {@link TacFunction}. Records the instruction
   * index ranges that the try body and catch handlers cover (inclusive of their terminators), the
   * labels of the catch-handler entry blocks (so the CFG builder can wire exception-flow edges to
   * them), and the optional finally-block range + entry label.
   *
   * <p>Indices are into the parent function's {@code instructions()} list. The ranges are
   * <em>inclusive on both ends</em> and match the boundaries of the try / catch bodies in source
   * order (e.g. for a try { a; b; } the {@code tryStart} is the index of {@code a} and {@code
   * tryEnd} is the index of {@code b}; for catch (E e) { c; d; } the {@code catchStart} is the
   * index of {@code c} and {@code catchEnd} is the index of {@code d}).
   *
   * <p>Re-throws inside a catch handler are NOT in the {@code catch} range: a {@code THROW} inside
   * a catch handler jumps straight to the finally block (or escapes the try if no finally). The CFG
   * builder handles that via the {@code THROW} instruction's own exception-flow rules -- not via
   * this region's range.
   */
  public static final class TryRegion {
    /** Index of the first instruction inside the try body (inclusive). */
    public final int tryStart;

    /** Index of the last instruction inside the try body (inclusive). */
    public final int tryEnd;

    /**
     * Index of the first instruction of the first catch handler (inclusive), or {@code -1} if there
     * are no catch clauses.
     */
    public final int catchStart;

    /**
     * Index of the last instruction of the last catch handler (inclusive), or {@code -1} if there
     * are no catch clauses.
     */
    public final int catchEnd;

    /**
     * Labels of the catch-handler entry blocks in source order (e.g. {@code "L_CATCH_IOException"},
     * {@code "L_CATCH_NullPointerException"}). The CFG builder resolves each label to the
     * corresponding block id when wiring exception-flow edges. Empty list for a try with no catches
     * (only a finally block).
     */
    public final List<String> catchLabels;

    /**
     * Label of the finally-block entry block (e.g. {@code "L_FINALLY"}), or {@code null} if the try
     * statement has no finally block. The CFG builder routes every try-region exit (normal try
     * completion, catch completion, and rethrow from a catch) through this block.
     */
    public final String finallyLabel;

    /**
     * Index of the first instruction of the finally block (inclusive), or {@code -1} if there is no
     * finally block.
     */
    public final int finallyStart;

    /**
     * Index of the last instruction of the finally block (inclusive), or {@code -1} if there is no
     * finally block.
     */
    public final int finallyEnd;

    public TryRegion(
        int tryStart,
        int tryEnd,
        int catchStart,
        int catchEnd,
        List<String> catchLabels,
        String finallyLabel,
        int finallyStart,
        int finallyEnd) {
      this.tryStart = tryStart;
      this.tryEnd = tryEnd;
      this.catchStart = catchStart;
      this.catchEnd = catchEnd;
      this.catchLabels = catchLabels == null ? List.of() : List.copyOf(catchLabels);
      this.finallyLabel = finallyLabel;
      this.finallyStart = finallyStart;
      this.finallyEnd = finallyEnd;
    }

    /** {@code true} if this region has a finally block. */
    public boolean hasFinally() {
      return finallyLabel != null;
    }

    /** {@code true} if this region has at least one catch handler. */
    public boolean hasCatch() {
      return catchStart >= 0 && catchEnd >= catchStart;
    }

    @Override
    public String toString() {
      return "TryRegion(try=["
          + tryStart
          + ","
          + tryEnd
          + "]"
          + (hasCatch() ? ", catch=[" + catchStart + "," + catchEnd + "]" : "")
          + (hasFinally() ? ", finally=[" + finallyStart + "," + finallyEnd + "]" : "")
          + ")";
    }
  }
}
