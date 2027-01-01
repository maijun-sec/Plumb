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

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import sootup.core.jimple.basic.StmtPositionInfo;
import sootup.core.jimple.common.Immediate;
import sootup.core.jimple.common.Local;
import sootup.core.jimple.common.expr.AbstractConditionExpr;
import sootup.core.jimple.common.expr.JCastExpr;
import sootup.core.jimple.common.expr.JInstanceOfExpr;
import sootup.core.jimple.common.expr.JLengthExpr;
import sootup.core.jimple.common.expr.JNegExpr;
import sootup.core.jimple.common.expr.JNewArrayExpr;
import sootup.core.jimple.common.expr.JNewExpr;
import sootup.core.jimple.common.ref.JArrayRef;
import sootup.core.jimple.common.ref.JCaughtExceptionRef;
import sootup.core.jimple.common.ref.JInstanceFieldRef;
import sootup.core.jimple.common.ref.JParameterRef;
import sootup.core.jimple.common.ref.JStaticFieldRef;
import sootup.core.jimple.common.ref.JThisRef;
import sootup.core.jimple.common.stmt.JAssignStmt;
import sootup.core.jimple.common.stmt.JGotoStmt;
import sootup.core.jimple.common.stmt.JIdentityStmt;
import sootup.core.jimple.common.stmt.JIfStmt;
import sootup.core.jimple.common.stmt.JInvokeStmt;
import sootup.core.jimple.common.stmt.JNopStmt;
import sootup.core.jimple.common.stmt.JReturnStmt;
import sootup.core.jimple.common.stmt.JReturnVoidStmt;
import sootup.core.jimple.common.stmt.JThrowStmt;
import sootup.core.jimple.common.stmt.Stmt;
import sootup.core.model.Body;
import sootup.core.model.Position;
import sootup.core.signatures.MethodSignature;
import sootup.core.types.Type;

/**
 * Convert a single SootUp Jimple {@link Body} into a {@link TacFunction}. The body is read in
 * CFG-block order so that labels emitted by {@code JIfStmt} / {@code JGotoStmt} / {@code
 * JIdentityStmt} see forward references and don't get tangled up.
 *
 * <p>Mapping (statement-by-statement, see the project's {@link TacInstruction.Kind} for the 17
 * supported opcodes):
 *
 * <ul>
 *   <li>{@link JIdentityStmt} → a {@code MOVE} from a synthesized local that names the parameter /
 *       this / caught exception. The identity locals already exist in the body's local table, so
 *       the move is sound.
 *   <li>{@link JAssignStmt} → dispatched on the RHS kind: constant → {@code MOVE}; binop → {@code
 *       BINOP}; unop (incl. cast) → {@code UNARYOP}; field/array refs → {@code FIELDLOAD} / {@code
 *       ARRAYLOAD}; {@code new T()} → {@code NEW}; {@code new T[k]()} → {@code NEWARRAY}; {@code x
 *       instanceof T} → {@code INSTANCEOF}; {@code invoke} → {@code CALL}.
 *   <li>{@link JInvokeStmt} → {@code CALL} with no dest.
 *   <li>{@link JIfStmt} → {@code BRANCH} (trueLabel = target, falseLabel = next-block label, which
 *       is synthesized as a fresh label).
 *   <li>{@link JGotoStmt} → {@code JUMP}.
 *   <li>{@link JNopStmt} → {@code NOP}.
 *   <li>{@link JReturnStmt} → {@code RETURN} carrying the value.
 *   <li>{@link JReturnVoidStmt} → {@code RETURN} (no operand).
 *   <li>{@link JThrowStmt} → {@code THROW}.
 * </ul>
 *
 * <p>Anything that doesn't fit a recognized pattern is logged and dropped, never crashing the
 * engine. The dfa unit tests keep passing because the project TAC is shape-compatible: every Jimple
 * shape the existing checkers care about (CALL, NEW, FIELDSTORE, RETURN, THROW, BRANCH) is mapped
 * to the matching TAC opcode.
 */
public final class JimpleToTacConverter {

  private static final Logger LOG = LoggerFactory.getLogger(JimpleToTacConverter.class);

  private final JimpleOperandConverter op;

  /**
   * The counter behind the temporaries that hold a comparison's result.
   *
   * <p>A Jimple branch tests a comparison INLINE -- there is no local holding it -- so the
   * comparison has to be given somewhere to live. The temporaries are numbered so that two
   * comparisons in one method cannot share a name.
   */
  private int comparisonCounter;

  public JimpleToTacConverter(Body body) {
    this.op = new JimpleOperandConverter(body);
  }

  public TacFunction convert(Body body) {
    MethodSignature sig = body.getMethodSignature();
    String className = JimpleOperandConverter.classNameOf(sig.getDeclClassType());
    String methodName = sig.getName();
    // Synthetic <init>, <clinit> should keep the angle brackets; the
    // existing AST translator does the same.
    //
    // The parenthesised part of the signature is the KEY, and the key carries the
    // PARAMETER TYPES. Every reader of that part counts the entries it finds -- the
    // callee-key normaliser and the call graph's bare-name index both do -- so what
    // belongs there is a parameter list and not a number. A number reads as one
    // parameter named "2".
    //
    // Two things follow when the number is there, and both are silent:
    //
    //   * every method's key claims an arity of one, so a call to a method with any
    //     other number of parameters never meets its declaration and the edge
    //     between them is never built;
    //   * two methods that share a name and an arity share a key, so one of the two
    //     bodies is dropped and never analysed.
    //
    // The AST front end already writes the parameter types here, so this makes the
    // two front ends agree on the shape of a key.
    StringBuilder paramTypes = new StringBuilder();
    for (Type pt : sig.getParameterTypes()) {
      if (paramTypes.length() > 0) paramTypes.append(',');
      paramTypes.append(pt.toString());
    }
    String signature = className + "." + methodName + "(" + paramTypes + ")";

    // Return type.
    TacType returnType = op.tacTypeOf(sig.getType());

    // We don't know from MethodSignature alone whether the method
    // is static — that lives on SootMethod. We default to treating
    // the first local in the body that is named "this" as a
    // discriminator. SootUp's Body has "this" as a Local iff the
    // method is instance-level.
    boolean hasThisLocal = false;
    for (Local l : body.getLocals()) {
      if ("this".equals(l.getName())) {
        hasThisLocal = true;
        break;
      }
    }

    // Params (named @parameter-N, SootUp 3.0.0 convention,
    // 1-based with a dash) and locals.
    // Do NOT include the `this` local in the
    // params list. The `this` local is still added to
    // {@code locals} below (because SootUp's Body has it
    // for instance methods), but the params list must
    // match the call-site arity (which counts only the
    // declared parameters, not the implicit receiver).
    // Without this fix, the call-graph builder indexes by name with
    // key "logIt/2" while the call site strips to
    // "logIt/1", so cross-class taint propagation silently
    // fails to resolve. The {@code this} local is
    // available via {@code fn.locals()} for body
    // instructions that reference it.
    // Use SootUp's 1-based `@parameter-N`
    // naming (with dash). SootUp's body code references
    // params as `@parameter-1`, `@parameter-2`, etc. (not
    // `@parameter0`). The params list here must match
    // the body's references so the MOVE from
    // `@parameter-N` to a local var propagates taint
    // correctly. Previously this used `@parameter0`
    // (0-based, no dash), which never matched the body —
    // taint set on the param via the recursive entry
    // never reached the local that subsequent instructions
    // used.
    List<TacOperand.TacVar> params = new ArrayList<>();
    int realIdx = 1;
    for (Type pt : sig.getParameterTypes()) {
      params.add(new TacOperand.TacVar("@parameter-" + realIdx, op.tacTypeOf(pt), false));
      realIdx++;
    }
    // Locals — every other local in the body that isn't a param
    // or `this` is a synthetic. We populate them all so
    // SSA-shape matchers can resolve names.
    List<TacOperand.TacVar> locals = new ArrayList<>();
    for (Local l : body.getLocals()) {
      String name = l.getName();
      if ("this".equals(name) || name.startsWith("@parameter")) continue;
      locals.add(new TacOperand.TacVar(name, op.tacTypeOf(l.getType()), true));
    }

    // Pre-build the instruction list and register label names
    // first so forward references resolve.
    List<TacInstruction> insns = new ArrayList<>();

    // Pre-compute the set of statements that are the
    // entry of an exception handler. For each such statement
    // we record (handlerStmt, exceptionType) so the per-stmt
    // loop can emit a CATCH_HANDLER marker immediately before
    // the handler body.
    //
    // SootUp 3.0.0 models exception flow inside
    // {@link sootup.core.graph.ControlFlowGraph}: the
    // {@code exceptionalSuccessors} of a stmt give the catch
    // handlers as {@code Map<ClassType, BasicBlock>}, keyed by
    // the declared exception type. There is no JTryStmt.
    // We pre-build the index once: the first stmt of each
    // catch block is the entry. We then synthesize a
    // synthetic catch-parameter local whose type matches the
    // declared exception type and emit a CATCH_HANDLER
    // instruction binding that local.
    java.util.Map<Stmt, sootup.core.types.ClassType> catchEntries = new java.util.HashMap<>();
    java.util.Set<Stmt> catchHandlerEntries = new java.util.HashSet<>();
    for (Stmt stmt : body.getStmts()) {
      try {
        var cfg = body.getControlFlowGraph();
        if (cfg == null) break;
        var excSuccs = cfg.exceptionalSuccessors(stmt);
        if (excSuccs == null || excSuccs.isEmpty()) continue;
        for (var e : excSuccs.entrySet()) {
          // SootUp 3.0.0: cfg.exceptionalSuccessors
          // returns Map<ClassType, Stmt> — the value
          // is the catch-handler entry Stmt, not a
          // BasicBlock.
          Stmt handlerStmt = e.getValue();
          if (handlerStmt == null) continue;
          catchEntries.putIfAbsent(handlerStmt, e.getKey());
          catchHandlerEntries.add(handlerStmt);
        }
      } catch (RuntimeException ex) {
        // CFG queries may fail for non-SootUp code; skip.
      }
    }

    // The label names of the basic blocks, and the two successors of every branch.
    //
    // A BRANCH's targets and a JUMP's target are LABELS, and the CFG builder resolves a
    // label to a block by finding the LABEL instruction that carries that name -- so the
    // block has to EMIT one.
    //
    // This used to be missing. The branch wrote "block_<identityHashCode>" as its target
    // and the body never emitted a LABEL with that name, so every branch and every jump
    // ended its block with NO successor: the measured control-flow graph of a whole jar
    // had no edges at all (commons-text 1.15.0: 1539 branches, 0 resolved, 4016 blocks,
    // 0 edges), which left the engine with neither loops nor path conditions in bytecode
    // mode.
    BlockLabels blockLabels = computeBlockLabels(body, catchEntries);

    // Track each stmt's first emitted instruction
    // index so we can compute catch-handler ranges and
    // try-block ranges from the CFG after the main loop.
    // The map is populated inside the per-stmt loop.
    java.util.Map<Stmt, Integer> stmtFirstInsnIdx = new java.util.HashMap<>();
    // Per-catch-handler bookkeeping: when we enter a catch
    // handler block (catchHandlerEntries.contains), record
    // (start, end, excType) where end is filled when the
    // next handler (or function end) is reached. SootUp's
    // CFG does not give us a JTryStmt with explicit
    // try-block ranges, so we approximate them by walking
    // the CFG backwards from each handler block to find
    // the stmts whose exceptionalSuccessors include it
    // (the throw points). Those stmts span the try range.
    java.util.List<int[]> catchRanges = new java.util.ArrayList<>();
    // Map: handler block first stmt → ClassType
    // (already in catchEntries above)
    // Map: catch handler block first stmt → catchLabel name
    //   so we can put the right L_CATCH_<Type> label into
    //   the TryRegion.
    java.util.Map<Stmt, String> catchLabelByHandler = new java.util.HashMap<>();

    // The constructor arguments, resolved back onto the allocation they
    // belong to. See constructorArgsByAllocation.
    Map<Stmt, List<Immediate>> constructorArgs = constructorArgsByAllocation(body);

    for (Stmt stmt : body.getStmts()) {
      int line = lineOf(stmt);
      // Record the index of the first emitted
      // instruction for this stmt so the post-loop
      // try-region builder can compute ranges. Only
      // record the FIRST stmt of a catch handler here,
      // so stmtFirstInsnIdx points at the LABEL of the
      // handler block, not at every stmt inside the
      // handler body.
      if (catchHandlerEntries.contains(stmt)) {
        stmtFirstInsnIdx.putIfAbsent(stmt, insns.size());
      }
      // If this is the first stmt of a catch handler
      // (as recorded in catchHandlerEntries above), emit a
      // CATCH_HANDLER marker that binds a synthetic catch
      // parameter to the exception value. The handler body
      // will reference that local as if it were a normal
      // parameter (which SootUp also models — the handler
      // entry stmt is a JIdentityStmt that moves
      // JCaughtExceptionRef into the catch local).
      if (catchHandlerEntries.contains(stmt)) {
        try {
          sootup.core.types.ClassType excType = catchEntries.get(stmt);
          String excName =
              excType != null ? op.tacTypeOf(excType).toString() : "java.lang.Throwable";
          String excShort = shortName(excName);
          String handlerLabel = "L_CATCH_" + excShort;
          String paramName = "ex_" + excShort;
          insns.add(
              TacInstruction.builder(TacInstruction.Kind.LABEL)
                  .label(handlerLabel)
                  .line(line)
                  .build());
          TacOperand.TacVar catchParam =
              new TacOperand.TacVar(paramName, TacType.ofClass(excName), false);
          insns.add(
              TacInstruction.builder(TacInstruction.Kind.CATCH_HANDLER)
                  .dest(catchParam)
                  .ctorType(TacType.ofClass(excName))
                  .line(line)
                  .build());
          // Remember the catch label name and
          // the catch-handler range so we can build
          // the TryRegion at the end of the loop. The
          // catch range start is the index of the
          // LABEL we just emitted; the end is the
          // index of the last emitted instruction of
          // this handler body (filled below when we
          // encounter the next handler entry or the
          // loop end).
          int prevStart = catchRanges.isEmpty() ? -1 : catchRanges.get(catchRanges.size() - 1)[1];
          if (prevStart < 0) {
            // first catch handler; close its end
            // when the next one is reached.
            catchRanges.add(new int[] {insns.size() - 2, -1, catchRanges.size()});
          } else {
            // close previous catch range end
            catchRanges.get(catchRanges.size() - 1)[1] = insns.size() - 2;
            // start new one (start = insns.size() - 2
            // because we just emitted LABEL + CATCH_HANDLER)
            catchRanges.add(new int[] {insns.size() - 2, -1, catchRanges.size()});
          }
          catchLabelByHandler.put(stmt, handlerLabel);
        } catch (RuntimeException ex) {
          LOG.debug("Failed to emit CATCH_HANDLER for {}: {}", signature, ex.getMessage());
        }
      }
      // The block's own label. A branch that can jump to this statement resolves its
      // target through this LABEL, so a statement that starts a block has to emit one.
      // A catch handler's block already emits its catch label above, and only the FIRST
      // label of a block can name it, so the generic one is skipped for it.
      String blockLabel = blockLabels.labelByStmt.get(stmt);
      if (blockLabel != null && !catchHandlerEntries.contains(stmt)) {
        insns.add(
            TacInstruction.builder(TacInstruction.Kind.LABEL).label(blockLabel).line(line).build());
      }
      try {
        if (stmt instanceof JIdentityStmt is) {
          insns.add(convertIdentity(is, line, hasThisLocal));
        } else if (stmt instanceof JAssignStmt as) {
          insns.addAll(convertAssign(as, line, constructorArgs));
        } else if (stmt instanceof JInvokeStmt inv) {
          insns.add(convertInvokeStmt(inv, line));
        } else if (stmt instanceof JIfStmt ifs) {
          insns.addAll(convertIf(ifs, line, body, blockLabels));
        } else if (stmt instanceof JGotoStmt gs) {
          insns.add(convertGoto(gs, line, blockLabels));
        } else if (stmt instanceof JNopStmt) {
          insns.add(TacInstruction.builder(TacInstruction.Kind.NOP).line(line).build());
        } else if (stmt instanceof JReturnStmt rs) {
          TacInstruction.Builder b =
              TacInstruction.builder(TacInstruction.Kind.RETURN)
                  .lhs1(op.toOperand(rs.getOp()))
                  .line(line);
          insns.add(b.build());
        } else if (stmt instanceof JReturnVoidStmt) {
          insns.add(TacInstruction.builder(TacInstruction.Kind.RETURN).line(line).build());
        } else if (stmt instanceof JThrowStmt ts) {
          TacOperand thrown = op.toOperand(ts.getOp());
          insns.add(
              TacInstruction.builder(TacInstruction.Kind.THROW)
                  .lhs1(thrown)
                  // The type of the thrown value. The CFG builder matches a
                  // catch handler against it, so a THROW that does not say
                  // what it threw cannot say which handler the exception
                  // reaches -- every handler would have to be considered
                  // reachable from every throw.
                  .ctorType(thrownType(thrown))
                  .line(line)
                  .build());
        } else {
          LOG.debug("Unhandled Jimple stmt in {}: {}", signature, stmt.getClass().getSimpleName());
        }
      } catch (RuntimeException ex) {
        LOG.warn(
            "Failed to convert stmt in {}: {} ({})",
            signature,
            ex.getMessage(),
            stmt.getClass().getSimpleName());
      }
    }
    // Close the last catch range (end = insns.size() - 1)
    // and build the TryRegion list. SootUp's CFG gives us
    // handler blocks but no JTryStmt with explicit try-block
    // ranges; we approximate each try range as the
    // [min, max] of the predecessor-statement indices of
    // the catch handler block. Multiple catch handlers from
    // the same try block share the same predecessor set and
    // are grouped into one TryRegion.
    if (!catchRanges.isEmpty()) {
      catchRanges.get(catchRanges.size() - 1)[1] = insns.size() - 1;
    }
    List<TacFunction.TryRegion> tryRegions =
        buildSootUpTryRegions(
            body, catchEntries, catchLabelByHandler, catchRanges, stmtFirstInsnIdx);
    return new TacFunction(
        methodName,
        signature,
        returnType,
        params,
        locals,
        insns,
        List.of(),
        List.of(),
        java.util.Map.of(),
        java.util.Map.of(),
        // The DECLARING CLASS. The owner-aware index of the call graph is keyed by
        // "owner.method/arity", and the owner comes from this field -- a function
        // without one is not in that index at all, so a call to it is resolved by
        // bare name across the WHOLE program, which guesses between same-named
        // methods of different classes.
        //
        // The fully qualified name, because this is what the bytecode lane's own
        // `this` carries: the receiver of a call on `this` is typed with the
        // declaring class's FQN, and a rule that compares the receiver's type with
        // the declaring class has to see the same spelling on both sides. The
        // owner-aware index compares owners by their LAST segment, so the FQN
        // matches a source-lane declaration that records the short name.
        className,
        SourceOrigin.LIBRARY,
        tryRegions,
        // The bytecode path does not know what language the class was written in. It says
        // UNKNOWN rather than JAVA on purpose: a Java-specific rule must not fire on a
        // Kotlin library that happens to expose the same symbol.
        io.github.maijunsec.plumb.tac.ir.SourceLanguage.UNKNOWN,
        // Bytecode has lost what the source said: parameter-level annotations, lambda
        // bodies (they live in an invokedynamic bootstrap), and Kotlin's nullability.
        // A checker consults this before trusting a precision-dependent fact.
        io.github.maijunsec.plumb.tac.ir.IrPrecision.BYTECODE,
        isCompilerGenerated(methodName),
        // The bytecode path has no annotation VALUES either. The class file format keeps
        // annotations as RuntimeVisibleAnnotations, but Jimple does not surface their values,
        // and inventing them would be worse than admitting they are absent.
        java.util.Map.of());
  }

  /**
   * Whether a method was generated by the compiler rather than written by a person.
   *
   * <p>The bytecode path has to guess this from the shape of the name, because the class file
   * format records no such flag. The tell-tale names are:
   *
   * <ul>
   *   <li>{@code lambda$...} -- a Kotlin or Java lambda body;
   *   <li>{@code access$...} -- a synthetic accessor the compiler added to reach a private member
   *       from a nested or anonymous class;
   *   <li>{@code ...$default} -- a Kotlin default-argument bridge;
   *   <li>{@code componentN} -- a Kotlin {@code data class} accessor;
   *   <li>{@code copy$default} -- a Kotlin {@code data class} copy bridge;
   *   <li>{@code values} / {@code valueOf} -- a Kotlin enum's bridge methods;
   *   <li>{@code this$0}, {@code this$1} -- a nested class's outer reference.
   * </ul>
   *
   * <p><b>This is a heuristic, and it is used only to SUPPRESS findings.</b> The source path knows
   * the answer exactly; this path can only recognise the common shapes. A method the heuristic
   * misjudges would either be reported as unused (a false positive) or not reported (a false
   * negative), so the heuristic errs toward "not synthetic" -- a name it does not recognise is left
   * alone.
   */
  private static boolean isCompilerGenerated(String methodName) {
    if (methodName == null) return false;
    String n = methodName;
    if (n.startsWith("lambda$")) return true;
    if (n.startsWith("access$")) return true;
    if (n.startsWith("this$")) return true;
    if (n.endsWith("$default")) return true;
    if (n.equals("values") || n.equals("valueOf")) return true;
    // A Kotlin data class accessor: component1, component2, ...
    if (n.startsWith("component") && n.length() > "component".length()) {
      for (int i = "component".length(); i < n.length(); i++) {
        if (!Character.isDigit(n.charAt(i))) return false;
      }
      return true;
    }
    return false;
  }

  /**
   * Build a list of {@link TacFunction.TryRegion} for a SootUp-converted function. SootUp's CFG
   * gives us catch-handler entry blocks and the set of stmts whose exceptional successors include
   * them (the throw points) -- the union of those predecessor stmts is the approximated try block
   * for the corresponding catch. We group catch handlers by overlap of their predecessor stmt sets
   * so the AST-translator-style "one region per try statement" model holds.
   */
  private List<TacFunction.TryRegion> buildSootUpTryRegions(
      sootup.core.model.Body body,
      java.util.Map<Stmt, sootup.core.types.ClassType> catchEntries,
      java.util.Map<Stmt, String> catchLabelByHandler,
      List<int[]> catchRanges,
      java.util.Map<Stmt, Integer> stmtFirstInsnIdx) {
    if (catchEntries.isEmpty()) {
      return List.of();
    }
    sootup.core.graph.ControlFlowGraph cfg;
    try {
      cfg = body.getControlFlowGraph();
    } catch (RuntimeException ex) {
      return List.of();
    }
    if (cfg == null) return List.of();
    // Build stmt -> block (or use a body index map for
    // predecessor walking). SootUp's API: iterate over
    // all stmts in the body and find which of them have
    // exceptionalSuccessors pointing to a given handler
    // block. We can do this by walking all stmts once.
    // For each catch handler entry, compute its set of
    // predecessor stmts (= the throw points in the try
    // block that flow to this handler). Group handlers
    // whose predecessor sets overlap.
    java.util.Map<Stmt, java.util.Set<Stmt>> handlerPredecessors = new java.util.HashMap<>();
    for (Stmt handler : catchEntries.keySet()) {
      java.util.Set<Stmt> preds = new java.util.HashSet<>();
      try {
        for (Stmt s : body.getStmts()) {
          var excSuccs = cfg.exceptionalSuccessors(s);
          if (excSuccs == null) continue;
          for (Object hb : excSuccs.values()) {
            if (hb == null) continue;
            if (handler.equals(hb)) {
              preds.add(s);
              break;
            }
          }
        }
      } catch (RuntimeException ex) {
        // skip
      }
      handlerPredecessors.put(handler, preds);
    }
    // Group handlers by overlap. Simplest approach: each
    // handler gets its own region; the CFG builder
    // unions exception-successor sets so duplicate
    // handler edges are deduped. The AST-translator path
    // emits one region per source try statement, so for
    // SootUp the parity is "one region per catch handler
    // entry", with the try range being the predecessor
    // span. This is precise enough for the dataflow
    // engine to walk exception paths.
    List<TacFunction.TryRegion> regions = new java.util.ArrayList<>();
    for (int[] range : catchRanges) {
      int start = range[0];
      int end = range[1];
      int idx = range[2];
      if (start < 0 || end < start) continue;
      // Find the corresponding handler stmt.
      // catchRanges[i][2] is the original index; map
      // back via ordering. Easiest: take the i-th
      // catchLabelByHandler key.
      Stmt handler = null;
      int seen = 0;
      for (Stmt h : catchLabelByHandler.keySet()) {
        if (seen == idx) {
          handler = h;
          break;
        }
        seen++;
      }
      if (handler == null) continue;
      String label = catchLabelByHandler.get(handler);
      // Compute try range from predecessors.
      java.util.Set<Stmt> preds = handlerPredecessors.getOrDefault(handler, java.util.Set.of());
      int tryStart = start;
      int tryEnd = end;
      if (!preds.isEmpty()) {
        int minPredIdx = Integer.MAX_VALUE;
        int maxPredIdx = Integer.MIN_VALUE;
        for (Stmt p : preds) {
          Integer pi = stmtFirstInsnIdx.get(p);
          if (pi == null) continue;
          if (pi < minPredIdx) minPredIdx = pi;
          if (pi > maxPredIdx) maxPredIdx = pi;
        }
        if (minPredIdx != Integer.MAX_VALUE) tryStart = minPredIdx;
        if (maxPredIdx != Integer.MIN_VALUE) tryEnd = maxPredIdx;
      }
      if (tryStart < 0 || tryEnd < tryStart) continue;
      regions.add(
          new TacFunction.TryRegion(tryStart, tryEnd, start, end, List.of(label), null, -1, -1));
    }
    return regions;
  }

  // ---- Per-statement converters -----------------------------------

  /**
   * The type of a thrown value, or {@code null} when the bytecode does not name one.
   *
   * <p>Jimple's throw statement names a local, and the local carries its declared type -- which is
   * the type the catch handlers are matched against. A constant being thrown names no type at all,
   * and neither does a local whose type the class file does not spell out.
   */
  private static TacType thrownType(TacOperand thrown) {
    if (thrown instanceof TacOperand.TacVar var && var.type().kind() == TacType.Kind.CLASS) {
      return var.type();
    }
    return null;
  }

  private TacInstruction convertIdentity(JIdentityStmt is, int line, boolean hasThisLocal) {
    Local lhs = (Local) is.getLeftOp();
    Object rhs = is.getRightOp();
    TacOperand dest = op.toVar(lhs);
    TacOperand src;
    if (rhs instanceof JThisRef) {
      // `this` is the receiver; a MOVE for `this` is a no-op in
      // practice (the local is just a name for the receiver).
      // Emit a MOVE from a synthetic `this` to keep the IR
      // shape uniform — the existing AST translator does the
      // same for instance methods.
      src = new TacOperand.TacVar("this", op.tacTypeOf(lhs.getType()), false);
    } else if (rhs instanceof JParameterRef pr) {
      // @parameter N — synthesize the project parameter name
      // that the @parameter-indexed locals are matched against.
      int projectIdx = hasThisLocal ? pr.getIndex() - 1 : pr.getIndex();
      src = new TacOperand.TacVar("@parameter" + projectIdx, op.tacTypeOf(lhs.getType()), false);
    } else if (rhs instanceof JCaughtExceptionRef) {
      // `catch (Throwable t)` synthetic init — the body's
      // exception local is the dest; no source needed beyond
      // a "fresh" sentinel. Emit MOVE from a fresh var.
      src = new TacOperand.TacVar("$caught", TacType.ofClass("java.lang.Throwable"), true);
    } else {
      src = new TacOperand.TacVar("<identity>", TacType.UNKNOWN, true);
    }
    return TacInstruction.builder(TacInstruction.Kind.MOVE).dest(dest).lhs1(src).line(line).build();
  }

  /**
   * The constructor arguments that belong to each allocation, keyed by the statement that
   * allocates.
   *
   * <p>Jimple has no constructor call. {@code new X(a, b)} is an allocation plus a separate
   * special-invoke that runs the constructor, and the arguments ride on that invoke -- the
   * allocation itself carries none. The TAC models a construction the way the source front ends do:
   * ONE NEW holding the constructor's arguments. That is the shape the dataflow engine reads,
   * because it propagates taint from a constructor's arguments into the object the NEW builds.
   * Without the arguments on the NEW, a value that arrived over the wire and was handed to a
   * constructor stopped there: the object it built was clean, and every later use of that object
   * looked clean too.
   *
   * <p>So the arguments are moved back onto the allocation. The allocation and the invoke are two
   * statements, and the invoke usually names a COPY of the allocated local -- javac emits {@code
   * new; dup; invokespecial} -- so the receiver is followed back through the copies to the local
   * the allocation wrote.
   *
   * @param body the body to scan
   * @return the constructor arguments, keyed by the allocating statement
   */
  private static Map<Stmt, List<Immediate>> constructorArgsByAllocation(Body body) {
    Map<Stmt, List<Immediate>> out = new HashMap<>();
    // A local holding a COPY of another local: `r1 := r0` and `r1 := (X) r0`.
    Map<Local, Local> copyOf = new HashMap<>();
    // The statement that allocated a local.
    Map<Local, Stmt> allocationOf = new HashMap<>();
    for (Stmt stmt : body.getStmts()) {
      if (stmt instanceof JIdentityStmt is) {
        Object right = is.getRightOp();
        if (right instanceof Local src) {
          copyOf.put(is.getLeftOp(), src);
        }
      } else if (stmt instanceof JAssignStmt as) {
        Object right = as.getRightOp();
        if (right instanceof JNewExpr && as.getLeftOp() instanceof Local allocated) {
          allocationOf.put(allocated, as);
        } else if (right instanceof JCastExpr ce
            && ce.getOp() instanceof Local src
            && as.getLeftOp() instanceof Local target) {
          copyOf.put(target, src);
        }
      }
    }
    for (Stmt stmt : body.getStmts()) {
      if (!(stmt instanceof JInvokeStmt inv)) {
        continue;
      }
      sootup.core.jimple.common.expr.AbstractInvokeExpr expr = inv.getInvokeExpr().orElse(null);
      if (!(expr instanceof sootup.core.jimple.common.expr.JSpecialInvokeExpr special)) {
        continue;
      }
      if (!"<init>".equals(special.getMethodSignature().getName())) {
        continue;
      }
      Local root = resolveCopyRoot(copyOf, special.getBase());
      if (root == null) {
        continue;
      }
      Stmt allocation = allocationOf.get(root);
      if (allocation == null) {
        continue;
      }
      out.putIfAbsent(allocation, new ArrayList<>(special.getArgs()));
    }
    return out;
  }

  /**
   * Follows the copy chain from {@code base} to the local that holds the allocation.
   *
   * <p>The chain is built from whatever the body contains, and nothing in Jimple forbids a cycle in
   * it: {@code r1 = (T) r2; r2 = (T) r1} puts both locals in {@code copyOf}, and a base that lands
   * on either of them then walks forever. The scanner reads class files it did not compile, so
   * "javac would not emit that" is not a bound.
   *
   * <p>A local already walked means the chain is cyclic. There is no root to find in that case, so
   * the answer is {@code null} and the caller records no constructor arguments for that allocation
   * -- an allocation whose arguments cannot be resolved is analysed without them, which is what
   * happens for every allocation whose base is not a copy at all.
   *
   * @param copyOf the copy relation, {@code target -> source}
   * @param base the local the {@code <init>} was invoked on
   * @return the root of the chain, or {@code null} when {@code base} is null or the chain is cyclic
   */
  static Local resolveCopyRoot(Map<Local, Local> copyOf, Local base) {
    Local root = base;
    Set<Local> walked = new HashSet<>();
    while (root != null && copyOf.containsKey(root)) {
      if (!walked.add(root)) {
        return null;
      }
      root = copyOf.get(root);
    }
    return root;
  }

  private List<TacInstruction> convertAssign(
      JAssignStmt as, int line, Map<Stmt, List<Immediate>> constructorArgsByAllocation) {
    List<TacInstruction> out = new ArrayList<>();
    Object lhs = as.getLeftOp();
    Object rhs = as.getRightOp();

    if (!(lhs instanceof Local lhsLocal)) {
      // Field/array ref on the LHS (x.f = ... or x[k] = ...).
      // `as` should have been matched by the typed accessors
      // getFieldRef()/getArrayRef() — fall through to those
      // branches for completeness.
      if (lhs instanceof JInstanceFieldRef ifr) {
        out.add(
            TacInstruction.builder(TacInstruction.Kind.FIELDSTORE)
                .lhs1(op.fieldBase(ifr))
                .fieldName(op.fieldName(ifr))
                .dest(op.toOperand(rhs))
                .line(line)
                .build());
        return out;
      }
      if (lhs instanceof JStaticFieldRef sfr) {
        // Static field as the LHS — there's no per-call
        // receiver; emit a FIELDSTORE with a sentinel
        // "static" base so downstream checks can match
        // <static>.<fieldName>.
        out.add(
            TacInstruction.builder(TacInstruction.Kind.FIELDSTORE)
                .lhs1(new TacOperand.TacVar("<static>", TacType.UNKNOWN, true))
                .fieldName(sfr.getFieldSignature().getName())
                .dest(op.toOperand(rhs))
                .line(line)
                .build());
        return out;
      }
      if (lhs instanceof JArrayRef ar) {
        out.add(
            TacInstruction.builder(TacInstruction.Kind.ARRAYSTORE)
                .lhs1(op.arrayBase(ar))
                .lhs2(op.arrayIndex(ar))
                .dest(op.toOperand(rhs))
                .line(line)
                .build());
        return out;
      }
      LOG.debug("Unhandled assign LHS: {}", lhs.getClass().getSimpleName());
      return out;
    }
    TacOperand dest = op.toVar(lhsLocal);

    // RHS dispatch.
    if (rhs instanceof sootup.core.jimple.common.constant.Constant
        || rhs instanceof sootup.core.jimple.common.Local) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.MOVE)
              .dest(dest)
              .lhs1(op.toOperand(rhs))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JInstanceFieldRef ifr) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
              .dest(dest)
              .lhs1(op.fieldBase(ifr))
              .fieldName(op.fieldName(ifr))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JStaticFieldRef sfr) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
              .dest(dest)
              .lhs1(new TacOperand.TacVar("<static>", TacType.UNKNOWN, true))
              .fieldName(sfr.getFieldSignature().getName())
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JArrayRef ar) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.ARRAYLOAD)
              .dest(dest)
              .lhs1(op.arrayBase(ar))
              .lhs2(op.arrayIndex(ar))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof sootup.core.jimple.common.expr.AbstractBinopExpr bo) {
      BinaryOperator tbop = JimpleOperandConverter.binaryOpOf(bo);
      if (tbop == null) {
        LOG.debug("Unknown binop on RHS: {}", bo.getClass().getSimpleName());
        return out;
      }
      out.add(
          TacInstruction.builder(TacInstruction.Kind.BINOP)
              .dest(dest)
              .binop(tbop)
              .lhs1(op.toOperand(bo.getOp1()))
              .lhs2(op.toOperand(bo.getOp2()))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JNegExpr ne) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.UNARYOP)
              .dest(dest)
              .unop(UnaryOperator.NEG)
              .lhs1(op.toOperand(ne.getOp()))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JLengthExpr le) {
      // Jimple's array-length is a dedicated expr; in our TAC
      // we model it as a CALL to "Array.length/0" so existing
      // catalog-based length checks (if any) work.
      out.add(
          TacInstruction.builder(TacInstruction.Kind.CALL)
              .dest(dest)
              .calleeSig("java.lang.reflect.Array#length/0")
              .args(java.util.List.of(op.toOperand(le.getOp())))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JCastExpr ce) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.UNARYOP)
              .dest(dest)
              .unop(UnaryOperator.CAST)
              .castType(op.tacTypeOf(ce.getType()))
              .lhs1(op.toOperand(ce.getOp()))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JInstanceOfExpr ioe) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.INSTANCEOF)
              .dest(dest)
              .lhs1(op.toOperand(ioe.getOp()))
              .ctorType(op.instanceofTypeOf(ioe))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JNewExpr ne) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.NEW)
              .dest(dest)
              .ctorType(op.newTypeOf(ne))
              .args(op.newArgs(ne, constructorArgsByAllocation.get(as)))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof JNewArrayExpr na) {
      out.add(
          TacInstruction.builder(TacInstruction.Kind.NEWARRAY)
              .dest(dest)
              .ctorType(op.newArrayComponentOf(na))
              .lhs1(op.newArraySizeOf(na))
              .line(line)
              .build());
      return out;
    }
    if (rhs instanceof sootup.core.jimple.common.expr.AbstractInvokeExpr inv) {
      out.add(convertInvoke(inv, dest, line));
      return out;
    }
    // JNewMultiArrayExpr — a multi-dim new (e.g. new int[3][4]).
    // We don't have a multi-dim TAC op; flatten into a
    // NEWARRAY of array of array … per dimension so consumers
    // can still see the dimensions.
    if (rhs instanceof sootup.core.jimple.common.expr.JNewMultiArrayExpr mna) {
      // Synthesize a TacType of array depth = sizes.size().
      int depth = mna.getSizes().size();
      TacType comp = op.tacTypeOf(mna.getBaseType());
      for (int i = 1; i < depth; i++) {
        comp = TacType.arrayOf(comp);
      }
      out.add(
          TacInstruction.builder(TacInstruction.Kind.NEWARRAY)
              .dest(dest)
              .ctorType(comp)
              .lhs1(op.toOperand(mna.getSizes().get(0)))
              .line(line)
              .build());
      return out;
    }
    LOG.debug("Unhandled assign RHS: {} (line {})", rhs.getClass().getSimpleName(), line);
    return out;
  }

  private TacInstruction convertInvoke(
      sootup.core.jimple.common.expr.AbstractInvokeExpr inv, TacOperand dest, int line) {
    String sig;
    if (inv instanceof sootup.core.jimple.common.expr.JSpecialInvokeExpr) {
      sig =
          JimpleOperandConverter.calleeSigOf(
              (sootup.core.jimple.common.expr.JSpecialInvokeExpr) inv);
    } else if (inv instanceof sootup.core.jimple.common.expr.JVirtualInvokeExpr) {
      sig =
          JimpleOperandConverter.calleeSigOf(
              (sootup.core.jimple.common.expr.JVirtualInvokeExpr) inv);
    } else if (inv instanceof sootup.core.jimple.common.expr.JStaticInvokeExpr) {
      sig =
          JimpleOperandConverter.calleeSigOf(
              (sootup.core.jimple.common.expr.JStaticInvokeExpr) inv);
    } else if (inv instanceof sootup.core.jimple.common.expr.JDynamicInvokeExpr) {
      // invokedynamic (lambda metafactory etc.) — emit with a
      // synthesized signature and the bootstrap args as
      // normal call args. The check engine doesn't need
      // precise invokedynamic resolution for the smoke
      // test.
      sig =
          "<invokedynamic>."
              + inv.getMethodSignature().getName()
              + "/"
              + inv.getMethodSignature().getParameterTypes().size();
    } else {
      sig = JimpleOperandConverter.calleeSigOf(inv);
    }
    // The callee's parameter types travel with the call. The callee signature says which method by
    // name and by number of parameters, and that does not say which of the overloads was called.
    List<String> calleeParamTypes =
        inv instanceof sootup.core.jimple.common.expr.JDynamicInvokeExpr
            // invokedynamic names a bootstrap method, not a method with a declared parameter list.
            ? List.of()
            : JimpleOperandConverter.calleeParamTypesOf(inv);
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .dest(dest)
        .calleeSig(sig)
        .calleeParamTypes(calleeParamTypes)
        .args(op.callArgs(inv))
        .line(line)
        .build();
  }

  private List<TacInstruction> convertIf(
      JIfStmt ifs, int line, Body body, BlockLabels blockLabels) {
    // SootUp 3.0.0 doesn't store the target on JIfStmt directly; the block-label pass
    // resolved it through the body's CFG.
    Stmt target = blockLabels.jumpTargetOf.get(ifs);
    Stmt fallThrough = blockLabels.fallThroughOf.get(ifs);
    String jumpLabel = target == null ? null : blockLabels.labelByStmt.get(target);
    String fallThroughLabel = fallThrough == null ? null : blockLabels.labelByStmt.get(fallThrough);
    List<TacInstruction> out = new ArrayList<>();

    // The condition of a Jimple branch is the comparison the JUMP tests: the jump is taken when
    // that comparison HOLDS, so it holds on the jump target's path and it does NOT hold on the
    // fall-through.
    //
    // The engine walks a function's instructions in order, and after a branch it continues into
    // the fall-through. So the guards it keeps active from that branch on have to describe the
    // fall-through's path. The comparison is therefore emitted FLIPPED, and the fall-through is
    // the true edge: the pair reads "the flipped comparison holds -> the fall-through", which
    // is true on both paths whichever layout the compiler chose.
    //
    // The flip is not the same thing as "the bytecode carries the negation of the source's
    // comparison". javac usually inverts it -- `if (x > 0) A else B` becomes `if (x <= 0) goto B;
    // A` -- but for `x > 0 || y > 0` it keeps the comparison and jumps to the THEN path. The
    // rule above holds in both cases; "the true edge is the then path" holds only in the
    // first.
    //
    // Without the comparison the branch was simply DROPPED: `toOperand` has no shape for it, so
    // every branch in bytecode code carried the sentinel "<unhandled:JLtExpr>" as its condition
    // -- and the two labels were the other way round. A branch with no comparison produces no
    // guard at all, so the engine had no path conditions in bytecode mode.
    AbstractConditionExpr ce = ifs.getCondition();
    BinaryOperator source =
        JimpleOperandConverter.negateComparison(JimpleOperandConverter.binaryOpOf(ce));
    TacOperand condition;
    if (source != null) {
      // A Jimple branch tests the comparison INLINE -- there is no local holding it -- so the
      // comparison is given somewhere to live: a boolean temporary, the same shape the source
      // lane produces for `if (x > 0)`.
      TacOperand.TacVar result =
          new TacOperand.TacVar("$cmp" + (comparisonCounter++), TacType.BOOLEAN, true);
      out.add(
          TacInstruction.builder(TacInstruction.Kind.BINOP)
              .dest(result)
              .binop(source)
              .lhs1(op.toOperand(ce.getOp1()))
              .lhs2(op.toOperand(ce.getOp2()))
              .line(line)
              .build());
      condition = result;
    } else {
      // A condition the project has no operator for keeps Jimple's own polarity: the jump is
      // taken when the boolean local is true, so the jump target is the true path.
      condition = op.toOperand(ce);
      out.add(
          TacInstruction.builder(TacInstruction.Kind.BRANCH)
              .lhs1(condition)
              .trueLabel(jumpLabel)
              .falseLabel(fallThroughLabel)
              .line(line)
              .build());
      return out;
    }
    out.add(
        TacInstruction.builder(TacInstruction.Kind.BRANCH)
            .lhs1(condition)
            .trueLabel(fallThroughLabel)
            .falseLabel(jumpLabel)
            .line(line)
            .build());
    return out;
  }

  private TacInstruction convertGoto(JGotoStmt gs, int line, BlockLabels blockLabels) {
    Stmt target = blockLabels.jumpTargetOf.get(gs);
    String targetLabel = target == null ? null : blockLabels.labelByStmt.get(target);
    return TacInstruction.builder(TacInstruction.Kind.JUMP).label(targetLabel).line(line).build();
  }

  private TacInstruction convertInvokeStmt(JInvokeStmt inv, int line) {
    // JInvokeStmt.getInvokeExpr() returns Optional<AbstractInvokeExpr>.
    return inv.getInvokeExpr()
        .map(expr -> convertInvoke(expr, null, line))
        .orElseGet(() -> TacInstruction.builder(TacInstruction.Kind.NOP).line(line).build());
  }

  /**
   * The label names of the basic blocks of a body, and the two successors of every branch.
   *
   * <p>A block's label is what a branch's target resolves to: the CFG builder finds the LABEL
   * instruction that carries the name and takes the block it starts.
   */
  private static final class BlockLabels {
    /** The label that names the block a statement starts, or null when it starts none. */
    final java.util.Map<Stmt, String> labelByStmt;

    /** The statement a branch jumps to. */
    final java.util.Map<Stmt, Stmt> jumpTargetOf;

    /** The statement a branch falls through to. */
    final java.util.Map<Stmt, Stmt> fallThroughOf;

    BlockLabels(
        java.util.Map<Stmt, String> labelByStmt,
        java.util.Map<Stmt, Stmt> jumpTargetOf,
        java.util.Map<Stmt, Stmt> fallThroughOf) {
      this.labelByStmt = labelByStmt;
      this.jumpTargetOf = jumpTargetOf;
      this.fallThroughOf = fallThroughOf;
    }
  }

  /**
   * Work out the basic blocks of a body, the label that names each one, and the two successors of
   * every branch.
   *
   * <p>A block starts at the entry, at a branch's jump target, and at a branch's fall-through. Each
   * of them gets a label, and the branch instructions use those labels.
   *
   * <p>The names come from the statement's index in the body, so the same body produces the same
   * names on every run. (They used to come from the statement's identity hash code, which is
   * different on every run.)
   */
  private BlockLabels computeBlockLabels(
      Body body, java.util.Map<Stmt, sootup.core.types.ClassType> catchEntries) {
    java.util.Map<Stmt, String> labelByStmt = new java.util.IdentityHashMap<>();
    java.util.Map<Stmt, Stmt> jumpTargetOf = new java.util.IdentityHashMap<>();
    java.util.Map<Stmt, Stmt> fallThroughOf = new java.util.IdentityHashMap<>();
    List<Stmt> stmts = body.getStmts();
    if (stmts.isEmpty()) {
      return new BlockLabels(labelByStmt, jumpTargetOf, fallThroughOf);
    }
    java.util.Map<Stmt, Integer> indexOf = new java.util.IdentityHashMap<>();
    for (int i = 0; i < stmts.size(); i++) {
      indexOf.put(stmts.get(i), i);
    }
    sootup.core.graph.ControlFlowGraph<?> cfg = null;
    try {
      cfg = body.getControlFlowGraph();
    } catch (RuntimeException ex) {
      // A body without a usable CFG still has a statement order, and the fall-through of a
      // branch is the statement after it.
      cfg = null;
    }
    java.util.Set<Stmt> starts =
        java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    starts.add(stmts.get(0));
    for (Stmt stmt : stmts) {
      if (!(stmt instanceof sootup.core.jimple.common.stmt.BranchingStmt branch)) continue;
      List<Stmt> targets = body.getBranchTargetsOf(branch);
      if (!targets.isEmpty()) {
        jumpTargetOf.put(branch, targets.get(0));
        starts.add(targets.get(0));
      }
      // An unconditional jump has no fall-through.
      if (branch instanceof sootup.core.jimple.common.stmt.JGotoStmt) continue;
      Stmt fallThrough = null;
      if (cfg != null) {
        try {
          for (Stmt succ : cfg.successors(stmt)) {
            boolean isTarget = false;
            for (Stmt t : targets) {
              if (t == succ) {
                isTarget = true;
                break;
              }
            }
            if (!isTarget) {
              fallThrough = succ;
              break;
            }
          }
        } catch (RuntimeException ex) {
          fallThrough = null;
        }
      }
      if (fallThrough == null) {
        Integer idx = indexOf.get(stmt);
        if (idx != null && idx + 1 < stmts.size()) {
          fallThrough = stmts.get(idx + 1);
        }
      }
      if (fallThrough != null) {
        fallThroughOf.put(branch, fallThrough);
        starts.add(fallThrough);
      }
    }
    for (Stmt start : starts) {
      Integer idx = indexOf.get(start);
      String name = idx != null ? "block_" + idx : "block_" + labelByStmt.size();
      if (catchEntries.containsKey(start)) {
        // A catch handler's block is entered through its catch label, and only the FIRST
        // label of a block can name it -- so the catch label IS the block's label. The name
        // is built exactly the way the per-statement loop builds it, or the two would
        // disagree and the branch's target would point at a label nobody emits.
        sootup.core.types.ClassType exc = catchEntries.get(start);
        String excName = exc == null ? "java.lang.Throwable" : op.tacTypeOf(exc).toString();
        name = "L_CATCH_" + shortName(excName);
      }
      labelByStmt.put(start, name);
    }
    return new BlockLabels(labelByStmt, jumpTargetOf, fallThroughOf);
  }

  private static int lineOf(Stmt stmt) {
    try {
      StmtPositionInfo pi = stmt.getPositionInfo();
      if (pi == null) return -1;
      Position p = pi.getStmtPosition();
      if (p == null) return -1;
      int line = p.getFirstLine();
      return Math.max(line, -1);
    } catch (RuntimeException ex) {
      return -1;
    }
  }

  // Short class-name helper used to build stable
  // CATCH_HANDLER labels (e.g. {@code L_CATCH_IOException}
  // instead of {@code L_CATCH_java_io_IOException}).
  private static String shortName(String fqn) {
    if (fqn == null || fqn.isEmpty()) return "Exception";
    int lt = fqn.indexOf('<');
    if (lt >= 0) fqn = fqn.substring(0, lt);
    int dot = fqn.lastIndexOf('.');
    return dot >= 0 ? fqn.substring(dot + 1) : fqn;
  }
}
