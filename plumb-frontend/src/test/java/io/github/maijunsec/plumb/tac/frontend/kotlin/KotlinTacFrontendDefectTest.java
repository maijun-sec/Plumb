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
package io.github.maijunsec.plumb.tac.frontend.kotlin;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Four gaps in the Kotlin frontend's lowering, each of which lost code or a value.
 *
 * <p><b>Why the assertions are about SHAPES.</b> The frontend's contract is the TAC it produces:
 * what is in the instruction stream, and which variable each operand names. A value that reaches a
 * sink is a property of the engine, not of the front end, so these tests pin the shape the engine
 * needs -- the branch that leaves an arm, the call that binds a parameter, the size an array
 * allocation carries -- and leave the verdict on the finding to the engine.
 *
 * <p>Each test names the gap it pins, so a failure says which of the four broke.
 */
class KotlinTacFrontendDefectTest {

  /** The shared session. */
  private static KotlinTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new KotlinTestSupport();
  }

  @AfterAll
  static void tearDown() {
    // The session is a JVM-wide singleton and is released by a shutdown hook, so the
    // test classes must not release it themselves.
    if (support != null) {
      support.cleanUp();
    }
  }

  // ------------------------------------------------------------------
  // A `return` where an EXPRESSION is expected
  // ------------------------------------------------------------------

  /**
   * A {@code return} in expression position is lowered, and the file is analysed.
   *
   * <p><b>Why this test exists.</b> {@code val value = compute() ?: return input} is the most
   * common Kotlin early-return idiom, and the elvis operator's right side is an EXPRESSION position
   * -- the one place a {@code return} can appear without being a statement. The expression lowering
   * had no branch for it, so the {@code return} was reported as a construct it could not lower and
   * produced NO instruction: the early return was not lowered at all, the function's control flow
   * was wrong, and the file was reported as a parse problem.
   *
   * <p>The assertions: the file produces no problem, the function is in the TAC, the early return
   * is a {@code RETURN}, and the elvis's value reaches the local the function returns.
   */
  @Test
  void aReturnInExpressionPositionIsLoweredAndTheFileIsAnalysed() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "fun compute(): String? = null",
                "",
                "fun earlyReturn(input: String?): String {",
                "    val value = compute() ?: return input",
                "    return value",
                "}"));

    assertThat(result.problems())
        .as("the file must be analysed, not reported as a parse problem: %s", result.problems())
        .isEmpty();

    TacFunction fn =
        result.functions().stream()
            .filter(f -> "earlyReturn".equals(f.name()))
            .findFirst()
            .orElseThrow(
                () ->
                    new AssertionError(
                        "earlyReturn is not in the TAC at all: " + result.functions()));

    List<TacInstruction> instructions = fn.instructions();

    // Both returns are lowered: the early one inside the elvis's null arm, and the one the
    // function ends with. Before the fix only the second one was there.
    assertThat(instructions.stream().filter(i -> i.kind == TacInstruction.Kind.RETURN).count())
        .as("the early return must be lowered as a return, not skipped")
        .isGreaterThanOrEqualTo(2L);

    // The elvis's value is moved into the local -- before the fix the elvis produced nothing,
    // so the local was never assigned.
    assertThat(
            instructions.stream()
                .filter(i -> i.kind == TacInstruction.Kind.MOVE)
                .filter(
                    i -> i.dest instanceof TacOperand.TacVar dest && "value".equals(dest.name())))
        .as("the elvis's value must reach the local")
        .isNotEmpty();

    // And the local is what the function returns.
    assertThat(
            instructions.stream()
                .filter(i -> i.kind == TacInstruction.Kind.RETURN)
                .filter(
                    i ->
                        i.lhs1 instanceof TacOperand.TacVar returned
                            && "value".equals(returned.name())))
        .as("the returned value must be the one the elvis produced")
        .isNotEmpty();
  }

  /**
   * A {@code return} in a {@code when} arm is lowered, and nothing is reported as lost.
   *
   * <p>The other place a {@code return} appears: an arm's body. The arm's value is the {@code
   * when}'s value, and a {@code return} has none -- the function leaves through it -- so the arm is
   * lowered as the statement it is.
   */
  @Test
  void aReturnInAWhenArmIsLoweredWithoutAProblem() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "fun branchReturn(flag: Boolean, input: String?): String? {",
                "    when {",
                "        flag -> return input",
                "    }",
                "    return null",
                "}"));

    assertThat(result.problems())
        .as("a return in a when arm is lowerable: %s", result.problems())
        .isEmpty();

    TacFunction fn = functionNamed(result, "branchReturn");
    assertThat(
            fn.instructions().stream().filter(i -> i.kind == TacInstruction.Kind.RETURN).toList())
        .as("the arm's return must be lowered")
        .isNotEmpty();
  }

  // ------------------------------------------------------------------
  // A callback's own parameters, bound where the callback is called
  // ------------------------------------------------------------------
  /**
   * A SAM-converted lambda's own parameter is bound where the lambda is called.
   *
   * <p><b>Why this test exists.</b> {@code action.accept(cmd)} is the call that gives the lambda's
   * {@code value} parameter the value {@code cmd}. The front end lifts the lambda's body into a
   * function of its own, and the engine binds that function's parameters from the call sites -- so
   * a call that does not bind them leaves the parameter empty. The only call site the front end
   * used to emit was the one at the point the lambda is CREATED, and that one passes nothing. The
   * body therefore never saw the tainted argument, and a callback passed as a value reported
   * nothing at all.
   *
   * <p>The assertions: the body is a function of its own, its own parameter is a parameter of that
   * function, and the call that invokes the lambda passes the argument to it.
   */
  @Test
  void aSamConvertedLambdaBindsItsOwnParametersWhereItIsCalled() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "import java.util.function.Consumer",
                "",
                "fun runSam(cmd: String) {",
                "    val action = Consumer<String> { value -> use(value) }",
                "    action.accept(cmd)",
                "}"));

    TacFunction caller = functionNamed(result, "runSam");
    TacFunction body = lambdaBody(result, "runSam");

    assertThat(body.params().stream().map(TacOperand.TacVar::name).toList())
        .as("the lambda's own parameter is a parameter of the lifted function")
        .contains("value");

    assertThat(
            body.instructions().stream().filter(i -> i.kind == TacInstruction.Kind.CALL).toList())
        .as("the body keeps its own code: the call inside it has to be in the stream")
        .isNotEmpty();

    List<TacInstruction> callsToLambda =
        caller.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.CALL)
            .filter(i -> i.calleeSig != null && i.calleeSig.startsWith(body.name() + "/"))
            .toList();

    assertThat(callsToLambda).as("the lambda must be called somewhere").isNotEmpty();

    assertThat(
            callsToLambda.stream()
                .filter(i -> i.args != null && i.args.size() >= 2)
                .filter(
                    i ->
                        i.args.get(1) instanceof TacOperand.TacVar argument
                            && "cmd".equals(argument.name())))
        .as("the call that invokes the lambda must pass the argument to the lambda's parameter")
        .isNotEmpty();
  }

  /**
   * A lambda held by a local binds its own parameters when that local is called.
   *
   * <p>The other shape of the same gap: the lambda has a FUNCTION TYPE, so the local itself is the
   * thing that is called -- {@code action(cmd)} rather than {@code action.accept(cmd)}.
   */
  @Test
  void aLocalLambdaBindsItsOwnParametersWhenTheLocalIsCalled() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "fun runLocal(cmd: String) {",
                "    val action = { value: String -> use(value) }",
                "    action(cmd)",
                "}"));

    TacFunction caller = functionNamed(result, "runLocal");
    TacFunction body = lambdaBody(result, "runLocal");

    List<TacInstruction> callsToLambda =
        caller.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.CALL)
            .filter(i -> i.calleeSig != null && i.calleeSig.startsWith(body.name() + "/"))
            .toList();

    assertThat(callsToLambda).as("the lambda must be called somewhere").isNotEmpty();

    assertThat(
            callsToLambda.stream()
                .filter(i -> i.args != null && i.args.size() >= 2)
                .filter(
                    i ->
                        i.args.get(1) instanceof TacOperand.TacVar argument
                            && "cmd".equals(argument.name())))
        .as("the call of the local must pass the argument to the lambda's parameter")
        .isNotEmpty();
  }

  // ------------------------------------------------------------------
  // A value assigned in a branch
  // ------------------------------------------------------------------

  /**
   * The then-arm of an {@code if} leaves the arm, so the else-arm does not overwrite it.
   *
   * <p><b>Why this test exists.</b> The TAC's CFG builder gives a block that does not end in a
   * jump, a branch, a return or a throw a fall-through successor: the NEXT block. The {@code if}
   * lowering emitted no jump at the end of the then-arm, so the then-arm fell THROUGH into the
   * else-arm: the else-arm's writes ran after the then-arm's on the path that took the then-arm.
   *
   * <p>The value the branch assigned was therefore overwritten before anybody read it:
   *
   * <pre>
   *   val cmd: String
   *   if (flag) { cmd = tainted } else { cmd = "ls" }
   *   use(cmd)
   * </pre>
   *
   * reported nothing, because "ls" had overwritten the taint on the way to the use. The Java front
   * end emits the same jump for the same reason.
   *
   * <p>The assertions: the then-arm ends with a jump, the jump goes to the join -- which is after
   * the else-arm -- the tainted value is assigned to the local inside the branch, and the use reads
   * that local.
   */
  @Test
  void aValueAssignedInABranchReachesTheUseAfterTheBranch() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "fun branch(flag: Boolean, tainted: String) {",
                "    val cmd: String",
                "    if (flag) {",
                "        cmd = tainted",
                "    } else {",
                "        cmd = \"ls\"",
                "    }",
                "    use(cmd)",
                "}"));

    TacFunction fn = functionNamed(result, "branch");
    List<TacInstruction> instructions = fn.instructions();

    TacInstruction branch =
        instructions.stream()
            .filter(i -> i.kind == TacInstruction.Kind.BRANCH)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the if was not lowered: " + instructions));

    int elseAt = indexOfLabel(instructions, branch.falseLabel);
    assertThat(elseAt).as("the else-arm must have a label of its own").isGreaterThan(0);

    TacInstruction lastOfThenArm = instructions.get(elseAt - 1);
    assertThat(lastOfThenArm.kind)
        .as("the then-arm must leave the arm: without a jump it falls into the else-arm")
        .isEqualTo(TacInstruction.Kind.JUMP);

    int joinAt = indexOfLabel(instructions, lastOfThenArm.label);
    assertThat(joinAt)
        .as("the jump must go to the join, which is after the else-arm")
        .isGreaterThan(elseAt);

    // The tainted value is assigned to the local inside the branch.
    assertThat(
            instructions.stream()
                .filter(i -> i.kind == TacInstruction.Kind.MOVE)
                .filter(i -> i.dest instanceof TacOperand.TacVar dest && "cmd".equals(dest.name()))
                .filter(
                    i ->
                        i.lhs1 instanceof TacOperand.TacVar source
                            && "tainted".equals(source.name())))
        .as("the tainted value must be assigned to the local inside the branch")
        .isNotEmpty();

    // And the use reads that local.
    TacInstruction use =
        instructions.stream()
            .filter(i -> i.kind == TacInstruction.Kind.CALL)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the use was not lowered: " + instructions));
    assertThat(use.args)
        .as("the use must read the local the branch assigned")
        .anyMatch(argument -> argument instanceof TacOperand.TacVar v && "cmd".equals(v.name()));
  }

  // ------------------------------------------------------------------
  // The length of an array literal
  // ------------------------------------------------------------------

  /**
   * An array literal carries its length.
   *
   * <p><b>Why this test exists.</b> An array allocation in the TAC is a {@code NEWARRAY} whose
   * {@code lhs1} holds the SIZE, and the size IS the array's length. Every other front end writes
   * the element count there -- Java's {@code new int[3]}, the Python and TypeScript side cars'
   * array literals -- and the out-of-bounds rule asks the array how long it is.
   *
   * <p>Lowered as an ordinary call, {@code intArrayOf(1, 2, 3)} carried no length at all: the rule
   * had nothing to compare the index with, and {@code data[5]} on a three-element array reported
   * nothing.
   *
   * <p>The assertions: the array is allocated, the allocation carries the element count, every
   * element is stored into it, and the index is the constant the source wrote.
   */
  @Test
  void anArrayLiteralCarriesItsLength() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "fun build() {",
                "    val data = intArrayOf(1, 2, 3)",
                "    val value = data[5]",
                "}"));

    TacFunction fn = functionNamed(result, "build");
    List<TacInstruction> instructions = fn.instructions();

    TacInstruction allocation =
        instructions.stream()
            .filter(i -> i.kind == TacInstruction.Kind.NEWARRAY)
            .findFirst()
            .orElseThrow(
                () -> new AssertionError("the array literal was not allocated: " + instructions));

    assertThat(allocation.lhs1)
        .as("the NEWARRAY's size is the array's length")
        .isInstanceOf(TacOperand.Const.class);
    assertThat(((TacOperand.Const) allocation.lhs1).value())
        .as("the length of a three-element array is three")
        .isEqualTo(3);

    assertThat(instructions.stream().filter(i -> i.kind == TacInstruction.Kind.ARRAYSTORE).count())
        .as("every element must be stored into the array, so the values reach it")
        .isEqualTo(3L);

    TacInstruction load =
        instructions.stream()
            .filter(i -> i.kind == TacInstruction.Kind.ARRAYLOAD)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the array was not read: " + instructions));
    assertThat(load.lhs2)
        .as("the index is the constant the source wrote")
        .isInstanceOf(TacOperand.Const.class);
    assertThat(((TacOperand.Const) load.lhs2).value()).isEqualTo(5);
  }

  /**
   * The same for the generic factory: {@code arrayOf(1, 2, 3)}.
   *
   * <p>The generic factory names no element type of its own, but its LENGTH is the element count
   * all the same -- and the length is what the out-of-bounds rule compares an index with.
   */
  @Test
  void theGenericArrayFactoryCarriesItsLength() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "fun build() {",
                "    val data = arrayOf(1, 2, 3)",
                "    val value = data[5]",
                "}"));

    TacFunction fn = functionNamed(result, "build");

    TacInstruction allocation =
        fn.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.NEWARRAY)
            .findFirst()
            .orElseThrow(
                () ->
                    new AssertionError(
                        "the array literal was not allocated: " + fn.instructions()));

    assertThat(allocation.lhs1).isInstanceOf(TacOperand.Const.class);
    assertThat(((TacOperand.Const) allocation.lhs1).value())
        .as("the length of a three-element array is three")
        .isEqualTo(3);
  }

  // ------------------------------------------------------------------
  // `this`, and the owner of a field
  // ------------------------------------------------------------------

  /**
   * A write through {@code this} is a real field store.
   *
   * <p><b>Why this test exists.</b> {@code this} was not an expression the front end could lower:
   * it reached the catch-all at the end of the expression lowering, which reported it as an
   * unsupported construct and produced no instruction. A write through it therefore wrote nothing
   * at all, and was then reported as a write to a top-level property -- a property no top-level
   * function owns -- because the receiver came back empty.
   *
   * <p>The assertions: nothing is reported as unsupported, no write to a top-level property is
   * reported, and the write is a {@code FIELDSTORE} of the field, off the receiver of the function.
   */
  @Test
  void aWriteThroughThisIsLoweredAsAFieldStore() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Holder {",
                "    var cmd: String = \"\"",
                "",
                "    fun set(value: String) {",
                "        this.cmd = value",
                "    }",
                "}"));

    assertThat(result.problems())
        .as("a `this` must not be reported as an unsupported expression: %s", result.problems())
        .noneMatch(problem -> problem.contains("unsupported"));
    assertThat(result.problems())
        .as("a write through `this` is not a write to a top-level property: %s", result.problems())
        .noneMatch(problem -> problem.contains("top-level property"));

    TacFunction setter = methodNamed(result, "set");
    TacInstruction store =
        setter.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.FIELDSTORE)
            .filter(i -> "cmd".equals(i.fieldName))
            .findFirst()
            .orElseThrow(
                () ->
                    new AssertionError(
                        "the write through `this` was not lowered: " + setter.instructions()));

    assertThat(store.lhs1)
        .as("the receiver is the function's own `this`")
        .isInstanceOf(TacOperand.TacVar.class);
    assertThat(((TacOperand.TacVar) store.lhs1).name()).isEqualTo("this");
  }

  /**
   * A property written in one method and read in another names the same owner on both sides.
   *
   * <p><b>Why this test exists.</b> The engine keys a field by the class of its receiver, so a
   * write and the read that has to see it have to agree about the class -- and about the receiver
   * that carries it. Two things made them disagree: the read and the write derived the owner from
   * different things (one from the enclosing class, the other from the receiver's type), and the
   * {@code this} receiver carried no class at all, so the engine could not name the class the field
   * was on and the taint stopped at the method boundary.
   *
   * <p>The assertions: the write and the read name the SAME owner, that owner is the enclosing
   * class, and the receiver of both carries the class it is an instance of.
   */
  @Test
  void aPropertyWrittenInOneMethodIsReadInAnotherWithTheSameOwner() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Holder {",
                "    var cmd: String = \"\"",
                "",
                "    fun write(value: String) {",
                "        this.cmd = value",
                "    }",
                "",
                "    fun read(): String {",
                "        return this.cmd",
                "    }",
                "}"));

    TacInstruction store =
        fieldAccess(methodNamed(result, "write"), TacInstruction.Kind.FIELDSTORE);
    TacInstruction load = fieldAccess(methodNamed(result, "read"), TacInstruction.Kind.FIELDLOAD);

    assertThat(store.fieldName).isEqualTo("cmd");
    assertThat(load.fieldName).isEqualTo("cmd");

    assertThat(store.ownerType)
        .as("the owner of the slot is the enclosing class")
        .isNotNull()
        .endsWith("Holder");
    assertThat(load.ownerType)
        .as("the read must name the same owner as the write, or the two are different slots")
        .isEqualTo(store.ownerType);

    // The receiver carries the class it is an instance of: that is what lets the engine
    // connect the write and the read across the method boundary.
    assertThat(store.lhs1).isInstanceOf(TacOperand.TacVar.class);
    TacOperand.TacVar receiver = (TacOperand.TacVar) store.lhs1;
    assertThat(receiver.name()).isEqualTo("this");
    assertThat(receiver.type())
        .as("the receiver must carry the class it is an instance of")
        .isNotNull();
    assertThat(receiver.type().kind())
        .isEqualTo(io.github.maijunsec.plumb.tac.ir.TacType.Kind.CLASS);
    assertThat(receiver.type().className()).endsWith("Holder");
  }

  /**
   * The field of a local object belongs to the local's own class.
   *
   * <p>The other side of the owner rule: a receiver that is NOT the function's own {@code this} is
   * an object of its own class, and the slot belongs to that class. This shape already worked, and
   * it has to keep working: the owner of {@code box.cmd} is box's class, not the class the function
   * happens to live in.
   */
  @Test
  void theFieldOfALocalObjectUsesTheLocalsTypeAsItsOwner() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Box {",
                "    var cmd: String = \"\"",
                "}",
                "",
                "class Holder {",
                "    fun run(box: Box, value: String) {",
                "        box.cmd = value",
                "        val read = box.cmd",
                "    }",
                "}"));

    TacFunction run = methodNamed(result, "run");
    TacInstruction store = fieldAccess(run, TacInstruction.Kind.FIELDSTORE);
    TacInstruction load = fieldAccess(run, TacInstruction.Kind.FIELDLOAD);

    // The owner of the slot is the class of its RECEIVER. What that class is depends on
    // whether the front end could state the receiver's type -- and the rule holds either
    // way: the slot never borrows the class the function happens to live in.
    TacOperand.TacVar receiver = (TacOperand.TacVar) store.lhs1;
    io.github.maijunsec.plumb.tac.ir.TacType receiverType = receiver.type();
    if (receiverType != null
        && receiverType.kind() == io.github.maijunsec.plumb.tac.ir.TacType.Kind.CLASS) {
      assertThat(store.ownerType)
          .as("the slot belongs to the receiver's own class")
          .isEqualTo(receiverType.className());
    } else {
      // The front end could not state the receiver's class, so the slot has NO owner.
      // It must not borrow the enclosing class: `box.cmd` is not `Holder.cmd`, and putting
      // it in `Holder`'s field table would let it meet a field of the same name on another
      // object of that class.
      assertThat(store.ownerType)
          .as("a slot whose receiver's class is unknown has no owner")
          .isNull();
    }
    assertThat(load.ownerType)
        .as("the read must name the same owner as the write")
        .isEqualTo(store.ownerType);
    if (store.ownerType != null) {
      assertThat(store.ownerType)
          .as("the local's class, not the class the function lives in")
          .doesNotEndWith("Holder");
    }
  }

  // ------------------------------------------------------------------
  // The harness
  // ------------------------------------------------------------------

  /** The function with the given name, or a failure that says what is there instead. */
  private static TacFunction functionNamed(TacFrontend.ParseResult result, String name) {
    return result.functions().stream()
        .filter(f -> name.equals(f.name()))
        .findFirst()
        .orElseThrow(() -> new AssertionError(name + " is not in the TAC: " + result.functions()));
  }

  /**
   * The method with the given simple name, or a failure that says what is there instead.
   *
   * <p>A method's TAC name is qualified with its class, so the simple name is what the test knows;
   * the qualification is the front end's business.
   */
  private static TacFunction methodNamed(TacFrontend.ParseResult result, String simpleName) {
    return result.functions().stream()
        .filter(f -> f.name().endsWith("." + simpleName))
        .findFirst()
        .orElseThrow(
            () ->
                new AssertionError(
                    "the method " + simpleName + " is not in the TAC: " + result.functions()));
  }

  /** The first field access of the given kind in the function. */
  private static TacInstruction fieldAccess(TacFunction fn, TacInstruction.Kind kind) {
    return fn.instructions().stream()
        .filter(i -> i.kind == kind)
        .findFirst()
        .orElseThrow(
            () -> new AssertionError("the function has no " + kind + ": " + fn.instructions()));
  }

  /**
   * The function a lambda's body was lifted into.
   *
   * <p>It is the function of the file that is not the one named -- the lambda's body is a function
   * of its own, next to the function it was written in.
   */
  private static TacFunction lambdaBody(TacFrontend.ParseResult result, String callerName) {
    return result.functions().stream()
        .filter(f -> !callerName.equals(f.name()))
        .findFirst()
        .orElseThrow(
            () ->
                new AssertionError(
                    "the lambda's body is not a function of its own: " + result.functions()));
  }

  /** The index of the LABEL instruction that defines the label, or -1. */
  private static int indexOfLabel(List<TacInstruction> instructions, String label) {
    if (label == null) {
      return -1;
    }
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.LABEL && label.equals(instruction.label)) {
        return i;
      }
    }
    return -1;
  }
}
