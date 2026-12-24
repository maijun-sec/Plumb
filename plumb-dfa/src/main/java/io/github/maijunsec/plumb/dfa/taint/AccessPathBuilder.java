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
package io.github.maijunsec.plumb.dfa.taint;

import io.github.maijunsec.plumb.dfa.points.AbstractObject;
import io.github.maijunsec.plumb.dfa.points.PointsToSolver;
import io.github.maijunsec.plumb.tac.ir.TacAccessPath;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Builds the access path of a location, from the receiver that reaches it.
 *
 * <p><b>Why this class exists.</b> The engine tracks field taint by a flat {@code
 * "receiver.fieldName"} string, and the receiver is a VARIABLE NAME. Two different objects reached
 * through the same name therefore share one slot. The access-path vocabulary ({@link
 * TacAccessPath}) exists to name a LOCATION instead, and this class is the piece that produces
 * those names: it asks the points-to solver which objects a receiver may hold, and turns each of
 * them into a path root.
 *
 * <p><b>Why the root is an allocation identity.</b> A path's root has to distinguish two objects of
 * the same type. The solver's object label ({@code type@site:context}) does exactly that: the
 * allocation site is what makes one object a different object from another allocation of the same
 * class. A variable name cannot do this, because the same variable name is reused for different
 * objects across a function, and a different variable name may hold the same object.
 *
 * <p><b>What happens when the receiver's object is unknown.</b> The builder asks for the receiver's
 * BASE PATH instead: the path that reaches the receiver, which for a receiver that is the result of
 * another field read is the base object's path extended by that field. When even that is unknown --
 * the receiver is a parameter, or a temporary with no recorded definition -- the builder returns an
 * EMPTY list, and the caller keeps the coarse, name-keyed behaviour. That is the conservative
 * direction: a coarse key can over-report (two objects share a slot), while a missing path can
 * under-report (the location is not tracked at all). When the engine cannot prove which object a
 * receiver holds, over-reporting is the safer of the two.
 *
 * <p><b>Why the result may hold several paths.</b> A receiver may point at more than one object,
 * and then the field is a field of each of them. All of those locations can carry the taint, so all
 * of them have to be recorded.
 */
public final class AccessPathBuilder {

  /**
   * How many field steps a base path may have.
   *
   * <p>The chain is finite in practice -- a field of a field of a field -- and the bound keeps the
   * walk from running away on a program that reuses a name in a cycle.
   */
  private static final int MAX_BASE_DEPTH = 16;

  private AccessPathBuilder() {}

  /**
   * The access paths of {@code receiver.fieldName}, one per object the receiver may hold.
   *
   * @param solver the points-to solver; {@code null} means "no object information"
   * @param function the enclosing function's identity (its declaring class and function)
   * @param receiver the variable holding the object
   * @param fieldName the field being accessed
   * @return the paths, or an empty list when the receiver's object is not known
   */
  public static List<TacAccessPath> fieldPaths(
      PointsToSolver solver, String function, TacOperand receiver, String fieldName) {
    return fieldPaths(solver, function, receiver, fieldName, null, null);
  }

  /**
   * The access paths of {@code receiver.fieldName}, one per location the receiver reaches.
   *
   * <p><b>Why the base path exists.</b> The receiver of a field access is often not a variable the
   * solver knows an object for: it is the RESULT of another field read. In {@code outer.inner.cmd}
   * the receiver of {@code .cmd} is whatever {@code outer.inner} produced, and whether that value
   * has an object identity depends on whether something ever WROTE the field -- and in three of the
   * languages the write happens where the engine cannot see it: the value is a struct field rather
   * than a reference, the constructor's initialiser runs without the object, or the side car does
   * not lower the constructor at all.
   *
   * <p>So the receiver's own object is often unknown, and the location then has no name: the write
   * lands in one slot and the read looks in another, and the value written is never read back.
   *
   * <p>The base path is the answer that does not need the missing identity. A location inside an
   * object is named by the path that reaches it: the base object's own path, then the field. The
   * intermediate field's VALUE is irrelevant to that name -- what matters is WHICH object holds the
   * field, and the base path says exactly that. The write and the read then name one location even
   * though neither of them could say which object the intermediate value is.
   *
   * <p><b>Why the object's own path wins.</b> When the receiver's object IS known, the path rooted
   * at that object is the more precise answer, and it is the one the engine used before the base
   * path existed. The base path is the fallback, not a replacement: one location must have ONE
   * name, and a program that names the same location two ways would lose the match it just gained.
   *
   * @param solver the points-to solver; {@code null} means "no object information"
   * @param function the enclosing function's identity (its declaring class and function)
   * @param receiver the variable holding the object
   * @param fieldName the field being accessed
   * @param fn the enclosing function, used to find where the receiver was defined; {@code null}
   *     means "no definition is known" and the base path is not attempted
   * @param use the instruction that reads or writes the field, used to pick the definition that
   *     precedes it; {@code null} means "the last definition in the function"
   * @return the paths, or an empty list when the receiver's location is not known
   */
  public static List<TacAccessPath> fieldPaths(
      PointsToSolver solver,
      String function,
      TacOperand receiver,
      String fieldName,
      TacFunction fn,
      TacInstruction use) {
    if (solver == null || function == null || fieldName == null || fieldName.isEmpty()) {
      return List.of();
    }
    if (!(receiver instanceof TacOperand.TacVar recv)) {
      return List.of();
    }
    Set<TacAccessPath> paths = new LinkedHashSet<>();
    for (TacAccessPath base : basePaths(solver, function, recv, fn, use, 0)) {
      paths.add(base.withField(fieldName));
    }
    return new ArrayList<>(paths);
  }

  /**
   * The path that reaches a value, before the last selector is applied.
   *
   * <p>Two answers, in this order:
   *
   * <ol>
   *   <li>the receiver's own OBJECT, when the solver knows one -- the path is rooted at the
   *       object's allocation identity, which is the most precise name a location can have;
   *   <li>the receiver's BASE PATH, when the receiver is the result of a field read: the base's own
   *       path, extended by the field that was read.
   * </ol>
   *
   * <p>Neither answer is a guess: the first is a fact the solver holds, and the second is a fact
   * the IR states. A receiver that is neither -- a parameter, a temporary with no recorded
   * definition -- has no path, and the caller falls back to the coarse, name-keyed behaviour.
   *
   * @param solver the points-to solver
   * @param function the enclosing function's identity (its declaring class and function)
   * @param recv the receiver
   * @param fn the enclosing function, or {@code null}
   * @param use the instruction the receiver is read at, or {@code null}
   * @param depth how many field steps the base path already has
   * @return the base paths, empty when the receiver's location is not known
   */
  private static List<TacAccessPath> basePaths(
      PointsToSolver solver,
      String function,
      TacOperand.TacVar recv,
      TacFunction fn,
      TacInstruction use,
      int depth) {
    if (depth > MAX_BASE_DEPTH) {
      return List.of();
    }
    Set<AbstractObject.Obj> objects;
    try {
      objects = solver.pointsToAcrossContexts(function, recv);
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis: the caller
      // falls back to the coarse, name-keyed behaviour.
      return List.of();
    }
    Set<TacAccessPath> paths = new LinkedHashSet<>();
    if (objects != null) {
      for (AbstractObject.Obj o : objects) {
        if (o == null) continue;
        String root;
        try {
          root = o.label();
        } catch (RuntimeException e) {
          continue;
        }
        if (root == null || root.isEmpty()) continue;
        paths.add(TacAccessPath.root(root));
      }
    }
    if (!paths.isEmpty()) {
      return new ArrayList<>(paths);
    }
    // The receiver holds no object the solver knows. It may still be the result of a field
    // read, and then the location it names is the base's location plus that field.
    TacInstruction definition = fieldReadDefining(fn, recv.name(), use);
    if (definition == null) {
      return List.of();
    }
    if (!(definition.lhs1 instanceof TacOperand.TacVar base)) {
      return List.of();
    }
    if (definition.fieldName == null || definition.fieldName.isEmpty()) {
      return List.of();
    }
    for (TacAccessPath path : basePaths(solver, function, base, fn, definition, depth + 1)) {
      paths.add(path.withField(definition.fieldName));
    }
    return new ArrayList<>(paths);
  }

  /**
   * The field read that defined a variable, as the use of that variable sees it.
   *
   * <p><b>Why the definition that PRECEDES the use.</b> A variable can be assigned more than once,
   * and the value a use sees is the one the last assignment before it produced. Taking the last
   * definition in the whole function would name the wrong value when the assignment comes after the
   * use.
   *
   * <p><b>Why a parameter is never a definition.</b> A parameter's value comes from the caller, so
   * the function that reads it cannot say which object it holds -- that is the caller's fact. A
   * local that happens to share a parameter's name is a different variable, and the parameter's
   * name wins: a wrong base path would name a location the program never writes.
   *
   * @param fn the enclosing function, or {@code null}
   * @param name the variable's name
   * @param use the instruction the variable is read at, or {@code null} for "the last one"
   * @return the defining field read, or {@code null} when there is none
   */
  private static TacInstruction fieldReadDefining(TacFunction fn, String name, TacInstruction use) {
    if (fn == null || name == null || name.isEmpty()) {
      return null;
    }
    for (TacOperand.TacVar param : fn.params()) {
      if (param != null && name.equals(param.name())) {
        return null;
      }
    }
    List<TacInstruction> instructions = fn.instructions();
    int limit = use == null ? instructions.size() : indexOf(instructions, use);
    TacInstruction found = null;
    for (int i = 0; i < limit; i++) {
      TacInstruction ins = instructions.get(i);
      if (ins == null || ins.kind != TacInstruction.Kind.FIELDLOAD) {
        continue;
      }
      if (!(ins.dest instanceof TacOperand.TacVar dest)) {
        continue;
      }
      if (!name.equals(dest.name())) {
        continue;
      }
      found = ins;
    }
    return found;
  }

  /**
   * The index of an instruction in a function, by identity.
   *
   * <p>Identity, not equality: two instructions that read alike are two instructions, and the one
   * that comes first is the one the walk has to stop at.
   *
   * @param instructions the function's instructions
   * @param use the instruction to find
   * @return its index, or the number of instructions when it is not among them
   */
  private static int indexOf(List<TacInstruction> instructions, TacInstruction use) {
    for (int i = 0; i < instructions.size(); i++) {
      if (instructions.get(i) == use) {
        return i;
      }
    }
    return instructions.size();
  }

  /**
   * The access paths of {@code receiver[index]}, one per object the receiver may hold.
   *
   * @param solver the points-to solver; {@code null} means "no object information"
   * @param function the enclosing function's identity (its declaring class and function)
   * @param receiver the variable holding the array
   * @param index the index expression's textual form
   * @return the paths, or an empty list when the receiver's object is not known
   */
  public static List<TacAccessPath> elementPaths(
      PointsToSolver solver, String function, TacOperand receiver, String index) {
    if (solver == null || function == null || index == null) {
      return List.of();
    }
    if (!(receiver instanceof TacOperand.TacVar recv)) {
      return List.of();
    }
    Set<AbstractObject.Obj> objects;
    try {
      objects = solver.pointsToAcrossContexts(function, recv);
    } catch (RuntimeException e) {
      return List.of();
    }
    if (objects == null || objects.isEmpty()) {
      return List.of();
    }
    Set<TacAccessPath> paths = new LinkedHashSet<>();
    for (AbstractObject.Obj o : objects) {
      if (o == null) continue;
      String root;
      try {
        root = o.label();
      } catch (RuntimeException e) {
        continue;
      }
      if (root == null || root.isEmpty()) continue;
      paths.add(TacAccessPath.root(root).withArrayIndex(index));
    }
    return new ArrayList<>(paths);
  }

  /**
   * The prefix of a root that names a VARIABLE rather than an object.
   *
   * <p>The access-path store holds both kinds of root, and they must not be confused: an object
   * label is {@code type@site:context}, and a variable name is not. The prefix makes the difference
   * visible in the store's dump, and makes a collision with an object label impossible.
   */
  private static final String VARIABLE_ROOT_PREFIX = "var:";

  /**
   * The separator between the root's scope and the variable's name.
   *
   * <p>Not a character a file path can hold, so the scope boundary is never ambiguous.
   */
  private static final String VARIABLE_ROOT_SCOPE_SEPARATOR = "#";

  /**
   * Builds the coarse root of a path: the receiver's VARIABLE, not its object.
   *
   * <p>Two objects reached through one variable name share this root, and one object reached
   * through two names does not. It is therefore the answer to use only when the engine cannot say
   * which object a receiver holds -- and it must not be used when the engine CAN say.
   *
   * <p><b>Why the root names the file the variable lives in.</b> The store that holds these roots
   * is program-wide: one slot per location, shared by every function of the run. A bare variable
   * name is not a location in a program. {@code t_t8} is a per-file counter, so every file of a
   * directory has a {@code t_t8}, and they are different variables in different scopes. A root that
   * names only the variable makes those one location: the write one file makes is read back by
   * another, and the finding in the second file carries the first file's source and trace.
   *
   * <p>The file is the boundary that matters: a source belongs to the file that read it. Two
   * functions of ONE file may still be talking about the same object -- that is the file's own
   * business -- while two files are two programs as far as a source is concerned.
   *
   * @param scope the file the variable lives in
   * @param receiverName the receiver variable's name
   * @return the root naming the variable
   */
  public static String variableRoot(String scope, String receiverName) {
    return variableRoot(scope, receiverName, null);
  }

  /**
   * The coarse root of a path: the receiver's VARIABLE, not its object, and -- when the receiver is
   * the receiver of a method -- the class it is an instance of.
   *
   * <p><b>Why the class is part of the root.</b> The receiver of a method is the SAME SPELLING in
   * every class that declares one: {@code this} in TypeScript and JavaScript, {@code self} in
   * Python. A root that names only the spelling therefore gives two classes' same-named properties
   * one slot, and the taint one of them holds reaches the other: a program that writes an
   * environment value into one class's property and logs another class's property reports a finding
   * on a value that is a constant.
   *
   * <p>The class is the identity the IR states, and it SPLITS slots the spelling merged: two
   * classes are two slots, and two instances of ONE class stay one slot -- which is the coarseness
   * the variable root already had, and is the conservative direction (over-report) rather than the
   * other one.
   *
   * @param scope the file the variable lives in
   * @param receiverName the receiver variable's name
   * @param ownerClass the class the receiver is an instance of, or {@code null} when it names none
   * @return the root naming the variable
   */
  public static String variableRoot(String scope, String receiverName, String ownerClass) {
    String name = receiverName == null ? "" : receiverName;
    if (ownerClass != null && !ownerClass.isEmpty()) {
      name = name + "@" + ownerClass;
    }
    return VARIABLE_ROOT_PREFIX
        + (scope == null ? "" : scope)
        + VARIABLE_ROOT_SCOPE_SEPARATOR
        + name;
  }

  /**
   * The access paths of {@code receiver[key]}, one per object the receiver may hold.
   *
   * <p><b>Why this is not {@link #elementPaths}.</b> An array element's identity is its position,
   * and {@code a[0]} and {@code a[1]} are different locations. A keyed namespace's identity is the
   * pair (object, key), so the key has to be part of the path -- and it has to be part of it in a
   * form that says how much the analysis knows about it: a known key, a key it cannot resolve, or
   * "every key".
   *
   * <p>The three forms are not interchangeable. A known key names ONE entry, so it neither sees nor
   * is seen by a different known key. A key the analysis cannot resolve stands for every key, so it
   * sees a write to any known key and is seen by a read of any known key. "Every key" is what a
   * write through an unresolvable key produces: after {@code obj[k] = tainted}, every entry of
   * {@code obj} may carry the taint, so every read of {@code obj} has to see it.
   *
   * @param solver the points-to solver; {@code null} means "no object information"
   * @param function the enclosing function's identity (its declaring class and function)
   * @param receiver the variable holding the container
   * @param key the subscript's key expression
   * @return the paths, or an empty list when the receiver's object is not known
   */
  public static List<TacAccessPath> mapPaths(
      PointsToSolver solver, String function, TacOperand receiver, TacOperand key) {
    return mapPaths(solver, function, receiver, keySelector(key));
  }

  /**
   * The access paths of {@code receiver[key]}, with the key's shape decided by the caller.
   *
   * <p>The caller needs to override the shape in one case: when the key itself is tainted, the
   * analysis does not know WHICH entry was written, so the write covers the whole namespace.
   *
   * @param solver the points-to solver; {@code null} means "no object information"
   * @param function the enclosing function's identity (its declaring class and function)
   * @param receiver the variable holding the container
   * @param key the selector naming the entry
   * @return the paths, or an empty list when the receiver's object is not known
   */
  public static List<TacAccessPath> mapPaths(
      PointsToSolver solver, String function, TacOperand receiver, TacAccessPath.Selector key) {
    if (solver == null || function == null || key == null) {
      return List.of();
    }
    if (!(receiver instanceof TacOperand.TacVar recv)) {
      return List.of();
    }
    Set<AbstractObject.Obj> objects;
    try {
      objects = solver.pointsToAcrossContexts(function, recv);
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return List.of();
    }
    if (objects == null || objects.isEmpty()) {
      return List.of();
    }
    Set<TacAccessPath> paths = new LinkedHashSet<>();
    for (AbstractObject.Obj o : objects) {
      if (o == null) continue;
      String root;
      try {
        root = o.label();
      } catch (RuntimeException e) {
        continue;
      }
      if (root == null || root.isEmpty()) continue;
      paths.add(TacAccessPath.root(root).with(key));
    }
    return new ArrayList<>(paths);
  }

  /**
   * The selector a subscript's key denotes.
   *
   * <p>A key the analysis can resolve names one entry. A key it cannot -- a variable, or a constant
   * of a shape no namespace uses as a key -- stands for every key, because the entry it reaches is
   * not known.
   *
   * @param key the subscript's key operand
   * @return the selector naming the entry the key denotes
   */
  public static TacAccessPath.Selector keySelector(TacOperand key) {
    if (key == null) return new TacAccessPath.MapKeySet();
    if (key instanceof TacOperand.Const c) {
      Object v = c.value();
      if (v instanceof String s) return new TacAccessPath.MapKey(s);
      if (v instanceof Integer i) return new TacAccessPath.MapKey(String.valueOf(i));
      if (v instanceof Long l) return new TacAccessPath.MapKey(String.valueOf(l));
      if (v instanceof Character ch) return new TacAccessPath.MapKey(String.valueOf(ch));
      return new TacAccessPath.MapKeySet();
    }
    if (key instanceof TacOperand.TacVar tv) return new TacAccessPath.LazyMapKey(tv.name());
    return new TacAccessPath.MapKeySet();
  }
}
