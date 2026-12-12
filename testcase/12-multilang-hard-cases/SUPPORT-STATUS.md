# Support status - 12-multilang-hard-cases

**The question is whether the same analysis difficulties survive in the languages that
matter.**

Every category before this one was Java. The engine has front ends for PHP, JavaScript,
TypeScript, Python, ArkTS and C#, and no corpus said anything about what those front ends are
worth: a finding in a script language could be a real detection, a coincidence, or a front end
that lowered the source into something the engine cannot reason about. This category is the
measurement of the languages, and it asks the same questions in each of them.

- **A field.** The value is stored in a property of an object and read back by another method
  of the same class. The taint has to survive the property, the object and the method boundary.
  The value enters INSIDE the method that writes the property, so a finding cannot be the
  parameter being a trust boundary.
- **A call.** The tainted argument reaches a sink inside the helper, so the taint has to
  cross the call and come back with the return value.
- **A container.** The tainted value sits in a list and is read out of it, so the alias has to
  survive the container.
- **Two roles for one variable.** The index of a read is 0, 1 or 2 whichever branch ran, and the
  container has three elements, so the read is in range on every path. Nothing about the
  program says it is unsafe; the analysis has to say so.
- **Two classes, one property name.** Two classes declare a property of the same name and only
  one of them holds an environment value. The class that logs its own property logs a constant,
  so the class of the receiver is what tells the two properties apart.
- **A container that collects.** The value is put into a container that keeps what it is given,
  and the container hands it back. The taint has to live in the container, not in the variable.
- **A quote the program doubled.** The value is put inside a quoted literal, and the program
  doubles the quote on the way there. A quote written twice cannot end the literal it is in, so
  the value cannot change the shape of the statement and there is nothing to report.

Each shape is paired with the shape that must stay silent: a property that holds a literal, a
sink that is never reached.

## What the engine does

A property in a script language is not a field operation: the front ends lower `obj.name` and
`obj["name"]` to the same thing -- a container access with a string key -- and the engine's
KEYED CONTAINER path is what keeps the two ends of a property together. That path has two roots:
the OBJECT the receiver holds, which the points-to solver names when it can, and the receiver's
VARIABLE, which is the answer when it cannot.

The variable root used to name the receiver's SPELLING alone. The receiver of a method is the
same spelling in every class that declares one -- `this` in TypeScript, JavaScript and PHP,
`self` in Python -- so two classes' same-named properties shared one slot, and the taint one class
held reached the other: a program that wrote an environment value into one class's property and
logged another class's property reported a finding on a value that is a constant.

The root now carries the class the receiver is an instance of, and the front ends state it: the
Python and PHP front ends already did, and the TypeScript front end now does -- `this` carries
the class the function is a member of, the same identity the call key of `this.m(...)` uses. The
root SPLITS slots the spelling merged: two classes are two slots.

Two objects of ONE class are two slots as well, and that is not the root's doing: the receiver of
a method call is bound to the object the call was made on, so the property of one object is a
location of its own and the property of the other is a different location. The category
`14-receiver-instance-separation` measures that, and it is the reason the coarse root is only the
answer when the engine cannot say which object the receiver holds.

A range is the other thing the measurement asks about, and it needs the same kind of fact: the
value has to be a number, and the container has to have a size. A Python list literal now
carries both -- its length in the allocation and the type its elements share -- and a copy of
a typed value is a typed value, so the range of a parameter reaches the variable that copies
it.

## What the measurement says

Fourteen of the fourteen true positives are found, in all six languages, and all twelve of the
twelve true negatives stay silent.

The two shapes that were added last measure something the earlier ones did not: they measure the
**directory layout**. The cases of this category live under `src/ts`, so their module names hold a
slash already, and a callee signature read at the wrong slash makes a contract answer about a name
the program never wrote. The container case is the one that shows it: the accumulator catalogue
recognises a container by the owner's last segment, so a class called `TsTaskList` in a module
called `src/ts` is a container only when the signature is read at its last slash. Without that, the
container does not collect the value, the value it hands back reads clean, and the finding is
missed. The doubled-quote case is the same defect with the other sign: the literal-context reader
misses the doubling, the quote it cannot prove inert is treated as live, and a program that
already escaped the quote is reported as an injection.

ArkTS is the same front end as TypeScript with a different compiler, and it behaves the same:
the field-across shape is reported and its constant control is silent. C# is a different front
end entirely -- a Roslyn-based sidecar -- and the shape it is measured on is the field-across
one, where the environment value is read through `Environment.GetEnvironmentVariable` and the
console is written to. What differs is the SINK, not the analysis: `Console.WriteLine` is a
privacy sink rather than a log sink, so the rule that fires is `dfa-taint-privacy-violation`
and the case has to name that rule. A case that named the log rule instead would measure
nothing at all, and would pass.

The one that used not to stay silent was the Python two-roles case. The program says the index
is between 0 and 2, and the list has three elements, so the read is in range -- and the
boundary rule reported an out-of-bounds risk on the lower side of the index. The TypeScript
program with the same shape was silent, and the two lower to the same instruction stream, so
the difference could not be in how the engine keeps a range across two comparisons in one
condition. It was in two other places, and neither of them was the chain.

**The range itself.** The live range of a variable is the ENVELOPE of every narrowing it has
seen, so `n >= 0` and `n <= 2` left `n` in the whole integer range: the lower bound was gone.
The bounds were not lost -- the guards held them, and the query-time meet put them back for the
variable they were proved on -- but a COPY of that variable did not get them, because the copy
took the envelope. `idx = n` therefore left a variable with no bounds at all, and the copy now
takes the source's effective range. A destination that may also hold a value from another path
keeps that value too, so the copy cannot hide a finding the other path's value causes.

**The language.** The TypeScript program was silent for a reason that had nothing to do with
the guard. The boundary rule's type gate accepted only integer types, and TypeScript's `number`
is a double, so the rule never ran on it. The comparisons it would have read produce nothing
either: the script languages have no integer type, so every numeric literal in them is a
floating-point constant -- and the narrowing asked whether the literal was an INTEGER type,
which a double is not. No comparison in a script language produced a range, and no comparison
in a script language produced a guard. Both are fixed: the rule runs on a floating-point index,
and a comparison against a literal that denotes an integer exactly narrows the range and
states the guard.

## Measured

- True positives: **TP 14/14**
- True negatives: **TN 12/12**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

none

## Known limitations

- **A method of the same name in two languages loses one of them.** A project that holds a TypeScript class and a Python class whose methods share a bare name and an arity keeps only one of them in the merged program, and the other one's field taint is never reported. The two classes do not have to share a name, and they do not have to share a field name: the bare method name is enough. Each language's corpus here uses its own method names, because a category that measures one capability must not also trip over another one.
- **The tainted-index heuristic still fires on a proven-in-range index.** `dfa-taint-unchecked-array-index` is a deprecated heuristic: it reports an index whose value is untrusted unless it sees a `>=`/`>` guard. The cases in this category are measured against `dfa-boundary-array-out-of-bounds`, which is the range-precise rule that replaced it.
- **A member of a member is not a location in C#.** The shape category 15 measures -- an intermediate object reached through a property, and a member of THAT object -- is not reported in C#, in a program that writes the environment value into it and logs it. The property chain of a C# object is not resolved to an object identity the way the script languages' keyed entries are, so the second access step has no location. The field-across shape IS reported, so this is a gap in the nested shape and not in the front end as a whole. Measured on 2026-12-12 with a program that holds the environment value in `holder.Inner.Value` and logs it.
- **A user-defined container is only a container when its name says so.** The accumulator catalogue recognises a container by the owner's last segment, so a script-language class called `TaskList` collects what it is given and a class called `TaskBucket` does not. The plain array of the language is not affected -- it arrives with the global `Array` as its owner -- but a program that declares its own collection type has to name it like one. Measured on 2026-12-12 with `TsTaskList`, whose `add` writes into the receiver's state and whose `get` hands it back.
- **The directory layout is only measured on the front ends whose module name holds a path.** The property "the same program gives the same findings wherever it sits in the tree" is measured on TypeScript, because its front end spells a module as the file's path under the scan root. The JVM languages spell an owner with dots and carry no slash, so a contract that misreads the signature there is not exercised by this measurement. Go's package paths do hold slashes, but this machine has no Go toolchain and the repository ships no prebuilt Go side car, so the Go case is unmeasured rather than passing.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
