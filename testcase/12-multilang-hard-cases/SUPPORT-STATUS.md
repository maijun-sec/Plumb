# Support status - 12-multilang-hard-cases

**The question is whether the same analysis difficulties survive in the languages that
matter.**

Every category before this one was Java. The engine has front ends for PHP, JavaScript,
TypeScript and Python, and no corpus said anything about what those front ends are worth: a
finding in a script language could be a real detection, a coincidence, or a front end that
lowered the source into something the engine cannot reason about. This category is the first
measurement of the four languages, and it asks the same questions in each of them.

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
root SPLITS slots the spelling merged: two classes are two slots, while two instances of ONE
class stay one slot, which is the coarseness the name-keyed root already had.

A range is the other thing the measurement asks about, and it needs the same kind of fact: the
value has to be a number, and the container has to have a size. A Python list literal now
carries both -- its length in the allocation and the type its elements share -- and a copy of
a typed value is a typed value, so the range of a parameter reaches the variable that copies
it.

## What the measurement says

Ten of the ten true positives are found, in all four languages, and all eight of the eight
true negatives stay silent.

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

- True positives: **TP 10/10**
- True negatives: **TN 8/8**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

none

## Known limitations

- **Two instances of ONE class still share a slot.** The root that names a receiver carries the class it is an instance of, so two CLASSES are two slots -- but two objects of the same class are still one slot when the engine cannot say which object the receiver holds. A program that writes an environment value into one instance's property and logs another instance's property of the same class reports a finding on a constant. That is the conservative direction: the engine cannot prove the two objects apart, and over-reporting is safer than losing a real one.
- **A method of the same name in two languages loses one of them.** A project that holds a TypeScript class and a Python class whose methods share a bare name and an arity keeps only one of them in the merged program, and the other one's field taint is never reported. The two classes do not have to share a name, and they do not have to share a field name: the bare method name is enough. Each language's corpus here uses its own method names, because a category that measures one capability must not also trip over another one.
- **The tainted-index heuristic still fires on a proven-in-range index.** `dfa-taint-unchecked-array-index` is a deprecated heuristic: it reports an index whose value is untrusted unless it sees a `>=`/`>` guard. The cases in this category are measured against `dfa-boundary-array-out-of-bounds`, which is the range-precise rule that replaced it.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
