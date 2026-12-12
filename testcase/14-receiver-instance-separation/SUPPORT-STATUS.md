# Support status - 14-receiver-instance-separation

**The question is whether two objects of one class are two locations.**

A class describes a shape, and a program builds as many objects of that shape as it likes. Two
objects of one class have two sets of properties, and a value stored in one of them is not in the
other. The engine has to be able to say WHICH object a method was called on, or the property of
every object of that class is one slot -- and then the value one object holds reaches the other,
and a program that logs a constant reports a finding on an environment value.

This category is the first measurement of that, in four languages.

- **Two objects, one class.** The environment value lands in the FIRST object's property and the
  SECOND object's property is logged. The second object still holds the empty string it was built
  with, so nothing about it is untrusted.
- **One object, one class.** The environment value lands in the object's only property and that
  same object's property is logged. This is the control, and it differs from the case above in
  nothing but the number of objects: a fix that separates the objects by refusing to report
  anything would satisfy the first case and lose a real finding.

The four languages are TypeScript, JavaScript, Python and Java, and they are not the same problem.
In TypeScript, JavaScript and Java the receiver of a method is `this`, and it is a LOCAL of the
method. In Python it is `self`, and it is the method's first PARAMETER. The place a receiver's
identity lives is therefore not the same thing in the two kinds of language, and an analysis that
assumes one shape silently does nothing in the other.

## What the engine does

A method is called on an object, and the object is an argument of the call. The points-to solver
is where that fact lives: at a call site it binds the receiver's objects to the callee's receiver
variable, so that inside the method `this` (or `self`) names the object the call was made on.

Two things have to be true for that binding to happen, and both of them were false.

**The callee has to be found.** A call spells its callee in the IR's own way -- `G1.Notice
.setPayload/1` in TypeScript, `Notice.setPayload/1` in Java -- while the function it names is
registered under its own name and arity. The two namespaces never met, so the lookup found
nothing and the whole binding was skipped. The receiver was never bound to anything, and `this`
had no objects at all.

**The receiver has to land on the RECEIVER variable.** The receiver is `this` -- a local -- in
TypeScript, JavaScript, Java and PHP, and `self` -- the first parameter -- in Python. Binding the
receiver's objects to the first USER formal gave the method's first argument the receiver's
identity and left `this` with none. And because the user arguments start at a different formal
index in the two kinds of language, the offset has to follow the receiver's own position in the
formal list.

With both fixed, `this` inside the method names exactly the object the call was made on. The
field of that object is a location of its own, and the field of the OTHER object of the same class
is a different location -- so the value the first object holds does not reach the second.

The reader of the property is what enforces it. A property read asks first for the LOCATION the
receiver's object gives, and only when the engine does not know the object does it fall back on
the answer that names the CLASS. That fallback is the coarse one: it carries whatever any object
of that class holds. Before the fix the engine never knew the object, so it always used the
coarse answer, and every object of a class shared every property of that class.

## What the measurement says

All four true positives are found, and all four true negatives stay silent: **TP 4/4, TN 4/4**.

The two languages with a receiver that is a local and the one with a receiver that is a parameter
behave the same, which is the point of measuring both.

One limitation is recorded, and it is measured rather than assumed: when the SAME method is
called on two different objects, the two calls share one analysis of that method, and the
receiver's identity is the union of the two objects'. The finding is still correct where it is
reported -- the sink really does receive the tainted value, through the call on the tainted object
-- but the engine cannot say WHICH object's value reached it, and a guard the method applies to
its own property is evaluated against the union. The cases above call two DIFFERENT methods, one
on each object, and those are separated.

## Measured

- True positives: **TP 4/4**
- True negatives: **TN 4/4**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

none

## Known limitations

- **The same method called on two objects of one class is one analysis.** The engine analyses a method once, so the receiver's identity inside it is the union of the objects the method was called on. The finding is still CORRECT where it is reported -- the sink really does receive the tainted value, through the call on the tainted object -- but the engine cannot say WHICH object's value reached it, and a guard the method applies to its own property is evaluated against the union, so the engine can neither silence the tainted call nor keep the clean one quiet. The cases in this category call two DIFFERENT methods, one on each object, and those are separated. Measured: a program that calls the same method on a tainted object and on a clean object of one class reports one finding at the shared sink, in TypeScript and in Python alike.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
