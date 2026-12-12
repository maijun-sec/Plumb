# Support status - 15-nested-member-paths

**The question is whether a member of a member is a location.**

A program that logs `holder.inner.value` has named a location with TWO steps: first the object
`holder.inner` reaches, then the member of THAT object. The second step is a location only if the
engine can say which object the first step reaches -- and there are three ways to reach one, and
they are not the same problem.

- **A member of a member.** The intermediate object is a member of another object, and the member
  was written by a CONSTRUCTOR: `new Outer()` fills `outer.inner`, and the program then puts a
  value into `outer.inner.value`. The constructor runs on an object, and if the engine cannot say
  which object, the member it filled is a member of nothing.
- **A member of a container element.** The intermediate object is an ELEMENT of a container: the
  program pushes a box into a list and then puts a value into `boxes[0].value`. A push does not say
  which index it will occupy, so the engine has to answer "which object does `boxes[0]` reach"
  without knowing the index.
- **One member of an object, and another member of the SAME object.** The program writes the value
  into `holder.first.value` and logs `holder.second.value`. The two members are two locations, so
  the value written into one of them must not reach the other. This is the shape that a fix which
  made the second step reachable has to be measured against: an engine that cannot tell the members
  apart reports the value where it is not.

- **An object that arrives as a PARAMETER.** The intermediate object is not allocated in the function that uses it: it is HANDED to it, and the caller hands it a freshly allocated one. A parameter is a trust boundary unless the engine can prove that every call site passes something clean, and a fresh object whose members hold constants is exactly that -- so the shape measures the CALL SITE, not the member path.

This category is the measurement of all four, in TypeScript, Java, Python and PHP.

## What the engine does

The second step is a location when the first step names an object, so the points-to solver is where
the answer lives. Three facts were missing from it, and all of them were missing in a way that made
the second step invisible rather than imprecise.

**A construction binds the object it allocates to the class's initialiser.** The initialiser is
either the constructor the program wrote or the synthetic one a front end writes for a class that
declares no constructor of its own -- the function that holds the field initialisers. Before the
fix the solver had no rule for a construction at all: it knew an allocation happened, because the
allocation is seeded, but nothing connected that allocation to the code that runs on the object. So
the constructor's `this` pointed at nothing, every write the constructor made landed on no object,
and `outer.inner` was empty -- not because the program left it empty, but because the program that
filled it had no object to fill.

The binding follows the same shape as a call site's: the constructor is analysed in the
construction's context, and the receiver variable it uses -- `this`, a LOCAL in TypeScript and
Java, `self`, the first PARAMETER in Python -- is bound to the allocated object. The class is
found by its simple name, because that is what the front ends agree on: the Python one calls the
class `Outer` where the function's own signature says `pkg.Outer.<init>`.

The binding is made only where the initialiser takes no argument of its own. An initialiser that
is HANDED an argument by the caller is a handover the engine does not model yet, and binding the
receiver there would make the initialiser's parameter -- which the engine treats as a trust
boundary -- the origin of every read of a member the field wrote. A member holding a constant
would then be reported, which is the false positive the narrowing buys the rest of the category
its way out of.

**A subscript whose key is a STRING names an ENTRY, not a POSITION.** The engine keeps a
container's entries in cells, and a cell's identity is the pair (object, key). The key's shape
decides which kind of cell it is: a string constant names an entry, and an integer constant names
a position. Before the fix every string key was read as the position zero, so every member of one
object was one slot -- `o.first` and `o.second` were the same location, and a value written into
one of them reached the other. That is the shape of the third bullet above, and it is the shape a
fix that binds an object to the class that fills it produces: once the constructor's writes land on
a real object, the writes have to be told apart.

**A write whose key is not known populates the array's catch-all cell.** A push and an append do
not say which index they will occupy, so the value belongs to the container's catch-all cell --
the same cell a read of a KNOWN index already consulted, because a read of a known index must also
see whatever an unknown-index write could have stored. Two things had to be true for that to
happen, and neither was. The script languages' own container types were not recognised at all --
`Array.push` in TypeScript and `list.append` in Python name a container that is not a JDK type, so
the operation was not a container operation and the value was never written anywhere. And the
catch-all cell was a container cell while the read was an array read, so the two never met.

**PHP declares the receiver of a method as a local.** The binding above needs the receiver
variable to be declared, and the PHP front end declared the TYPE of `this` but not the variable
itself. The consequence was the same as having no binding at all, and it was the same in every
other respect: the constructor's `$this->inner = ...` landed on no object, so a PHP program whose
environment value reached `holder->inner->value` was not reported. The TypeScript, Java and ArkTS
front ends declare the receiver as one, and the PHP sidecar now does the same.

## What the measurement says

All nine true positives are found, and all eleven true negatives stay silent: **TP 9/9, TN 11/11**.

The four languages are not the same problem and they behave the same. In TypeScript and Java a
member is a property or a field reached through the receiver; in Python it is an attribute, and
the initialiser's receiver is a parameter rather than a local; in PHP it is a property reached
through `$this`, and the receiver had to be declared before the binding had anything to bind. The
intermediate object reaches the sink in all of them, and the shape of the program around it -- a
member of a member, a member of an element, one member read through another -- does not change
the answer.

One limitation is recorded, and it is measured rather than assumed.

**The parameter shape needed a CALL SITE to be resolved.** A parameter is a trust boundary unless
the engine can prove that every call site passes something clean, and that proof is made over the
WHOLE program. A program in one file proved it; the same program in a tree did not, and the constant
was reported with the parameter named as the origin (`param:holder`). The reason was not the shape
but the SPELLING: the script front ends name a module by the file's path under the scan root, so a
file in a subdirectory has a module name that holds a slash -- and the engine cut a callee signature
at the FIRST slash, which is inside the module name. Every call site of every file in a subdirectory
therefore resolved to nothing, and a call that resolves to nothing is invisible to the contracts
that depend on one. The separator is the LAST slash, because the arity is a number appended at the
end; `DATA-FLOW.md` §6.2 has the rule.

## Measured

- True positives: **TP 9/9**
- True negatives: **TN 11/11**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

none

## Known limitations

- **A constructor that takes an argument does not bind its receiver.** The engine binds the object a construction allocates to the receiver of the class's initialiser, but only where the initialiser takes no argument of its own. An initialiser that is HANDED an argument by the caller is a handover the engine does not model yet, and binding the receiver there would make the initialiser's parameter -- which the engine treats as a trust boundary -- the origin of every read of a member the field wrote, so a member holding a constant would be reported. Measured: a program whose constructor takes the inner object as an argument, and in which the environment value is written into the member of that inner object, is NOT reported -- in TypeScript and in Python alike. The same program is also not reported in the state before this round, so the gap was already there; what this round had to avoid is a NEW false positive on the same shape, and the narrowing is what keeps the constant case silent.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
