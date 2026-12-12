# Support status - 11-resource-lifecycle

**The question is whether the fact that decides the report lives somewhere the analysis can reach.**

Three shapes, three different places for the deciding fact:

- **The null comes from the callee.** A method returns null on one path, and the caller
  dereferences the result. The null is not in a parameter and not in a field: it exists only
  in the callee's own control flow.
- **The collection refers to itself.** The receiver and the argument of the call are the same
  collection. The deciding fact is an ALIAS, and it has to be tracked: `a = list; b = list;
  a.addAll(b);` is the same defect as `list.addAll(list)`, and a syntactic rule sees only the
  second one.
- **The allocation's size is unbounded.** A byte array of attacker-chosen length is the same
  defect as an ArrayList of attacker-chosen length, and CWE-789 is the class that names it.

## What the measurement says

The null from the callee is caught. The self-reference is caught, through the aliasing fact
rather than through the syntax.

The allocation is caught by CWE-789 -- but only since r45. The rule's sink family names the
CONSTRUCTOR calls that take a size (`new ArrayList<>(n)`), and a family entry is matched
against a call's callee signature. An array allocation is not a call: the TAC states it as a
NEWARRAY instruction whose size lives in `lhs1`. So the family could not match it, and
`new byte[size]` -- the most common unbounded allocation in Java -- was invisible to the rule
even though the rule's own contract named it.

## The case this corpus does NOT measure

The deferred-release rule (CWE-772) fires on a DEFERRED call, and only the Go and Python front
ends mark one, so a Java fixture cannot reach it. A Go fixture cannot be measured here either:
the scanner resolves a Go file's imports from the build's export data and reports the file as
not part of an open project, so the fixture is never parsed. The case was removed rather than
kept: a case that measures nothing is worse than no case, because its "pass" is vacuous.

## Measured

- True positives: **TP 4/4**
- True negatives: **TN 3/3**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

none

## Known limitations

- **The deferred-release rule cannot be measured in this corpus.** It fires on a DEFERRED call, which only the Go and Python front ends mark, and a Go file needs a Go project to be parsed at all.
- **The collection self-reference is LOCAL aliasing only.** The alias is tracked through the assignments inside the function; a collection reached through a field load is a different object and is not recognised.
- **The unbounded-allocation rule reads the size's taint, not its value.** A size that is bounded by a CONSTANT the program chose is not reported; a size that is bounded by a value the program computed (`Math.min(size, 100)`) is reported, because the rule has no range for the computed value at that site.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
