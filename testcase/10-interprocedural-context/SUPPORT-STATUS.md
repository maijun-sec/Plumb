# Support status - 10-interprocedural-context

**The question is what the caller can learn about the callee.**

Interprocedural analysis is a question about information crossing a call. There are several
kinds of information, and they are not equally hard:

- **The return value.** The callee hands something back. The engine summarises the callee and
  the caller reads the summary, so a callee that returns its input carries the taint back and
  a callee that returns a constant carries nothing.
- **A trust boundary crossed inside the callee.** The caller cannot see the crossing -- it
  happens in another method -- so the caller has to learn it from the callee's summary. This
  is the same mechanism as the return value, applied to the fact "this value is clean".
- **What the callee does depends on the CALLER.** The same method is safe when a flag is on
  and unsafe when it is off. An analysis that gives every call site the same answer for the
  callee has to choose, and either way one of the two call sites is wrong.

## What the measurement says

The first two work. A callee that returns its input carries the taint to the sink; a callee
that returns a constant does not; and a trust boundary crossed inside the callee is honoured
as well as one crossed in the caller.

The third does not, and it cannot work without a change of kind: the callee is analysed ONCE,
without the caller's state, so the call site that turns the cleaning on and the call site that
leaves it off get the same answer. The measurement shows which way it falls: the call site
that leaves the flag off is NOT reported.

## Measured

- True positives: **TP 2/3**
- True negatives: **TN 4/4**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

`caller-sets-flag-off`

## Known limitations

- **A callee whose behaviour depends on a flag the CALLER set is analysed once.** The analysis is context-insensitive: the same summary answers every call site, so the call site that turns a mitigation off is missed and the call site that turns it on is safe only by accident.
- **The caller's state is not part of the callee's summary.** What the caller knows about the callee's ARGUMENTS is carried; what the caller has DONE to the callee is not.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
