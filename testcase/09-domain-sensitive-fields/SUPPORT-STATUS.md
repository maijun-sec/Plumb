# Support status - 09-domain-sensitive-fields

**The question is whether the range domain answers the question the USE asks, or the question the DECLARATION asks.**

A number can mean different things at different places. The same field can be the length of
one array and the index into another; the same expression can be a byte multiplication and an
int multiplication; the same array access can take its index from a parameter or from a
constant. An analysis that keeps one range per variable answers the declaration's question, and
the answer is wrong at the use.

## The three pairs

- **One field, two roles.** The field holds a constant, so both uses are decidable. The two
  methods differ by one term of arithmetic (`count - 1` against `count`), and the two answers
  differ in kind: one access is in range, the other is one past the end.
- **One expression, two types.** Two ints can overflow; two bytes cannot leave the int range,
  because the product of two bytes is at most 127 * 127. Only the declared type tells them
  apart.
- **One access, two index origins.** The same `arr[...]` on the same array, with the index
  coming from a parameter and from a constant.

## What the engine does

The engine knows an array's length from the allocation: `new String[2]` gives the array a
length of 2, and a constant index against that array is decided without a report. The
constant-index case passes.

The field's constant does not survive. The TAC states the initializer where it belongs --
`<init>` writes `count = 2` and then `this.count = count` -- but the range table is built per
function, so the function that reads the field does not see the value the constructor wrote.

A byte multiplication is judged against the BYTE range, not the int range the promotion would
give it. That is deliberate: the underflow rule has always judged a byte arithmetic against
the byte's range, and the truncations a narrow destination can suffer are only visible that
way. This category records the trade-off rather than the defect.

## What the measurement says

- `constant-index` passes: the array's length is known and the constant index is in range.
- `field-index-out-of-range` passes: the index is one past the end and is reported.
- `field-index-in-range` does not: the field's constant is not visible, so the access looks
  unbounded and is reported.
- `byte-product` does not: the byte range is the bound the rule uses.

The two failures are different in kind. The first is a missing fact (the constructor's write);
the second is a trade-off the repository has already made on purpose.

## Measured

- True positives: **TP 3/3**
- True negatives: **TN 1/3**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

`field-index-in-range`, `byte-product`

## Known limitations

- **A field's constant initializer is not visible outside the function that reads it.** The TAC states the write in `<init>`, and the range table is per function, so `private int count = 2;` does not bound the reads of `count` in another method.
- **A byte, short or char arithmetic is judged against the NARROW type's range.** Java promotes those operands to int, so the product of two bytes always fits an int, but the rule uses the operand's type as the bound. This is deliberate -- the truncations a narrow destination suffers are only visible that way -- and it costs precision on every narrow arithmetic.
- **A range is one interval per variable, not one per use.** Two roles of the same field cannot both be answered by a single interval.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
