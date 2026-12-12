# Support status - 08-alias-field-sensitive

**The question is whether a value's taint survives the trip through a field.**

A field is the cheapest way for a value to leave the place it was read. The program does not
move the value; it stores it and reads it back somewhere else, and the analysis has to carry it
across that gap. Three shapes, each one a hop further:

```java
row.fromUser = request.getParameter("id");   // the write
...                                          // somewhere else
st.executeQuery("... " + row.fromUser);      // the read
```

The three cases in this category are the three shapes that gap can have.

- **Two slots of one object.** The object carries a tainted slot and a clean one. A
  field-insensitive analysis confuses them and reports the clean slot; a field-sensitive one
  does not. This is the case that decides whether the engine can tell two fields apart at all.
- **The write is in another method.** Nothing about the program changed except where the value
  was put. This is the case that decides whether the field survives a call boundary.
- **A chain of hops.** The value goes request -> local -> field of one object -> field of
  another -> sink. Every hop is one step the analysis has to survive, and the receiver of a hop
  is a DIFFERENT variable each time.

## What the engine does

The engine keeps three views of a field, and each answers a different question.

- The **coarse** view is per function and keyed by the receiver's NAME and the field's name.
  It answers "was this variable's field written with something tainted, in this function?".
- The **location-sensitive** view is keyed by the OBJECT the receiver holds, so two objects
  reached through the same name stay apart. It answers "was THIS object's field written?".
- The **class-level** view is keyed by the CLASS and the field, and it is the only one that
  crosses a function boundary.

## What the measurement says

The same-method hop works. The cross-method hop does not, and the reason is in the IR rather
than in the tracker: the TAC states `t_t1 = this.FieldAcrossMethods.row` with **no type on the
destination**, so the receiver of the field store carries no class identity. The class-level
table is keyed by that identity, so there is no key to write and nothing for the reader in
another method to find.

The chain of hops breaks for the other reason: the coarse table is keyed by the receiver's
NAME, and the receiver of the second hop is the temporary that holds the loaded field, not the
local that was written to.

Both are consequences of the same missing fact -- **which object the receiver holds** -- which
is why the next step for this category is in the IR, not in the tracker.

## Measured

- True positives: **TP 1/3**
- True negatives: **TN 3/3**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

`across-methods-tainted-slot`, `hops-input`

## Known limitations

- **A field of another object, written in one method and read in another, is not reported.** The TAC states the FIELDLOAD's destination without a type, so the receiver of the write carries no class identity and the class-level tracker has no key to write. A field of the enclosing class (`this.f`) does cross the boundary: the receiver's type is the enclosing class, and the key is written.
- **Two field hops do not carry the taint.** The per-function tracker is keyed by the receiver's NAME, and the receiver of the second hop is the temporary that holds the loaded field.
- **The class-level answer names the CLASS, not the object.** Two instances of one class share the key. The location-sensitive answer is consulted first, so an object the engine can resolve is judged on its own state; the class-level answer is the fallback for the objects it cannot resolve.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
