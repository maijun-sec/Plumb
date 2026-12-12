# Support status - 16-keyed-entry-value

**The question is whether the value of a keyed entry survives the container it was written into.**

A map holds its entries in its own STATE rather than along an expression edge. A value written into
one and read back out of the other travels through the container: the write puts it in, the read
takes it out, and nothing in the program connects the two except the container itself.

The interesting part is that the same program is spelled four ways, and the spellings are not
cosmetic:

- Java says `put` -- `entries.put("k", value)` then `entries.get("k")`.
- TypeScript and JavaScript say `set` -- `entries.set('k', value)` then `entries.get('k')`.
- Python says neither: there an entry is a SUBSCRIPT -- `entries['k'] = value` then
  `entries['k']`.

This category measures the capability across those four spellings: the value has to come back out
of the container, whichever way the program says it went in.

## What the engine does

A container that holds a tainted value is itself tainted, and a read out of it hands that taint
back. That is a two-direction rule, and it lives in the accumulator catalogue: a MUTATOR is a call
that writes a tainted argument into the receiver's state, and an ACCUMULATOR READ is a call that
returns the receiver's accumulated state. The catalogue is keyed by the callee signature, and the
two directions have to agree about which calls they are.

The map family listed `put`, `putAll`, `add` and `set_item` -- and not `set`. So a JavaScript
`Map.set(k, v)` and a PHP `$map[$k] = $v` were not writes: the container stayed clean, and the read
that fetched the value back out of it read a clean container. The program was correct and the
engine could not see it.

The points-to solver has the same spelling gap one layer down, and it is worth naming because the
two layers are independent. The solver models a container's entries as CELLS, and a cell's identity
is the pair (object, key) -- but the key's SHAPE decides which kind of cell it is. A `set` whose
key is an INDEX is a list's cell; a `set` whose key is a STRING is a map's cell. The solver read
every `set` as the first kind, so the entry a map wrote was written into a cell the map's `get`
never read.

Neither layer alone is the whole answer. The catalogue is what carries the taint from the write to
the read, and the solver is what tells the two apart when both are present.

## What the measurement says

All four true positives are found, and all four true negatives stay silent: **TP 4/4, TN 4/4**.

The two spellings that already worked -- Java's `put` and Python's subscript -- are kept in the
category as controls. A fix that recognised one new spelling could easily have cost the other two,
and a category that only measured what was broken would not have noticed.

One limitation is recorded, and it is measured rather than assumed: the taint of a map is the MAP's,
not the entry's, so a program that writes an untrusted value into ONE entry and reads a DIFFERENT
entry of the same map is reported. The engine carries the taint at the level of the container -- a
mutator puts the value into the receiver's state and a read out of the receiver hands that state
back -- so every entry of a map that took an untrusted value is untrusted. The same program in Java,
whose `put` spelling the engine already knew, was reported in the state before this round as well;
what this round changed is that `set` is a write at all, so the map holds the value, and the
conservatism that was always there now applies to that spelling too.

## Measured

- True positives: **TP 4/4**
- True negatives: **TN 4/4**
- Scan mode: directory, callgraph strategy: `global`.

## Outstanding cases

none

## Known limitations

- **A map's taint is the map's, not the entry's.** A program that writes an untrusted value into ONE entry of a map and reads a DIFFERENT entry of the same map is reported. The engine carries the taint at the level of the CONTAINER: a mutator puts the value into the receiver's state, and a read out of the receiver hands that state back, so a read cannot tell which entry it is reading -- every entry of a map that took an untrusted value is untrusted. Measured: the same program in Java, whose `put` spelling the engine already knew, is reported in the state before this round as well -- what this round changed is that `set` is now a write at all, so the map holds the value, and the conservatism that was always there now applies to that spelling too. The finding is still correct where it is reported, because the map really did take the untrusted value; the engine cannot say WHICH entry carries it.

Full per-case detail: `RESULT.json`. Expectations: `EXPECTATIONS.json`.
