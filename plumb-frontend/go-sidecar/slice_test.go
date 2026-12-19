package main

// Tests for the slice expression's THIRD index.
//
// A slice expression has up to three bounds: `v[low:high:max]`. The third
// one caps the slice's capacity, and Go EVALUATES it -- so a call inside it
// is a call, and a sink it names is a sink.
//
// The third bound used to be dropped on the floor. The translator read the
// collection and the first two bounds and never looked at `expression.Max`,
// so the bound's expression was never lowered: the calls inside it were not
// in the IR AT ALL. A sink that only appeared there was never reported, and
// the scan finished reporting success over a program it had only half read.

import "testing"

// The source the three tests share.
//
// `bounded` is a package-level function, so the call inside the third index
// is a call to a function of this package -- the shape the engine can see
// best. `sliced` takes the three-index form.
const sliceSource = `
package sample

func bounded(v []byte) int {
	return len(v)
}

func two(v []byte) []byte {
	return v[0:2]
}

func three(v []byte) []byte {
	return v[0:2:bounded(v)]
}
`

// TestTheThirdIndexOfASliceIsEvaluated pins the fix for the dropped bound.
//
// The bound's expression was never lowered, so the call inside it never
// reached the IR. The bound is now passed as a fourth argument, which means
// the call inside it is a CALL like any other.
func TestTheThirdIndexOfASliceIsEvaluated(t *testing.T) {
	functions := translateSource(t, sliceSource)

	three := functionNamed(t, functions, "three")

	calls := callsTo(three, "sample.bounded/1")
	if len(calls) != 1 {
		t.Fatalf("the call inside the third index is in the IR %d times, want exactly 1: "+
			"a bound that is never evaluated takes the sink inside it with it",
			len(calls))
	}
}

// TestTheSliceCarriesItsThirdBound pins the shape of the lowered call.
//
// The bound is passed as a FOURTH argument, so the value that was computed is
// visible, and the arity says which form the slice had.
func TestTheSliceCarriesItsThirdBound(t *testing.T) {
	functions := translateSource(t, sliceSource)

	three := functionNamed(t, functions, "three")
	two := functionNamed(t, functions, "two")

	threeIndex := callsTo(three, "<go>.slice/4")
	if len(threeIndex) != 1 {
		t.Fatalf("the three-index slice is lowered to `<go>.slice/4` %d times, want exactly 1",
			len(threeIndex))
	}
	if len(threeIndex[0].Args) != 4 {
		t.Errorf("the three-index slice has %d arguments, want 4: the collection, the two"+
			" bounds and the third one", len(threeIndex[0].Args))
	}

	twoIndex := callsTo(two, "<go>.slice/3")
	if len(twoIndex) != 1 {
		t.Fatalf("the two-index slice is lowered to `<go>.slice/3` %d times, want exactly 1",
			len(twoIndex))
	}
}

// TestTheThirdIndexRecordsTheCapacityItCannotCarry pins the receipt.
//
// The bound is evaluated now, so the calls inside it are in the IR. What the
// bound SAYS is not: the TAC's array has a component type and no capacity.
// The loss is recorded, so it is not silent.
func TestTheThirdIndexRecordsTheCapacityItCannotCarry(t *testing.T) {
	functions := translateSource(t, sliceSource)

	three := functionNamed(t, functions, "three")
	two := functionNamed(t, functions, "two")

	drop, ok := dropOf(three, DropGoSliceCapacity)
	if !ok {
		t.Fatalf("the three-index slice recorded no drop, so the capacity it cannot" +
			" carry is lost silently")
	}
	if drop.Impact != ImpactValue {
		t.Errorf("the drop's impact is %q, want %q: one value became unknown, and the"+
			" function still computes the same thing", drop.Impact, ImpactValue)
	}
	if hasDrop(two, DropGoSliceCapacity) {
		t.Errorf("the two-index slice recorded a capacity drop, but it has no third" +
			" index and so no capacity of its own")
	}
}
