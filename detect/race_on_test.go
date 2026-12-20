//go:build race

package detect

// raceEnabled lets the randomised scan comparisons run fewer trials under
// the race detector, which slows them many-fold and finds nothing in them
// a plain run would not: each GrowingScan belongs to one goroutine.
const raceEnabled = true
