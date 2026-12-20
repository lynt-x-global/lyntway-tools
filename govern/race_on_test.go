//go:build race

package govern

// raceEnabled is true under the race detector. See walkStep, and the trial
// counts of the randomised stream comparisons in streamlinear_test.go, for
// what it changes.
const raceEnabled = true
