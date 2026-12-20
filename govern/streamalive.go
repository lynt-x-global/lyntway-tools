package govern

import (
	"regexp"

	"github.com/lynt-x-global/lyntway-tools/detect"
)

// Whether a rule could still match text that has not finished arriving.
//
// # What was wrong
//
// A stream stops releasing where a refused class might begin, and the test
// for "might begin" was that one of the rule's literal markers appeared:
// "PRIVATE KEY", "sk-", "eyJ", "://". A marker is what a match cannot do
// without. It is not a match beginning, and nothing ever asked again. So a
// reply that mentioned the BEGIN PRIVATE KEY line in a sentence, or used
// the word "task-based", stopped flowing at that word and delivered
// everything after it in one piece when the stream ended — or, past
// MaxStreamBuffer, was cut as unresolved over a sentence about keys.
//
// # What is asked instead
//
// Whether the rule, having read what has arrived, could still go on to
// match: the rule's own program run a character at a time, keeping every
// position it could be in. When no position is left, no continuation of
// the text can make a match that began there, and the marker was only a
// word. The program runner lives in detect (underway.go), which needs it
// to scan a growing buffer without rescanning all of it.
//
// It errs one way. An assertion that depends on a character which has not
// arrived is taken as satisfied, a pattern that cannot be compiled is
// taken as always able to match, and nothing is given up when an earlier
// alternative has already matched. Each of those holds text a moment
// longer than a perfect answer would; none releases text that could still
// become part of a match.
//
// # Where release stops
//
// At the place the match would begin, not at the marker. They are the
// same for "sk-" and differ for a key block, whose marker comes after
// "-----BEGIN RSA ": stopping at the marker let the opening of the header
// go, after which what was held could never match anything, because the
// rule needs the opening it no longer had.

// MatchUnderWay answers, for one pattern and text that is still arriving,
// whether a match has begun that could still complete.
//
// It is the same question a StreamGovernor asks of its rules, made
// available to the one other place that releases a reply in pieces: the
// device agent, which has its own governor because what it does with a
// reply differs, and which answered this by looking for a marker in the
// text — the answer that held, and there ended, every reply that
// mentioned a key file.
type MatchUnderWay = detect.MatchUnderWay

// FollowPattern starts following a pattern. Nil means the pattern could
// not be followed, and the caller has to decide what it does without an
// answer.
func FollowPattern(pattern *regexp.Regexp) *MatchUnderWay {
	return detect.FollowPattern(pattern)
}

// followPattern is FollowPattern, replaceable so a test can give the
// governor a pattern that cannot be followed.
var followPattern = FollowPattern
