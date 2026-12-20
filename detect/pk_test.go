package detect

import (
	"regexp"
	"strings"
	"testing"
)

func TestTruncatedPrivateKeyIsStillAKey(t *testing.T) {
	line := pemBodyLine()
	body := line + "\n" + line + "\n"

	rs := Default()
	count := func(s string) int {
		n := 0
		for _, sp := range rs.Scan([]byte(s)) {
			if sp.Class == ClassPrivateKey {
				n++
			}
		}
		return n
	}
	found := func(s string) bool { return count(s) > 0 }

	t.Run("caught", func(t *testing.T) {
		cases := map[string]string{
			"complete block":             pemHeader("RSA ") + "\n" + body + pemFooter("RSA "),
			"no END line":                pemHeader("RSA ") + "\n" + body,
			"no END, EC":                 pemHeader("EC ") + "\n" + body,
			"no END, OPENSSH":            pemHeader("OPENSSH ") + "\n" + body,
			"no END, unqualified":        pemHeader("") + "\n" + body,
			"no END, PGP BLOCK":          pemBlockHeader("PGP ") + "\n" + body,
			"CRLF line endings":          pemHeader("RSA ") + "\r\n" + line + "\r\n" + line + "\r\n",
			"no END, breaks written out": `{"key":"` + pemHeader("RSA ") + `\n` + line + `\n` + line + `\n`,
			"surrounded by other text":   "here it is:\n" + pemHeader("RSA ") + "\n" + body + "\nthanks",
		}
		for name, in := range cases {
			if !found(in) {
				t.Errorf("%s: a private key went undetected", name)
			}
		}
	})

	t.Run("not a key, and must stay quiet", func(t *testing.T) {
		// The bare header is what somebody writing about keys types, including
		// this file. Flagging it fires on the people most likely to be
		// discussing key handling.
		cases := map[string]string{
			"bare header":        pemHeader("RSA "),
			"header and a blank": pemHeader("RSA ") + "\n\n",
			// With no END line. A documentation example that shows the
			// header and an ellipsis must not read as a key; one that shows
			// BEGIN...END around an ellipsis is matched by the complete-block
			// rule and always has been, which is its own choice and not this
			// rule's business.
			"header and an ellipsis, unterminated": pemHeader("RSA ") + "\n...\n",
			"header, one short line":               pemHeader("RSA ") + "\nshort\n",
			"header, one long line":                pemHeader("RSA ") + "\n" + line + "\n",
			// Short lines that are base64-shaped. Without a minimum length the
			// rule fires on any two word-like lines under a header, which is
			// what a redacted example in a runbook looks like.
			"header, short base64-ish lines": pemHeader("RSA ") + "\nabc\ndef\n",
			"header, placeholder lines":      pemHeader("RSA ") + "\nYOURKEY\nHERE\n",
			"prose about keys":               "Never commit a file containing a PRIVATE" + " KEY to the repository.",
			"a public key":                   "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ user@host",
		}
		for name, in := range cases {
			if found(in) {
				t.Errorf("%s: reported a private key where there is none", name)
			}
		}
	})

	t.Run("a complete block is reported once", func(t *testing.T) {
		// Both rules match a complete block. Overlap resolution must leave one
		// finding, or a single key is counted twice in a receipt.
		in := pemHeader("RSA ") + "\n" + body + pemFooter("RSA ")
		if n := count(in); n != 1 {
			t.Errorf("a complete block produced %d private-key findings, want 1", n)
		}
	})
}

// The block rule took a header, anything at all, and a closing line. It
// now takes a header, a body that is a key's, and a closing line — so
// every form a real key arrives in has to be written down here, because a
// narrower rule that lost one of them would be a worse rule.
func TestAPrivateKeyBlockIsAHeaderAKeyShapedBodyAndAClosingLine(t *testing.T) {
	rs := Default()
	blocks := func(s string) []Span {
		var out []Span
		for _, sp := range rs.Scan([]byte(s)) {
			if sp.Class == ClassPrivateKey {
				out = append(out, sp)
			}
		}
		return out
	}
	line := pemBodyLine()
	short := "MIIEvQIBADANBgkqhkiG9w0BAQEF"
	lines := func(l string, n int, sep string) string {
		out := ""
		for i := 0; i < n; i++ {
			out += l + sep
		}
		return out
	}
	head, foot := pemHeader("RSA "), pemFooter("RSA ")

	t.Run("a key, in each form one arrives in", func(t *testing.T) {
		for name, in := range map[string]string{
			"as the file has it":                  head + "\n" + lines(line, 6, "\n") + "tail=\n" + foot,
			"a body of one short line":            fakePEMBlock("RSA "),
			"short body lines throughout":         head + "\n" + lines(short, 60, "\n") + foot,
			"CRLF line endings":                   head + "\r\n" + lines(line, 4, "\r\n") + foot,
			"bare CR line endings":                head + "\r" + lines(line, 4, "\r") + foot,
			"line breaks written out, as in JSON": `{"key":"` + head + `\n` + lines(line, 4, `\n`) + foot + `\n"}`,
			"CRLF written out":                    head + `\r\n` + lines(line, 4, `\r\n`) + foot,
			"on one line, spaces for breaks":      head + " " + lines(line, 4, " ") + foot,
			"on one line, nothing between":        head + lines(line, 4, "") + foot,
			"indented, as in YAML":                "key: |\n    " + head + "\n" + lines("    "+line, 4, "\n") + "    " + foot,
			"split across string literals":        `"` + head + `\n" +` + "\n" + lines(`    "`+line+`\n" +`, 4, "\n") + `    "` + foot + `"`,
			"a blank line before the closing one": head + "\n" + lines(line, 3, "\n") + "\n" + foot,
			"unqualified":                         pemHeader("") + "\n" + lines(line, 3, "\n") + pemFooter(""),
			"EC":                                  pemHeader("EC ") + "\n" + lines(line, 3, "\n") + pemFooter("EC "),
			"DSA":                                 pemHeader("DSA ") + "\n" + lines(line, 3, "\n") + pemFooter("DSA "),
			"OPENSSH":                             pemHeader("OPENSSH ") + "\n" + lines(line, 3, "\n") + pemFooter("OPENSSH "),
			"encrypted, with its two fields":      head + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n" + lines(line, 3, "\n") + foot,
			"encrypted, fields written out":       head + `\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF\n\n` + lines(line, 3, `\n`) + foot,
			"PGP armour, with fields and a checksum": pemBlockHeader("PGP ") + "\nVersion: GnuPG v2\nComment: made for a test\n\n" +
				lines(line, 3, "\n") + "=AbCd\n" + pemBlockFooter("PGP "),
		} {
			got := blocks(in)
			if len(got) != 1 {
				t.Errorf("%s: %d private-key findings, want 1", name, len(got))
				continue
			}
			// The whole block, from the first dash to the last.
			if v := got[0].Value; !strings.HasPrefix(v, "-----BEGIN") || !strings.HasSuffix(v, "KEY-----") && !strings.HasSuffix(v, "BLOCK-----") {
				t.Errorf("%s: the finding is not the whole block: %q...%q", name, v[:min(20, len(v))], v[max(0, len(v)-20):])
			}
		}
	})

	t.Run("not a key", func(t *testing.T) {
		for name, in := range map[string]string{
			"both lines quoted in a sentence":       "A PEM file opens with " + head + " and closes with " + foot + ".",
			"a page of prose between quoted lines":  head + " is the first line. Then comes the body, which is base64, sixty-four characters to a line.\nAfter the body: " + foot,
			"an ellipsis for a body":                head + "\n...\n" + foot,
			"a placeholder in angle brackets":       head + "\n<your key here>\n" + foot,
			"no body at all":                        head + "\n" + foot,
			"words for a body, on one line":         head + " and then the base64 and then " + foot,
			"a sentence on the line after":          head + "\nis what the first line looks like, and\n" + foot + "\nis the last.",
			"a field that is not one a key carries": head + "\nSubject: hello\n\n" + lines(line, 1, "\n") + foot,
		} {
			if got := blocks(in); len(got) != 0 {
				t.Errorf("%s: reported as a private key: %q", name, got[0].Value[:min(60, len(got[0].Value))])
			}
		}
	})

	// A stream is held for as long as this rule could still match. After a
	// header that has to end: at the first thing that is not a key's.
	t.Run("what may follow a header", func(t *testing.T) {
		re := regexp.MustCompile(`^(?:` + privateKeyBlock + `)$`)
		closes := func(prefix string) bool {
			// Could this prefix be finished into a block? Tried with the
			// ways a block can go on from here.
			for _, rest := range []string{foot, "\n" + foot, line + "\n" + foot, "\n" + line + "\n" + foot} {
				if re.MatchString(prefix + rest) {
					return true
				}
			}
			return false
		}
		if !closes(head+"\n"+line) || !closes(head+"\n"+short+"\n"+short) {
			t.Fatal("a key under way is not recognised as one that could complete")
		}
		for name, prefix := range map[string]string{
			"prose on the header's own line": head + " is how it starts, ",
			"a sentence on the next line":    head + "\nThe body follows ",
			"an ellipsis":                    head + "\n...",
			"punctuation":                    head + ".",
		} {
			if closes(prefix) {
				t.Errorf("%s: could still be completed into a key, so a stream is held", name)
			}
		}
	})
}
