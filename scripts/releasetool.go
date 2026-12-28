//go:build ignore

// releasetool writes the release archives and the SBOM for lyntway-tools,
// byte for byte the same on any machine that builds the same commit with the
// same Go.
//
// It exists because the archives were not reproducible and the binaries
// inside them were. Rebuilding 0.9.0 from the same code matched every binary
// and missed every archive checksum: tar records each file's mtime, owner and
// group, gzip records a timestamp of its own, and macOS's bsdtar and GNU tar
// lay out the same files differently. So SHA256SUMS identified a download and
// proved nothing about where it came from. Packing with the standard library
// fixes every one of those fields, and Go's compressor is the same code on
// every host, which zlib is not — distributions ship different zlib builds
// whose output differs for identical input.
//
// It is a single file behind an ignore tag, run with `go run`, so it is not a
// package of either module: it adds nothing to the binaries, nothing to
// `go test ./...`, and no dependency to the module whose zero-dependency
// claim is made to security reviewers.
//
// Usage:
//
//	go run scripts/releasetool.go tar  <out.tar.gz> <unix-mtime> <dir> <member>...
//	go run scripts/releasetool.go zip  <out.zip>    <unix-mtime> <dir> <member>...
//	go run scripts/releasetool.go sbom <out.spdx.json> <version> <unix-mtime> <dist-dir>
//	go run scripts/releasetool.go machocmp <signed> <unsigned>
//	go run scripts/releasetool.go pecmp <signed> <unsigned>
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/macho"
	bin "encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "tar", "zip":
		if len(os.Args) < 6 {
			usage()
		}
		var mtime time.Time
		if mtime, err = parseEpoch(os.Args[3]); err == nil {
			if os.Args[1] == "tar" {
				err = writeTar(os.Args[2], mtime, os.Args[4], os.Args[5:])
			} else {
				err = writeZip(os.Args[2], mtime, os.Args[4], os.Args[5:])
			}
		}
	case "sbom":
		if len(os.Args) != 6 {
			usage()
		}
		var mtime time.Time
		if mtime, err = parseEpoch(os.Args[4]); err == nil {
			err = writeSBOM(os.Args[2], os.Args[3], mtime, os.Args[5])
		}
	case "machocmp":
		if len(os.Args) != 4 {
			usage()
		}
		err = machoSameCode(os.Args[2], os.Args[3])
	case "pecmp":
		if len(os.Args) != 4 {
			usage()
		}
		err = peSameCode(os.Args[2], os.Args[3])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasetool:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  releasetool tar  <out.tar.gz> <unix-mtime> <dir> <member>...
  releasetool zip  <out.zip>    <unix-mtime> <dir> <member>...
  releasetool sbom <out.spdx.json> <version> <unix-mtime> <dist-dir>
  releasetool machocmp <signed> <unsigned>
  releasetool pecmp <signed> <unsigned>`)
	os.Exit(2)
}

func parseEpoch(s string) (time.Time, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("mtime %q is not a unix time", s)
	}
	// A zip's DOS timestamp cannot say anything before 1980. An earlier
	// value would be clamped on one format and not the other, and the two
	// archives of one release would disagree about when it was made.
	if n < 315532800 {
		return time.Time{}, fmt.Errorf("mtime %d is before 1980, which a zip cannot record", n)
	}
	return time.Unix(n, 0).UTC(), nil
}

// archiveDocuments are the only members that are not programs: the licence
// and the third-party notices, which BSD-3 (Go's own licence) asks to travel
// with a binary distribution. Named exactly, so that anything else in an
// archive is still treated as a binary and still has to prove it is one.
var archiveDocuments = map[string]bool{"LICENSE": true, "THIRD_PARTY_NOTICES.md": true}

// memberMode is 0755 for a program and 0644 for a document: a licence file
// that arrives executable is a small thing that reads as carelessness in the
// one place a reviewer looks for care.
func memberMode(name string) int64 {
	if archiveDocuments[name] {
		return 0o644
	}
	return 0o755
}

// member returns the file's bytes after checking it is a plain file named
// by a bare name. Archives are flat: a wrapping directory breaks the
// Homebrew formula's bin.install and the npm installer's lookup.
func member(dir, name string) ([]byte, error) {
	if name != filepath.Base(name) || name == "." || name == ".." {
		return nil, fmt.Errorf("member %q is not a bare file name; archives are flat", name)
	}
	fi, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("member %q is not a regular file", name)
	}
	return os.ReadFile(filepath.Join(dir, name))
}

// writeTar writes a gzipped ustar archive whose every header field is fixed
// by its arguments: no owner names, ids zero, one mtime, mode 0755 (0644 for
// the documents in archiveDocuments). Members
// are written in the order given, which the caller fixes, rather than in
// directory order, which the filesystem fixes.
func writeTar(out string, mtime time.Time, dir string, names []string) error {
	var buf bytes.Buffer
	// No name, no timestamp, and Go always writes OS=unknown: nothing in the
	// gzip header varies with the machine or the moment.
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	for _, name := range names {
		body, err := member(dir, name)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Size:     int64(len(body)),
			Mode:     memberMode(name),
			ModTime:  mtime,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(body); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644)
}

func writeZip(out string, mtime time.Time, dir string, names []string) error {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(w, flate.BestCompression)
	})
	for _, name := range names {
		body, err := member(dir, name)
		if err != nil {
			return err
		}
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: mtime}
		// The executable bit means nothing to Windows and is kept anyway:
		// the zip is unpacked on macOS and Linux by people moving a
		// Windows build around, and a file that arrives without it reads
		// as a broken release.
		hdr.SetMode(os.FileMode(memberMode(name)))
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644)
}

// ── SBOM ────────────────────────────────────────────────────────────────

// The SBOM is SPDX 2.3, written from what the binaries say about
// themselves — the build information Go embeds in every executable — and not
// from go.mod. go.mod is what was asked for; the build information is what
// was linked. For this module they agree on "no third-party code at all",
// and the document is where a reader can check that without trusting either
// us or our CI.
//
// A dependency, if one ever appears, is listed rather than refused: refusing
// is CI's job (the zero-dependency check), and an SBOM that cannot describe
// a dependency would hide exactly the thing it exists to show.

type spdxDoc struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreation       `json:"creationInfo"`
	Comment           string             `json:"comment,omitempty"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	SPDXID                string         `json:"SPDXID"`
	Name                  string         `json:"name"`
	VersionInfo           string         `json:"versionInfo,omitempty"`
	Supplier              string         `json:"supplier,omitempty"`
	DownloadLocation      string         `json:"downloadLocation"`
	FilesAnalyzed         bool           `json:"filesAnalyzed"`
	Checksums             []spdxChecksum `json:"checksums,omitempty"`
	LicenseConcluded      string         `json:"licenseConcluded"`
	LicenseDeclared       string         `json:"licenseDeclared"`
	CopyrightText         string         `json:"copyrightText"`
	PrimaryPackagePurpose string         `json:"primaryPackagePurpose,omitempty"`
	ExternalRefs          []spdxRef      `json:"externalRefs,omitempty"`
	Comment               string         `json:"comment,omitempty"`
}

type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type spdxRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

const (
	repoURL    = "https://github.com/lynt-x-global/lyntway-tools"
	modulePath = "github.com/lynt-x-global/lyntway-tools"
	supplier   = "Organization: Lynt-X Global"
)

var archiveName = regexp.MustCompile(`^lyntway_(.+)_([a-z0-9]+)_([a-z0-9]+)\.(tar\.gz|zip)$`)

// SPDX identifiers allow letters, digits, '.' and '-' only.
var spdxUnsafe = regexp.MustCompile(`[^A-Za-z0-9.-]`)

func spdxID(parts ...string) string {
	return "SPDXRef-" + spdxUnsafe.ReplaceAllString(strings.Join(parts, "-"), "-")
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type binary struct {
	name string
	body []byte
}

func readArchive(path string) ([]binary, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []binary
	if strings.HasSuffix(path, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			body, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				return nil, err
			}
			out = append(out, binary{f.Name, body})
		}
		return out, nil
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		out = append(out, binary{hdr.Name, body})
	}
	return out, nil
}

func writeSBOM(out, version string, created time.Time, dist string) error {
	entries, err := os.ReadDir(dist)
	if err != nil {
		return err
	}
	var archives []string
	for _, e := range entries {
		if m := archiveName.FindStringSubmatch(e.Name()); m != nil && m[1] == version {
			archives = append(archives, e.Name())
		}
	}
	if len(archives) == 0 {
		return fmt.Errorf("no lyntway_%s_* archives in %s", version, dist)
	}
	sort.Strings(archives)

	sums, err := os.ReadFile(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		return fmt.Errorf("the SBOM names the release by its SHA256SUMS, and there is none: %w", err)
	}

	tag := "v" + version
	moduleID := spdxID("Module", modulePath)
	doc := spdxDoc{
		SPDXVersion: "SPDX-2.3",
		DataLicense: "CC0-1.0",
		SPDXID:      "SPDXRef-DOCUMENT",
		Name:        "lyntway-tools-" + version,
		// Unique per release content, and the same on every rebuild of it:
		// a random namespace would make two identical builds disagree.
		DocumentNamespace: repoURL + "/spdx/" + tag + "-" + sha256hex(sums)[:16],
		CreationInfo: spdxCreation{
			// The source date, not the wall clock, so the document is as
			// reproducible as the archives it describes.
			Created:  created.Format(time.RFC3339),
			Creators: []string{supplier, "Tool: lyntway-releasetool"},
		},
		Comment: "Generated from the Go build information embedded in each binary " +
			"(the same data `go version -m` prints). Every binary is statically linked; " +
			"a package listed as STATIC_LINK is compiled into it.",
	}

	doc.Packages = append(doc.Packages, spdxPackage{
		SPDXID:                moduleID,
		Name:                  modulePath,
		VersionInfo:           tag,
		Supplier:              supplier,
		DownloadLocation:      "git+" + repoURL + ".git@" + tag,
		LicenseConcluded:      "Apache-2.0",
		LicenseDeclared:       "Apache-2.0",
		CopyrightText:         "NOASSERTION",
		PrimaryPackagePurpose: "SOURCE",
		ExternalRefs: []spdxRef{{"PACKAGE-MANAGER", "purl",
			"pkg:golang/" + modulePath + "@" + tag}},
	})

	// stdlib and any modules, keyed so each appears once however many
	// binaries link it.
	linked := map[string]spdxPackage{}
	var rels []spdxRelationship

	for _, a := range archives {
		m := archiveName.FindStringSubmatch(a)
		goos, goarch := m[2], m[3]
		raw, err := os.ReadFile(filepath.Join(dist, a))
		if err != nil {
			return err
		}
		archiveID := spdxID("Archive", goos, goarch)
		doc.Packages = append(doc.Packages, spdxPackage{
			SPDXID:                archiveID,
			Name:                  a,
			VersionInfo:           tag,
			Supplier:              supplier,
			DownloadLocation:      repoURL + "/releases/download/" + tag + "/" + a,
			Checksums:             []spdxChecksum{{"SHA256", sha256hex(raw)}},
			LicenseConcluded:      "Apache-2.0",
			LicenseDeclared:       "Apache-2.0",
			CopyrightText:         "NOASSERTION",
			PrimaryPackagePurpose: "ARCHIVE",
		})
		rels = append(rels, spdxRelationship{"SPDXRef-DOCUMENT", "DESCRIBES", archiveID})

		bins, err := readArchive(filepath.Join(dist, a))
		if err != nil {
			return fmt.Errorf("%s: %w", a, err)
		}
		for _, b := range bins {
			if archiveDocuments[b.name] {
				// Text, not software: it has no build information to
				// describe, and the archive's own entry already pins its
				// bytes by digest.
				continue
			}
			info, err := buildinfo.Read(bytes.NewReader(b.body))
			if err != nil {
				return fmt.Errorf("%s/%s carries no Go build information, so nothing can be said about what it links: %w", a, b.name, err)
			}
			if info.Main.Path != modulePath {
				return fmt.Errorf("%s/%s was built from %q, not %s", a, b.name, info.Main.Path, modulePath)
			}
			binID := spdxID("Binary", goos, goarch, b.name)
			doc.Packages = append(doc.Packages, spdxPackage{
				SPDXID:                binID,
				Name:                  b.name,
				VersionInfo:           tag,
				Supplier:              supplier,
				DownloadLocation:      "NOASSERTION",
				Checksums:             []spdxChecksum{{"SHA256", sha256hex(b.body)}},
				LicenseConcluded:      "Apache-2.0",
				LicenseDeclared:       "Apache-2.0",
				CopyrightText:         "NOASSERTION",
				PrimaryPackagePurpose: "APPLICATION",
				Comment:               "package " + info.Path + "; " + buildSettings(info),
			})
			rels = append(rels,
				spdxRelationship{archiveID, "CONTAINS", binID},
				spdxRelationship{binID, "GENERATED_FROM", moduleID})

			goVer := strings.TrimPrefix(info.GoVersion, "go")
			stdID := spdxID("stdlib", goVer)
			linked[stdID] = spdxPackage{
				SPDXID:                stdID,
				Name:                  "stdlib",
				VersionInfo:           info.GoVersion,
				Supplier:              "Organization: The Go Authors",
				DownloadLocation:      "https://go.dev/dl/",
				LicenseConcluded:      "BSD-3-Clause",
				LicenseDeclared:       "BSD-3-Clause",
				CopyrightText:         "NOASSERTION",
				PrimaryPackagePurpose: "LIBRARY",
				ExternalRefs:          []spdxRef{{"PACKAGE-MANAGER", "purl", "pkg:golang/stdlib@" + goVer}},
			}
			rels = append(rels, spdxRelationship{binID, "STATIC_LINK", stdID})

			for _, d := range info.Deps {
				if d.Replace != nil {
					d = d.Replace
				}
				id := spdxID("Module", d.Path, d.Version)
				linked[id] = spdxPackage{
					SPDXID:                id,
					Name:                  d.Path,
					VersionInfo:           d.Version,
					DownloadLocation:      "NOASSERTION",
					LicenseConcluded:      "NOASSERTION",
					LicenseDeclared:       "NOASSERTION",
					CopyrightText:         "NOASSERTION",
					PrimaryPackagePurpose: "LIBRARY",
					ExternalRefs: []spdxRef{{"PACKAGE-MANAGER", "purl",
						"pkg:golang/" + d.Path + "@" + d.Version}},
					Comment: "go.sum " + d.Sum,
				}
				rels = append(rels, spdxRelationship{binID, "STATIC_LINK", id})
			}
		}
	}

	ids := make([]string, 0, len(linked))
	for id := range linked {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		doc.Packages = append(doc.Packages, linked[id])
	}
	doc.Relationships = rels

	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(body, '\n'), 0o644)
}

// buildSettings keeps the settings a reader needs to rebuild the binary and
// compare: target, flags, and the commit it says it came from.
func buildSettings(info *debug.BuildInfo) string {
	keep := map[string]bool{"-buildmode": true, "-trimpath": true, "-ldflags": true,
		"CGO_ENABLED": true, "GOOS": true, "GOARCH": true, "GOAMD64": true, "GOARM64": true,
		"vcs": true, "vcs.revision": true, "vcs.time": true, "vcs.modified": true}
	var parts []string
	for _, s := range info.Settings {
		if keep[s.Key] {
			parts = append(parts, s.Key+"="+s.Value)
		}
	}
	return "built with " + info.GoVersion + ", " + strings.Join(parts, " ")
}

// machoSameCode reports whether two Mach-O files are the same program once
// their code signatures are set aside.
//
// A signed macOS binary never matches a rebuild, so the release proves the
// signed one is the reproducible one underneath. `codesign
// --remove-signature` and cmp cannot do it: removal leaves __LINKEDIT's
// recorded size as the signer set it, so a binary and the same binary
// re-signed still differ by three bytes once both are stripped. Signing
// changes exactly three things: the signature at the end of __LINKEDIT,
// __LINKEDIT's sizes, and LC_CODE_SIGNATURE's size. So every load command
// is compared byte for byte except those two, which are compared with their
// sizes set aside; every byte after the load commands is compared up to the
// signature's offset; and that offset must agree. Nothing that runs is
// outside the comparison.
//
// Go's linker signs a darwin/arm64 binary ad hoc and leaves darwin/amd64
// unsigned, so on amd64 signing adds LC_CODE_SIGNATURE rather than
// replacing it: the one difference allowed then is that command, written
// into the zero padding after the others, and the signature appended at the
// end of the file.
func machoSameCode(signed, unsigned string) error {
	a, err := macho.Open(signed)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := macho.Open(unsigned)
	if err != nil {
		return err
	}
	defer b.Close()
	const lcCodeSignature = 0x1d
	isSig := func(f *macho.File, l macho.Load) bool {
		r := l.Raw()
		return len(r) >= 16 && f.ByteOrder.Uint32(r[0:4]) == lcCodeSignature
	}
	loadsA := a.Loads
	added := false
	if len(a.Loads) == len(b.Loads)+1 && isSig(a, a.Loads[len(a.Loads)-1]) {
		loadsA, added = a.Loads[:len(b.Loads)], true
	}
	ha := a.FileHeader
	if added {
		ha.Ncmd--
		ha.Cmdsz -= uint32(len(a.Loads[len(a.Loads)-1].Raw()))
	}
	if ha != b.FileHeader {
		return fmt.Errorf("the Mach-O headers differ")
	}
	if len(loadsA) != len(b.Loads) {
		return fmt.Errorf("%d load commands against %d", len(a.Loads), len(b.Loads))
	}
	sigA, sigB := uint64(0), uint64(0)
	if added {
		r := a.Loads[len(a.Loads)-1].Raw()
		sigA = uint64(a.ByteOrder.Uint32(r[8:12]))
	}
	for i := range loadsA {
		x, y := a.Loads[i].Raw(), b.Loads[i].Raw()
		sx, okx := a.Loads[i].(*macho.Segment)
		sy, oky := b.Loads[i].(*macho.Segment)
		switch {
		case okx && oky && sx.Name == "__LINKEDIT" && sy.Name == "__LINKEDIT":
			if sx.Addr != sy.Addr || sx.Offset != sy.Offset || sx.Maxprot != sy.Maxprot || sx.Prot != sy.Prot || sx.Nsect != sy.Nsect || sx.Flag != sy.Flag {
				return fmt.Errorf("__LINKEDIT is placed differently")
			}
		case len(x) >= 16 && len(y) >= 16 && a.ByteOrder.Uint32(x[0:4]) == lcCodeSignature && b.ByteOrder.Uint32(y[0:4]) == lcCodeSignature:
			sigA, sigB = uint64(a.ByteOrder.Uint32(x[8:12])), uint64(b.ByteOrder.Uint32(y[8:12]))
		default:
			if !bytes.Equal(x, y) {
				return fmt.Errorf("load command %d differs", i)
			}
		}
	}
	fa, err := os.ReadFile(signed)
	if err != nil {
		return err
	}
	fb, err := os.ReadFile(unsigned)
	if err != nil {
		return err
	}
	if sigA == 0 {
		return fmt.Errorf("%s carries no code signature", signed)
	}
	// Where the unsigned file's own content ends: its signature, or, with
	// none, its end.
	endB := sigB
	if added {
		endB = uint64(len(fb))
	}
	if endB == 0 || (!added && sigA != sigB) {
		return fmt.Errorf("the code signatures start at %#x and %#x; they must start at the same place", sigA, sigB)
	}
	// Past the 64-bit header (32 bytes) and the signed file's load commands.
	start := uint64(32) + uint64(a.Cmdsz)
	if sigA > uint64(len(fa)) || endB > sigA || start > endB {
		return fmt.Errorf("the code signature offset %#x does not fit the files", sigA)
	}
	if added {
		// The added command took zero padding in the unsigned file, and the
		// signature may sit past zero padding that aligns it.
		if !allZero(fb[32+uint64(b.Cmdsz):start]) || !allZero(fa[endB:sigA]) {
			return fmt.Errorf("the signature was not added into padding")
		}
	}
	if !bytes.Equal(fa[start:endB], fb[start:endB]) {
		return fmt.Errorf("the code differs")
	}
	return nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// peSameCode reports whether a signed Windows executable is the unsigned one
// with an Authenticode signature added and nothing else changed.
//
// Signing a PE file changes exactly three things: the optional header's
// CheckSum, the Certificate Table entry in its data directories (which says
// where the signature is), and the signature itself, appended at the end of
// the file after zero padding to an eight-byte boundary. So the signed file
// must be the unsigned one byte for byte, those twelve header bytes aside,
// up to the unsigned file's end; the padding must be zero; and the
// Certificate Table must point past it. An unsigned file that already
// carried a signature is refused rather than compared, because then there
// is no "original end" to compare to.
func peSameCode(signed, unsigned string) error {
	s, err := os.ReadFile(signed)
	if err != nil {
		return err
	}
	u, err := os.ReadFile(unsigned)
	if err != nil {
		return err
	}
	ck, dir, err := peFields(u)
	if err != nil {
		return fmt.Errorf("%s: %w", unsigned, err)
	}
	if bin.LittleEndian.Uint64(u[dir:dir+8]) != 0 {
		return fmt.Errorf("%s already carries a certificate table", unsigned)
	}
	ck2, dir2, err := peFields(s)
	if err != nil {
		return fmt.Errorf("%s: %w", signed, err)
	}
	if ck2 != ck || dir2 != dir {
		return fmt.Errorf("the PE headers are laid out differently")
	}
	off := uint64(bin.LittleEndian.Uint32(s[dir : dir+4]))
	size := uint64(bin.LittleEndian.Uint32(s[dir+4 : dir+8]))
	if size == 0 {
		return fmt.Errorf("%s carries no Authenticode signature", signed)
	}
	if off < uint64(len(u)) || off-uint64(len(u)) >= 8 || off+size != uint64(len(s)) {
		return fmt.Errorf("the signature is not appended at the unsigned file's end (at %#x, %d bytes, file %d, original %d)", off, size, len(s), len(u))
	}
	if !allZero(s[len(u):off]) {
		return fmt.Errorf("the padding before the signature is not zero")
	}
	for i := range u {
		if (i >= ck && i < ck+4) || (i >= dir && i < dir+8) {
			continue
		}
		if s[i] != u[i] {
			return fmt.Errorf("the code differs at byte %#x", i)
		}
	}
	return nil
}

// peFields finds the CheckSum and the Certificate Table directory entry in
// a PE32+ file, the only kind Go builds for windows/amd64 and arm64.
func peFields(b []byte) (checksum, certDir int, err error) {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return 0, 0, fmt.Errorf("not a PE file")
	}
	pe := int(bin.LittleEndian.Uint32(b[0x3c:0x40]))
	opt := pe + 4 + 20
	if pe < 0 || len(b) < opt+152 || string(b[pe:pe+4]) != "PE\x00\x00" {
		return 0, 0, fmt.Errorf("no PE header")
	}
	if bin.LittleEndian.Uint16(b[opt:opt+2]) != 0x20b {
		return 0, 0, fmt.Errorf("not PE32+")
	}
	if bin.LittleEndian.Uint32(b[opt+108:opt+112]) < 5 {
		return 0, 0, fmt.Errorf("no certificate table directory")
	}
	// CheckSum at 64; data directories from 112, eight bytes each, the
	// Certificate Table the fifth.
	return opt + 64, opt + 112 + 4*8, nil
}
