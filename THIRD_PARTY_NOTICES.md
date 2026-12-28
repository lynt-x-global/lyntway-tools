# Third-party notices

Lyntway's own code is licensed under the Apache License 2.0 (see
[LICENSE](LICENSE)). The release binaries, the container image and this
repository also contain, or were informed by, the third-party work below.
Each is used under its own licence, reproduced or pointed to here as that
licence asks.

## The Go standard library and runtime

Every binary is built with Go, and so contains parts of Go's standard library
and runtime (including packages Go itself vendors from `golang.org/x`). The
module has no other dependencies.

```
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## gitleaks

Some of the key formats the detector recognises (prefixes, alphabets,
lengths) were learned from gitleaks' default configuration. The expressions
were rewritten rather than copied; the credit is kept in
`detect/rules_vendors.go` and here.

```
gitleaks — https://github.com/gitleaks/gitleaks
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## Fonts in the Community Edition's receipts page

`lyntway up` serves a local page that uses two fonts, embedded in the
`lyntway` binary from `cmd/lyntway/ceui/`. Both are licensed under the SIL
Open Font License, Version 1.1. The full licence text travels beside each
font, in the same directory and inside the binary, and the page serves it.

- **Plus Jakarta Sans**: Copyright 2020 The Plus Jakarta Sans Project
  Authors (https://github.com/tokotype/PlusJakartaSans). Licence:
  `cmd/lyntway/ceui/plus-jakarta-sans-var.woff2.LICENSE.txt`.
- **IBM Plex Mono**: Copyright 2017 IBM Corp. Licence:
  `cmd/lyntway/ceui/ibm-plex-mono-400.woff2.LICENSE.txt`.
