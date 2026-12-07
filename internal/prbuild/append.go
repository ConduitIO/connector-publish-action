// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prbuild

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"

	conduitindex "github.com/conduitio/conduit/pkg/registry/index"
)

// ErrVersionPresent is returned by AppendVersion when the file already lists
// the version with the same content, ignoring `releasedAt` (the plan stamps it
// fresh on every run). A re-run of the same publish is then a no-op.
var ErrVersionPresent = errors.New("version already present in the connector file")

// ErrVersionConflict is returned by AppendVersion when the file already lists
// the version with different content: a re-cut release (moved tag, new
// binaries), or a version yanked or deprecated since. A published version is
// immutable, so the fix is a new version or a deliberate registry PR, never
// a silent success that leaves sha256 values that no longer match the release.
var ErrVersionConflict = errors.New("version already present in the connector file with different content")

// AppendVersion returns file with v appended to its top-level "versions"
// array. Every byte of file outside the insertion point is kept: existing
// version entries, their field order and formatting, and any field this
// Action's types do not know (`yanked`, `deprecated`, `revocation`, `tier`,
// `license`, ...). The new entry is indented like the file.
//
// file is the index repository's current source file, not the signed index:
// the signed index lags the source until index-sign runs, and rebuilding the
// file from it dropped the yanks of six kafka versions in registry #129.
//
// It fails when file is not a JSON object with exactly one "versions" array.
// When that array already lists v.Version it returns ErrVersionPresent if every
// such entry equals v (ignoring `releasedAt`, and `deprecated: false` against
// an absent one) and ErrVersionConflict otherwise.
func AppendVersion(file []byte, v conduitindex.ConnectorVersion) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(file, &top); err != nil {
		return nil, fmt.Errorf("prbuild: connector file is not a JSON object: %w", err)
	}
	var existing []json.RawMessage
	raw, ok := top["versions"]
	if !ok {
		return nil, errors.New(`prbuild: connector file has no "versions" array`)
	}
	if err := json.Unmarshal(raw, &existing); err != nil {
		return nil, fmt.Errorf(`prbuild: connector file "versions" is not an array of objects: %w`, err)
	}
	want, err := normalizedVersion(v)
	if err != nil {
		return nil, err
	}
	present := false
	for i, raw := range existing {
		var e map[string]any
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("prbuild: connector file versions[%d] is not an object: %w", i, err)
		}
		if e["version"] != v.Version {
			continue
		}
		present = true
		normalize(e)
		if !reflect.DeepEqual(e, want) {
			return nil, fmt.Errorf("%w: %s (versions[%d])", ErrVersionConflict, v.Version, i)
		}
	}
	if present {
		return nil, fmt.Errorf("%w: %s", ErrVersionPresent, v.Version)
	}

	keyStart, closeIdx, err := locateVersions(file)
	if err != nil {
		return nil, err
	}

	// The "versions" key sits one level deep, so the indentation of its line
	// is one indent unit ("" for a compact file).
	unit := lineIndent(file, keyStart)
	itemIndent := unit + unit
	var enc bytes.Buffer
	e := json.NewEncoder(&enc)
	e.SetEscapeHTML(false)
	if unit != "" {
		e.SetIndent(itemIndent, unit)
	}
	if err := e.Encode(v); err != nil {
		return nil, fmt.Errorf("prbuild: could not marshal version %s: %w", v.Version, err)
	}
	obj := bytes.TrimRight(enc.Bytes(), "\n")

	// Insert right after the last element (or after '[' when empty), leaving
	// the whitespace before ']' and everything after it untouched.
	at := closeIdx
	for at > 0 && isSpace(file[at-1]) {
		at--
	}
	nl := ""
	if unit != "" {
		nl = "\n"
	}
	var insert string
	if file[at-1] == '[' {
		insert = nl + itemIndent + string(obj)
		if closeIdx == at { // "[]": give ']' its own line
			insert += nl + unit
		}
	} else {
		insert = "," + nl + itemIndent + string(obj)
	}

	out := make([]byte, 0, len(file)+len(insert))
	out = append(out, file[:at]...)
	out = append(out, insert...)
	out = append(out, file[at:]...)
	if err := checkAppended(file, out, len(existing), v); err != nil {
		return nil, err
	}
	return out, nil
}

// normalizedVersion is v as a generic JSON value, normalized like an existing entry.
func normalizedVersion(v conduitindex.ConnectorVersion) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("prbuild: could not marshal version %s: %w", v.Version, err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	normalize(m)
	return m, nil
}

// normalize drops what may differ between two publishes of the same release:
// releasedAt, and deprecated when false (the schema default, which the
// Action's type always writes and a hand-written entry may omit).
func normalize(m map[string]any) {
	delete(m, "releasedAt")
	if d, ok := m["deprecated"]; ok && d == false {
		delete(m, "deprecated")
	}
}

// locateVersions returns the offset of the top-level "versions" key and of
// the ']' that closes its array.
func locateVersions(file []byte) (keyStart, closeIdx int, err error) {
	dec := json.NewDecoder(bytes.NewReader(file))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return 0, 0, errors.New("prbuild: connector file is not a JSON object")
	}
	found := 0
	for dec.More() {
		before := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return 0, 0, fmt.Errorf("prbuild: reading connector file: %w", err)
		}
		key, _ := tok.(string)
		if key != "versions" {
			if err := skipValue(dec); err != nil {
				return 0, 0, err
			}
			continue
		}
		found++
		keyStart = before + bytes.IndexByte(file[before:], '"')
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return 0, 0, errors.New(`prbuild: connector file "versions" is not an array`)
		}
		for dec.More() {
			if err := skipValue(dec); err != nil {
				return 0, 0, err
			}
		}
		if _, err := dec.Token(); err != nil { // ']'
			return 0, 0, fmt.Errorf("prbuild: reading connector file: %w", err)
		}
		closeIdx = int(dec.InputOffset()) - 1
	}
	if found != 1 {
		return 0, 0, fmt.Errorf(`prbuild: connector file must have exactly one top-level "versions" key, found %d`, found)
	}
	if file[closeIdx] != ']' {
		return 0, 0, errors.New(`prbuild: could not locate the end of "versions"`)
	}
	return keyStart, closeIdx, nil
}

func skipValue(dec *json.Decoder) error {
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("prbuild: reading connector file: %w", err)
	}
	return nil
}

// lineIndent is the leading whitespace of the line holding file[i].
func lineIndent(file []byte, i int) string {
	start := bytes.LastIndexByte(file[:i], '\n') + 1
	end := start
	for end < i && (file[end] == ' ' || file[end] == '\t') {
		end++
	}
	if end != i { // the key is not the first thing on its line: compact file
		return ""
	}
	return string(file[start:end])
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// checkAppended re-parses out and confirms the change is exactly one appended
// version: every other top-level field and every existing version are
// byte-identical to the original, and the last version decodes to v.
func checkAppended(orig, out []byte, n int, v conduitindex.ConnectorVersion) error {
	var a, b map[string]json.RawMessage
	if err := json.Unmarshal(orig, &a); err != nil {
		return err
	}
	if err := json.Unmarshal(out, &b); err != nil {
		return fmt.Errorf("prbuild: appended file is not valid JSON: %w", err)
	}
	if len(a) != len(b) {
		return errors.New("prbuild: appending changed the set of top-level fields")
	}
	for k, av := range a {
		if k != "versions" && !bytes.Equal(av, b[k]) {
			return fmt.Errorf("prbuild: appending changed top-level field %q", k)
		}
	}
	var av, bv []json.RawMessage
	if err := json.Unmarshal(a["versions"], &av); err != nil {
		return err
	}
	if err := json.Unmarshal(b["versions"], &bv); err != nil {
		return err
	}
	if len(av) != n || len(bv) != n+1 {
		return fmt.Errorf("prbuild: expected %d versions after appending, got %d", n+1, len(bv))
	}
	for i := range av {
		if !bytes.Equal(av[i], bv[i]) {
			return fmt.Errorf("prbuild: appending changed existing version entry %d", i)
		}
	}
	var got conduitindex.ConnectorVersion
	if err := json.Unmarshal(bv[n], &got); err != nil {
		return err
	}
	want, _ := json.Marshal(v)
	have, _ := json.Marshal(got)
	if !bytes.Equal(want, have) {
		return errors.New("prbuild: appended version does not round-trip")
	}
	return nil
}
