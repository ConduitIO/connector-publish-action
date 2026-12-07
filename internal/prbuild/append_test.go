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

package prbuild_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	conduitindex "github.com/conduitio/conduit/pkg/registry/index"

	"github.com/ConduitIO/connector-publish-action/internal/prbuild"
)

func newVersion(v string) conduitindex.ConnectorVersion {
	return conduitindex.ConnectorVersion{
		Version:            v,
		MinConduitVersion:  "0.15.0",
		MinProtocolVersion: "0.9.0",
		Artifacts: []conduitindex.Artifact{{
			OS: "linux", Arch: "amd64", Kind: "standalone",
			URL:    "https://github.com/ConduitIO/conduit-connector-kafka/releases/download/" + v + "/kafka_" + v + "_linux_amd64.tar.gz",
			SHA256: "00", Size: 1,
		}},
	}
}

// assertInsertedOnly fails unless out is orig with one contiguous block
// inserted: every byte of orig is still there, in order, around the insert.
func assertInsertedOnly(t *testing.T, orig, out []byte) {
	t.Helper()
	p := 0
	for p < len(orig) && p < len(out) && orig[p] == out[p] {
		p++
	}
	s := 0
	for s < len(orig)-p && s < len(out)-p && orig[len(orig)-1-s] == out[len(out)-1-s] {
		s++
	}
	if p+s != len(orig) {
		t.Fatalf("existing bytes changed: common prefix %d + suffix %d != original length %d", p, s, len(orig))
	}
}

// TestAppendVersion_KeepsRegistry129Yanks replays ConduitIO/conduit-connector-registry#129:
// kafka.json on main after #128 yanked and deprecated v0.14.1-v0.18.0. Appending v0.20.1
// must keep all of that byte for byte; the PR the Action opened instead deleted every
// `yanked` and reset `deprecated` to false.
func TestAppendVersion_KeepsRegistry129Yanks(t *testing.T) {
	orig, err := os.ReadFile("testdata/registry129-kafka.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := prbuild.AppendVersion(orig, newVersion("v0.20.1"))
	if err != nil {
		t.Fatalf("AppendVersion: %v", err)
	}
	assertInsertedOnly(t, orig, out)

	var before, after struct {
		Versions []map[string]any `json:"versions"`
	}
	if err := json.Unmarshal(orig, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if len(after.Versions) != len(before.Versions)+1 || after.Versions[len(after.Versions)-1]["version"] != "v0.20.1" {
		t.Fatalf("expected v0.20.1 appended last, got %d versions", len(after.Versions))
	}
	yanked := map[string]bool{}
	for _, v := range after.Versions {
		if _, ok := v["yanked"]; ok && v["deprecated"] == true {
			yanked[v["version"].(string)] = true
		}
	}
	for _, v := range []string{"v0.14.1", "v0.14.2", "v0.15.0", "v0.16.0", "v0.17.0", "v0.18.0"} {
		if !yanked[v] {
			t.Errorf("%s lost its yank or deprecation", v)
		}
	}
}

func TestAppendVersion_MatchesIndentation(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"one space": {
			in:   "{\n \"name\": \"x\",\n \"versions\": [\n  {\n   \"version\": \"v1\"\n  }\n ]\n}\n",
			want: "{\n \"name\": \"x\",\n \"versions\": [\n  {\n   \"version\": \"v1\"\n  },\n  {\n   \"version\": \"v2\",",
		},
		"two spaces, versions not last, unknown field kept": {
			in:   "{\n  \"versions\": [\n    {\"version\": \"v1\", \"yanked\": {\"reason\": \"r\"}}\n  ],\n  \"tier\": \"certified\"\n}",
			want: "{\n  \"versions\": [\n    {\"version\": \"v1\", \"yanked\": {\"reason\": \"r\"}},\n    {\n      \"version\": \"v2\",",
		},
		"empty array": {
			in:   "{\n  \"name\": \"x\",\n  \"versions\": []\n}\n",
			want: "{\n  \"name\": \"x\",\n  \"versions\": [\n    {\n      \"version\": \"v2\",",
		},
		"compact": {
			in:   `{"name":"x","versions":[{"version":"v1","deprecated":true}]}`,
			want: `{"name":"x","versions":[{"version":"v1","deprecated":true},{"version":"v2",`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := prbuild.AppendVersion([]byte(tc.in), newVersion("v2"))
			if err != nil {
				t.Fatalf("AppendVersion: %v", err)
			}
			assertInsertedOnly(t, []byte(tc.in), out)
			if len(out) < len(tc.want) || string(out[:len(tc.want)]) != tc.want {
				t.Fatalf("unexpected output:\n%s", out)
			}
		})
	}
}

func TestAppendVersion_RepublishSameContentIsPresent(t *testing.T) {
	earlier := newVersion("v2")
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	earlier.ReleasedAt = &ts
	entry, _ := json.Marshal(earlier)
	// Same content, written without the default deprecated:false.
	entry = []byte(strings.Replace(string(entry), `,"deprecated":false`, "", 1))
	in := []byte(`{"name":"x","versions":[` + string(entry) + `]}`)

	later := newVersion("v2")
	now := time.Now().UTC()
	later.ReleasedAt = &now
	_, err := prbuild.AppendVersion(in, later)
	if !errors.Is(err, prbuild.ErrVersionPresent) {
		t.Fatalf("expected ErrVersionPresent for a re-publish of the same release, got %v", err)
	}
}

func TestAppendVersion_RepublishDifferentContentConflicts(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"new sha256": func(m map[string]any) {
			m["artifacts"].([]any)[0].(map[string]any)["sha256"] = "ff"
		},
		"yanked since": func(m map[string]any) {
			m["yanked"] = map[string]any{"reason": "r", "yankedAt": "2026-12-06T00:00:00Z"}
		},
		"deprecated since": func(m map[string]any) { m["deprecated"] = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b, _ := json.Marshal(newVersion("v2"))
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			entry, _ := json.Marshal(m)
			in := []byte(`{"name":"x","versions":[` + string(entry) + `]}`)
			_, err := prbuild.AppendVersion(in, newVersion("v2"))
			if !errors.Is(err, prbuild.ErrVersionConflict) {
				t.Fatalf("expected ErrVersionConflict, got %v", err)
			}
		})
	}
}

func TestAppendVersion_RefusesMalformed(t *testing.T) {
	for name, in := range map[string]string{
		"not json":          `{`,
		"not an object":     `[]`,
		"no versions":       `{"name":"x"}`,
		"versions not list": `{"versions":{}}`,
		"duplicate key":     `{"versions":[],"versions":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := prbuild.AppendVersion([]byte(in), newVersion("v2")); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
