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

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sourcePostgres is the index repo's source file for postgres as it can stand
// while the signed index lags it: v0.14.0 yanked and deprecated after the last
// signing, a field this Action's types do not model, and 1-space indentation.
// The signed index signedIndexServer serves lists v0.14.0 with neither.
const sourcePostgres = `{
 "name": "postgres",
 "repository": "https://github.com/ConduitIO/conduit-connector-postgres",
 "publisher": {
  "expectedOIDCIssuer": "https://token.actions.githubusercontent.com",
  "expectedIdentityPattern": "^https://github\\.com/ConduitIO/conduit-connector-postgres/\\.github/workflows/publish\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+$"
 },
 "versions": [
  {
   "version": "0.14.0",
   "minConduitVersion": "0.15.0",
   "minProtocolVersion": "0.9.0",
   "artifacts": [],
   "deprecated": true,
   "yanked": {
    "reason": "data loss",
    "yankedAt": "2026-12-06T00:00:00Z"
   },
   "futureField": "kept"
  }
 ]
}
`

func planVersionBump(t *testing.T) string {
	t.Helper()
	srv, anchorsPath := signedIndexServer(t)
	outputDir := t.TempDir()
	args := append(baseArgs(t, srv.URL, anchorsPath, outputDir),
		"-workflow-ref", "ConduitIO/conduit-connector-postgres/.github/workflows/publish.yml@refs/tags/v0.14.1",
		"-connector-name", "postgres",
		"-version", "0.14.1",
	)
	if err := run(args); err != nil {
		t.Fatalf("plan: %v", err)
	}
	return outputDir
}

func indexCheckout(t *testing.T, content string) (dir, file string) {
	t.Helper()
	dir = t.TempDir()
	file = filepath.Join(dir, "index", "connectors", "postgres.json")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, file
}

// TestApply_VersionBump_KeepsSourceYanks is the regression test for
// ConduitIO/conduit-connector-registry#129: the plan step reads the signed
// index, which does not have the yank yet; the PR must still keep it.
func TestApply_VersionBump_KeepsSourceYanks(t *testing.T) {
	outputDir := planVersionBump(t)
	indexDir, file := indexCheckout(t, sourcePostgres)

	if err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", indexDir}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	out, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// Everything up to the end of the existing v0.14.0 object, and the
	// closing lines, are the source bytes unchanged.
	head := strings.TrimSuffix(sourcePostgres, "\n ]\n}\n")
	if !bytes.HasPrefix(out, []byte(head+",\n  {\n   \"version\": \"0.14.1\",")) || !bytes.HasSuffix(out, []byte("\n ]\n}\n")) {
		t.Fatalf("existing bytes changed or new entry not appended in place:\n%s", out)
	}
	var got struct {
		Versions []map[string]any `json:"versions"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if len(got.Versions) != 2 || got.Versions[0]["yanked"] == nil || got.Versions[0]["deprecated"] != true || got.Versions[0]["futureField"] != "kept" {
		t.Fatalf("existing version changed: %+v", got.Versions)
	}
}

// sourceWithPlanned is sourcePostgres with the planned 0.14.1 entry already
// appended, as a merged earlier run of the same publish left it, its
// releasedAt from that earlier run. mutate may change the entry first.
func sourceWithPlanned(t *testing.T, outputDir string, mutate func(map[string]any)) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(outputDir, newVersionFile))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["releasedAt"] = "2026-01-02T03:04:05Z"
	if mutate != nil {
		mutate(m)
	}
	entry, _ := json.Marshal(m)
	return strings.Replace(sourcePostgres, "\n  }\n ]\n}", "\n  },\n  "+string(entry)+"\n ]\n}", 1)
}

func TestApply_VersionBump_RepublishSameIsNoop(t *testing.T) {
	outputDir := planVersionBump(t)
	content := sourceWithPlanned(t, outputDir, nil)
	indexDir, file := indexCheckout(t, content)
	if err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", indexDir}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	out, _ := os.ReadFile(file)
	if string(out) != content {
		t.Fatal("re-publishing the same release must leave the file unchanged")
	}
}

func TestApply_VersionBump_RepublishDifferentFails(t *testing.T) {
	outputDir := planVersionBump(t)
	content := sourceWithPlanned(t, outputDir, func(m map[string]any) {
		m["artifacts"].([]any)[0].(map[string]any)["sha256"] = "1111111111111111111111111111111111111111111111111111111111111111"
	})
	indexDir, file := indexCheckout(t, content)
	err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", indexDir})
	if err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected apply to refuse a different entry for a published version, got %v", err)
	}
	out, _ := os.ReadFile(file)
	if string(out) != content {
		t.Fatal("a refused re-publish must not change the file")
	}
}

func TestApply_VersionBump_MissingSourceFails(t *testing.T) {
	outputDir := planVersionBump(t)
	if err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", t.TempDir()}); err == nil {
		t.Fatal("expected apply to refuse a version bump with no source file")
	}
}

func TestApply_NewName_RefusesExistingSource(t *testing.T) {
	srv, anchorsPath := signedIndexServer(t)
	outputDir := t.TempDir()
	args := append(baseArgs(t, srv.URL, anchorsPath, outputDir),
		"-workflow-ref", "ConduitIO/conduit-connector-kafka/.github/workflows/publish.yml@refs/tags/v1.0.0",
		"-connector-name", "kafka",
		"-version", "1.0.0",
		"-repository", "https://github.com/ConduitIO/conduit-connector-kafka",
		"-first-registration-ref-pattern", `refs/tags/v[0-9]+\.[0-9]+\.[0-9]+`,
	)
	if err := run(args); err != nil {
		t.Fatalf("plan: %v", err)
	}

	indexDir := t.TempDir()
	if err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", indexDir}); err != nil {
		t.Fatalf("apply into an empty checkout: %v", err)
	}
	if _, err := os.Stat(filepath.Join(indexDir, "index", "connectors", "kafka.json")); err != nil {
		t.Fatalf("expected the new connector file: %v", err)
	}
	if err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", indexDir}); err == nil {
		t.Fatal("expected apply to refuse overwriting an existing connector file")
	}
}

func TestApply_BlockedPlanRefused(t *testing.T) {
	outputDir := t.TempDir()
	meta, _ := json.Marshal(planResult{Blocked: true, PRKind: "version-bump", ConnectorFilePath: "index/connectors/postgres.json"})
	if err := os.WriteFile(filepath.Join(outputDir, "pr-meta.json"), meta, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"apply", "-output-dir", outputDir, "-index-dir", t.TempDir()}); err == nil {
		t.Fatal("expected apply to refuse a blocked plan")
	}
}
