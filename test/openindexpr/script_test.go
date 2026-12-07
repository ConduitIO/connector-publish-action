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

// Package openindexpr runs scripts/open-index-pr.sh against a local bare
// repository and a fake `gh`, so the git and PR decisions the script makes
// are tested without GitHub.
package openindexpr

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const version = `{"version":"0.14.1","minConduitVersion":"0.15.0","minProtocolVersion":"0.9.0","artifacts":[{"os":"linux","arch":"amd64","kind":"standalone","url":"https://example.com/a","sha256":"00","size":1,"signature":{"bundleURL":"https://example.com/a.sigstore.json"}}],"deprecated":false}`

const meta = `{"prKind":"version-bump","blocked":false,"resolvedIdentity":"san","builderId":"b","labels":[],` +
	`"autoMerge":false,"marker":"<!-- m -->","connectorFilePath":"index/connectors/postgres.json",` +
	`"prTitle":"registry: postgres 0.14.1","prBody":"body","provenanceSubjects":"","dryRun":false,"newVersionFile":"new-version.json"}`

// fakeGH logs every call, lists no open PR, and on `pr create` fails unless
// the --head branch exists in the bare repository: the PR must never be
// opened for a branch that was not pushed.
const fakeGH = `#!/usr/bin/env bash
echo "$*" >>"$GH_LOG"
case "$1 $2" in
  "pr list") exit 0 ;;
  "pr create")
    while [ $# -gt 0 ]; do [ "$1" = "--head" ] && head="$2"; shift; done
    git ls-remote --exit-code "$BARE" "refs/heads/$head" >/dev/null || { echo "branch $head was never pushed" >&2; exit 1; }
    echo "https://example.com/pr/1" ;;
  *) echo "unexpected gh call: $*" >&2; exit 1 ;;
esac
`

type env struct {
	bare, ghLog, ghOutput string
	cmd                   *exec.Cmd
}

func requireTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"bash", "git", "jq", "md5sum", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH", tool)
		}
	}
	out, err := exec.Command("bash", "-c", "echo ${BASH_VERSINFO[0]}").Output()
	if err != nil || strings.TrimSpace(string(out)) < "4" {
		t.Skip("open-index-pr.sh needs bash 4+ (mapfile)")
	}
}

func run(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command(args[0], args[1:]...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// setup builds registry-pr, a bare index repository whose postgres.json has
// the given versions, and the plan output for postgres 0.14.1.
func setup(t *testing.T, versions string) env {
	t.Helper()
	requireTools(t)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "registry-pr")
	run(t, root, "go", "build", "-o", bin, "./cmd/registry-pr")

	work := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Join(work, "index", "connectors"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := `{"name":"postgres","versions":[` + versions + "]}\n"
	if err := os.WriteFile(filepath.Join(work, "index", "connectors", "postgres.json"), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, work, "git", "init", "-q", "-b", "main")
	run(t, work, "git", "add", "-A")
	run(t, work, "git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
	bare := filepath.Join(tmp, "origin.git")
	run(t, tmp, "git", "clone", "-q", "--bare", work, bare)

	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"pr-meta.json": meta, "new-version.json": version} {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatal(err)
	}

	e := env{bare: bare, ghLog: filepath.Join(tmp, "gh.log"), ghOutput: filepath.Join(tmp, "github_output")}
	e.cmd = exec.Command("bash", filepath.Join(root, "scripts", "open-index-pr.sh"))
	e.cmd.Env = append(os.Environ(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GH_TOKEN=unused",
		"INDEX_REPO=ConduitIO/conduit-connector-registry",
		"INDEX_REPO_CLONE_URL=file://"+bare,
		"OUTPUT_DIR="+outDir,
		"REGISTRY_PR_BIN="+bin,
		"GITHUB_OUTPUT="+e.ghOutput,
		"GH_LOG="+e.ghLog,
		"BARE="+bare,
	)
	return e
}

func read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// TestScript_VersionAlreadyMerged_NoPR: re-publishing a version already on the
// default branch with no open PR must succeed without calling `gh pr create`
// for a branch it never pushed.
func TestScript_VersionAlreadyMerged_NoPR(t *testing.T) {
	e := setup(t, strings.Replace(version, `,"deprecated":false`, `,"releasedAt":"2026-01-02T03:04:05Z","deprecated":false`, 1))
	out, err := e.cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	if strings.Contains(read(e.ghLog), "pr create") {
		t.Fatalf("gh pr create must not run when nothing was pushed:\n%s", read(e.ghLog))
	}
	if !strings.Contains(read(e.ghOutput), "pr-url=\n") {
		t.Fatalf("expected an empty pr-url output, got %q", read(e.ghOutput))
	}
	if !strings.Contains(string(out), "already in ConduitIO/conduit-connector-registry") {
		t.Fatalf("expected the already-in-index notice:\n%s", out)
	}
}

// TestScript_NewVersion_PushesThenOpensPR: the normal path pushes the branch
// before `gh pr create` (the fake gh fails otherwise) and the pushed file
// keeps the existing entry's bytes.
func TestScript_NewVersion_PushesThenOpensPR(t *testing.T) {
	existing := `{"version":"0.14.0","yanked":{"reason":"r"},"deprecated":true}`
	e := setup(t, existing)
	out, err := e.cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	if !strings.Contains(read(e.ghLog), "pr create") {
		t.Fatalf("expected gh pr create:\n%s", read(e.ghLog))
	}
	if !strings.Contains(read(e.ghOutput), "pr-url=https://example.com/pr/1") {
		t.Fatalf("expected the PR URL output, got %q", read(e.ghOutput))
	}
	branches, err := exec.Command("git", "-C", e.bare, "for-each-ref", "--format=%(refname:short)", "refs/heads/connector-publish-action/").Output()
	if err != nil || strings.TrimSpace(string(branches)) == "" {
		t.Fatalf("expected a pushed connector-publish-action branch: %v %s", err, branches)
	}
	file, err := exec.Command("git", "-C", e.bare, "show", strings.TrimSpace(string(branches))+":index/connectors/postgres.json").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(file), `{"name":"postgres","versions":[`+existing+`,{"version":"0.14.1"`) {
		t.Fatalf("existing entry not kept byte for byte:\n%s", file)
	}
}
