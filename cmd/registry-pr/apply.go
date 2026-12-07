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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	conduitindex "github.com/conduitio/conduit/pkg/registry/index"

	"github.com/ConduitIO/connector-publish-action/internal/prbuild"
)

var connectorFileRE = regexp.MustCompile(`^index/connectors/[a-z0-9][a-z0-9.-]*\.json$`)

// runApply is `registry-pr apply -output-dir D -index-dir C`: it applies the
// plan in D (pr-meta.json and the files it names) to the index repository
// checkout C. open-index-pr.sh runs it after checking out the branch it will
// push.
//
//   - version-bump: appends D/new-version.json to C's existing connector file
//     with prbuild.AppendVersion, which keeps every existing byte. If the file
//     already lists the version with the same content (releasedAt aside) it is
//     left unchanged and apply succeeds, so a re-run is a no-op; with different
//     content apply fails, because a published version is immutable.
//   - new-name: copies the planned file, refusing if C already has one.
func runApply(args []string) error {
	var outputDir, indexDir string
	fset := flag.NewFlagSet("registry-pr apply", flag.ContinueOnError)
	fset.StringVar(&outputDir, "output-dir", "", "the plan step's output directory (pr-meta.json)")
	fset.StringVar(&indexDir, "index-dir", "", "checkout of the index repository to change")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if outputDir == "" || indexDir == "" {
		return errors.New("apply: -output-dir and -index-dir are required")
	}

	var meta planResult
	b, err := os.ReadFile(filepath.Join(outputDir, "pr-meta.json"))
	if err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return fmt.Errorf("apply: parsing pr-meta.json: %w", err)
	}
	if meta.Blocked {
		return errors.New("apply: the plan is blocked; refusing to change the index repository")
	}
	if !connectorFileRE.MatchString(meta.ConnectorFilePath) {
		return fmt.Errorf("apply: unexpected connector file path %q", meta.ConnectorFilePath)
	}
	dest := filepath.Join(indexDir, filepath.FromSlash(meta.ConnectorFilePath))

	switch meta.PRKind {
	case "version-bump":
		if meta.NewVersionFile != newVersionFile {
			return fmt.Errorf("apply: unexpected newVersionFile %q", meta.NewVersionFile)
		}
		vb, err := os.ReadFile(filepath.Join(outputDir, meta.NewVersionFile))
		if err != nil {
			return fmt.Errorf("apply: %w", err)
		}
		var v conduitindex.ConnectorVersion
		if err := json.Unmarshal(vb, &v); err != nil {
			return fmt.Errorf("apply: parsing %s: %w", meta.NewVersionFile, err)
		}
		cur, err := os.ReadFile(dest)
		if err != nil {
			// The signed index lists this connector but the source does not:
			// the two disagree, and guessing a file would overwrite history.
			return fmt.Errorf("apply: version bump needs the existing %s in the index repository: %w", meta.ConnectorFilePath, err)
		}
		out, err := prbuild.AppendVersion(cur, v)
		if errors.Is(err, prbuild.ErrVersionPresent) {
			fmt.Fprintf(os.Stderr, "::notice::%s already lists %s with the same content; left unchanged\n", meta.ConnectorFilePath, v.Version)
			return nil
		}
		if errors.Is(err, prbuild.ErrVersionConflict) {
			return fmt.Errorf("apply: %s: %w; a published version is immutable: publish a new version, or change the entry in a reviewed registry PR", meta.ConnectorFilePath, err)
		}
		if err != nil {
			return fmt.Errorf("apply: %s: %w", meta.ConnectorFilePath, err)
		}
		return os.WriteFile(dest, out, 0o644)

	case "new-name":
		planned, err := os.ReadFile(filepath.Join(outputDir, filepath.FromSlash(meta.ConnectorFilePath)))
		if err != nil {
			return fmt.Errorf("apply: %w", err)
		}
		if _, err := os.Stat(dest); err == nil {
			return fmt.Errorf("apply: %s already exists in the index repository; a new-name registration would overwrite it", meta.ConnectorFilePath)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("apply: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return fmt.Errorf("apply: %w", err)
		}
		return os.WriteFile(dest, planned, 0o644)

	default:
		return fmt.Errorf("apply: unhandled prKind %q", meta.PRKind)
	}
}
