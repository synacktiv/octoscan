package core

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rhysd/actionlint"
)

const (
	// flagged by unsecure-commands only
	workflowUnsecure = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    env:\n      ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n    steps:\n      - run: echo\n"
	// flagged by expression-injection only
	workflowInjection = "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"
)

func write(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func scanDir(t *testing.T, dir string) map[string]int {
	t.Helper()

	errs := scanErrors(t, dir)
	kinds := map[string]int{}
	for _, e := range errs {
		kinds[e.Kind]++
	}

	return kinds
}

func scanErrors(t *testing.T, dir string) []*actionlint.Error {
	t.Helper()

	Internetavailable = false

	l, err := actionlint.NewLinter(io.Discard, &actionlint.LinterOptions{OnRulesCreated: OnRulesCreated})
	if err != nil {
		t.Fatal(err)
	}

	errs, err := (&OctoLinter{Linter: *l}).LintRepositoryRecurse(dir)
	if err != nil {
		t.Fatal(err)
	}

	return errs
}

// A folder of workflows must be scanned for what it contains: not as the repository that contains the folder (examples
// of a project, folders of the "dl" command) and not skipped when there is no repository.
func TestScanFolders(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/heads/main\n")
	write(t, filepath.Join(root, ".github", "workflows", "root.yml"), workflowUnsecure)
	write(t, filepath.Join(root, "examples", "a", ".github", "workflows", "nested.yml"), workflowInjection)

	t.Run("the root of a repository", func(t *testing.T) {
		if got := scanDir(t, root); got["unsecure-commands"] != 1 {
			t.Fatalf("got %v", got)
		}
	})

	t.Run("a folder inside a repository", func(t *testing.T) {
		got := scanDir(t, filepath.Join(root, "examples", "a"))
		if got["expression-injection"] != 1 || got["unsecure-commands"] != 0 {
			t.Fatalf("scanned the workflows of the repository instead of the folder: %v", got)
		}
	})

	t.Run("a folder with the folders of the workflows to scan", func(t *testing.T) {
		got := scanDir(t, filepath.Join(root, "examples"))
		if got["expression-injection"] != 1 {
			t.Fatalf("got %v", got)
		}
	})

	t.Run("a folder of workflow files", func(t *testing.T) {
		flat := t.TempDir()
		write(t, filepath.Join(flat, "a.yml"), workflowInjection)
		write(t, filepath.Join(flat, "b.yaml"), workflowUnsecure)
		write(t, filepath.Join(flat, "readme.md"), "not a workflow")

		got := scanDir(t, flat)
		if got["expression-injection"] != 1 || got["unsecure-commands"] != 1 {
			t.Fatalf("got %v", got)
		}
	})

	t.Run("the yaml files of a repository are not workflows", func(t *testing.T) {
		repo := t.TempDir()
		write(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
		write(t, filepath.Join(repo, ".github", "workflows", "ci.yml"), workflowUnsecure)
		write(t, filepath.Join(repo, "docker-compose.yml"), workflowInjection)

		if got := scanDir(t, repo); got["expression-injection"] != 0 || got["unsecure-commands"] != 1 {
			t.Fatalf("got %v", got)
		}
	})

	t.Run("the root of a repository without workflows", func(t *testing.T) {
		repo := t.TempDir()
		write(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
		write(t, filepath.Join(repo, "ci.yml"), workflowInjection)

		if got := scanDir(t, repo); len(got) != 0 {
			t.Fatalf("a YAML file of the root of a repository was scanned as a workflow: %v", got)
		}
	})

	t.Run("a folder with no repository", func(t *testing.T) {
		bare := t.TempDir()
		write(t, filepath.Join(bare, ".github", "workflows", "a.yml"), workflowInjection)
		write(t, filepath.Join(bare, ".github", "workflows", "b.yaml"), workflowInjection)

		if got := scanDir(t, bare); got["expression-injection"] != 2 {
			t.Fatalf("got %v", got)
		}
	})
}

func TestRunnerLabelPullRequestReachability(t *testing.T) {
	root := t.TempDir()
	workflows := filepath.Join(root, ".github", "workflows")
	write(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/heads/main\n")
	write(t, filepath.Join(workflows, "ci.yml"), `on: pull_request
jobs:
  call:
    uses: ./.github/workflows/middle.yml
`)
	write(t, filepath.Join(workflows, "middle.yml"), `on: workflow_call
jobs:
  call:
    uses: ./.github/workflows/build.yml
`)
	write(t, filepath.Join(workflows, "build.yml"), `on:
  workflow_call:
    inputs:
      runner:
        type: string
jobs:
  build:
    runs-on: ${{ inputs.runner }}
    steps:
      - run: echo
`)

	errs := scanErrors(t, root)
	var finding *actionlint.Error
	for _, err := range errs {
		if err.Kind == "runner-label" {
			if finding != nil {
				t.Fatalf("got more than one runner-label finding: %v", errs)
			}
			finding = err
		}
	}
	if finding == nil {
		t.Fatal("expected an unresolved runner-label finding")
	}

	wantPath := "./.github/workflows/ci.yml -> ./.github/workflows/middle.yml -> ./.github/workflows/build.yml"
	if !strings.Contains(finding.Message, "reachable from pull_request through local reusable workflow calls") ||
		!strings.Contains(finding.Message, wantPath) {
		t.Fatalf("finding does not contain the exact pull_request call path: %q", finding.Message)
	}
	if strings.Contains(strings.ToLower(finding.Message), "self-hosted") {
		t.Fatalf("finding claims an unresolved expression selects a self-hosted runner: %q", finding.Message)
	}
}

func TestRunnerLabelReachabilityWithPartialWorkflowParse(t *testing.T) {
	root := t.TempDir()
	workflows := filepath.Join(root, ".github", "workflows")
	write(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/heads/main\n")
	write(t, filepath.Join(workflows, "ci.yml"), `on: pull_request
jobs:
  call:
    uses: ./.github/workflows/build.yml
`)
	write(t, filepath.Join(workflows, "build.yml"), `on: workflow_call
jobs:
  build:
    strategy:
      matrix:
        include: ${{ fromJson(inputs.config) }}
    runs-on: ${{ matrix.os }}
    steps:
      - id: upload
        background: true
        run: echo
      - wait: upload
`)

	for _, err := range scanErrors(t, root) {
		if err.Kind == "runner-label" && filepath.Base(err.Filepath) == "build.yml" {
			if !strings.Contains(err.Message, "reachable from pull_request through local reusable workflow calls") {
				t.Fatalf("finding does not contain pull_request context after a partial parse: %q", err.Message)
			}
			return
		}
	}
	t.Fatal("expected an unresolved runner-label finding")
}

func TestRunnerLabelReachabilityBoundaries(t *testing.T) {
	target := `on: workflow_call
jobs:
  build:
    runs-on: ${{ inputs.runner }}
    steps:
      - run: echo
`
	tests := []struct {
		name   string
		caller string
		target string
	}{
		{
			"pull_request_target is excluded",
			"on: pull_request_target\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n",
			target,
		},
		{
			"external call is excluded",
			"on: pull_request\njobs:\n  call:\n    uses: octo-org/octo-repo/.github/workflows/build.yml@main\n",
			target,
		},
		{
			"dynamic call is excluded",
			"on: pull_request\njobs:\n  call:\n    uses: ${{ inputs.workflow }}\n",
			target,
		},
		{
			"non-reusable target is excluded",
			"on: pull_request\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n",
			strings.Replace(target, "on: workflow_call", "on: push", 1),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			workflows := filepath.Join(root, ".github", "workflows")
			write(t, filepath.Join(root, ".git", "HEAD"), "ref: refs/heads/main\n")
			write(t, filepath.Join(workflows, "ci.yml"), tt.caller)
			write(t, filepath.Join(workflows, "build.yml"), tt.target)

			var finding *actionlint.Error
			for _, err := range scanErrors(t, root) {
				if err.Kind == "runner-label" && filepath.Base(err.Filepath) == "build.yml" {
					finding = err
					break
				}
			}
			if finding == nil {
				t.Fatal("expected the unresolved runner-label finding to be preserved")
			}
			if strings.Contains(finding.Message, "pull_request") {
				t.Fatalf("finding has excluded reachability context: %q", finding.Message)
			}
		})
	}
}

func TestRunnerLabelDirectPullRequestReachability(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "ci.yml"), `on: pull_request
jobs:
  build:
    runs-on: ${{ vars.RUNNER }}
    steps:
      - run: echo
`)

	for _, err := range scanErrors(t, root) {
		if err.Kind == "runner-label" {
			if !strings.Contains(err.Message, "directly triggered by pull_request") {
				t.Fatalf("finding does not contain direct pull_request context: %q", err.Message)
			}
			return
		}
	}
	t.Fatal("expected an unresolved runner-label finding")
}
