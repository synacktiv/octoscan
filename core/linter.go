package core

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/synacktiv/octoscan/common"
	"github.com/synacktiv/octoscan/core/rules"

	"github.com/rhysd/actionlint"
)

type OctoLinter struct {
	actionlint.Linter
	// OnFile is called with the errors of each file as soon as it is linted, to display them as the scan goes (optional).
	OnFile func([]*actionlint.Error)
}

// not optimal but I can't pass other parameters to OnRulesCreated
var (
	FilterTriggers    = []string{}
	FilterRun         = false
	Internetavailable = true
	DebugRules        = false
	RulesSwitch       = map[string]bool{
		"dangerous-action":        true,
		"dangerous-checkout":      true,
		"expression-injection":    true,
		"dangerous-write":         true,
		"local-action":            true,
		"repo-jacking":            true,
		"shellcheck":              true,
		"credentials":             true,
		"runner-label":            true,
		"dangerous-artefact":      true,
		"unsecure-commands":       true,
		"known-vulnerability":     true,
		"bot-check":               true,
		"overprovisioned-secrets": true,
		"toctou":                  true,
		"prompt-injection":        true,
		"unsound-condition":       true,
		"debug-external-trigger":  true,
		"debug-artefacts":         true,
		"debug-js-exec":           true,
		"debug-oidc-action":       true,
	}
)

func FilterRules(include bool, rulesFiltered []string) {
	for name := range RulesSwitch {
		RulesSwitch[name] = (include == slices.Contains(rulesFiltered, name))
	}
}

func OnRulesCreated(rules []actionlint.Rule) []actionlint.Rule {
	res := filterUnWantedRules(rules)
	res = append(res, offlineRules()...)

	if Internetavailable {
		res = append(res, onlineRules()...)
	}

	return res
}

func filterUnWantedRules(rules []actionlint.Rule) []actionlint.Rule {
	res := []actionlint.Rule{}

	for _, r := range rules {
		// only keep credential and shellcheck rule
		if r.Name() == "credentials" && RulesSwitch["credentials"] {
			res = append(res, r)
		}

		if r.Name() == "shellcheck" && RulesSwitch["shellcheck"] {
			res = append(res, r)
		}

		// if r.Name() == "runner-label" && rulesSwitch["runner-label"] {
		// 	res = append(res, r)
		// }
	}

	/*
		if no rules are passed this function is called from octosan
		so we can add dummy rules for the --list-rule option and for the sarif format.
	*/
	if len(rules) == 0 {
		res = append(res, &actionlint.RuleCredentials{RuleBase: actionlint.NewRuleBase("shellcheck", "Checks for shell script sources in \"run:\" using shellcheck")})
		res = append(res, &actionlint.RuleShellcheck{RuleBase: actionlint.NewRuleBase("credentials", "Checks for credentials in \"services:\" configuration")})
	}

	return res
}

func offlineRules() []actionlint.Rule {

	var res = []actionlint.Rule{}

	if RulesSwitch["dangerous-action"] {
		res = append(res, rules.NewRuleDangerousAction(FilterTriggers))
	}

	if RulesSwitch["dangerous-checkout"] {
		res = append(res, rules.NewRuleDangerousCheckout(FilterTriggers))
	}

	if RulesSwitch["expression-injection"] {
		res = append(res, rules.NewRuleExpressionInjection(FilterTriggers, FilterRun))
	}

	if RulesSwitch["dangerous-write"] {
		res = append(res, rules.NewRuleDangerousWrite(FilterTriggers))
	}

	if RulesSwitch["local-action"] {
		res = append(res, rules.NewRuleLocalAction(FilterTriggers))
	}

	if RulesSwitch["runner-label"] {
		res = append(res, rules.NewRuleRunnerLabel())
	}

	if RulesSwitch["unsecure-commands"] {
		res = append(res, rules.NewRuleUnsecureCommands(FilterTriggers))
	}

	if RulesSwitch["known-vulnerability"] {
		res = append(res, rules.NewRuleKnownVulnerability(FilterTriggers))
	}

	if RulesSwitch["bot-check"] {
		res = append(res, rules.NewRuleBotCheck(FilterTriggers))
	}

	if RulesSwitch["dangerous-artefact"] {
		// run on every trigger even if specified by the user because this vulnerability
		// can be triggered in every workflow
		res = append(res, rules.NewRuleRuleDangerousArtefact(common.AllTriggers))
	}

	if RulesSwitch["toctou"] {
		res = append(res, rules.NewRuleToctou(FilterTriggers))
	}

	if RulesSwitch["prompt-injection"] {
		res = append(res, rules.NewRulePromptInjection(FilterTriggers))
	}

	if RulesSwitch["unsound-condition"] {
		res = append(res, rules.NewRuleUnsoundCondition(FilterTriggers))
	}

	if RulesSwitch["overprovisioned-secrets"] {
		// every trigger: a dumped secret context is exposed whatever starts the workflow
		res = append(res, rules.NewRuleOverprovisionedSecrets(common.AllTriggers))
	}

	if DebugRules {
		if RulesSwitch["debug-external-trigger"] {
			res = append(res, rules.NewRuleDebugExternalTrigger(FilterTriggers))
		}

		if RulesSwitch["debug-artefacts"] {
			res = append(res, rules.NewRuleRuleDebugArtefacts(FilterTriggers))
		}

		if RulesSwitch["debug-js-exec"] {
			res = append(res, rules.NewRuleDebugJSExec(FilterTriggers))
		}

		if RulesSwitch["debug-oidc-action"] {
			res = append(res, rules.NewRuleOIDCAction())
		}
	}

	return res
}

func onlineRules() []actionlint.Rule {
	var res = []actionlint.Rule{}

	if RulesSwitch["repo-jacking"] {
		res = append(res, rules.NewRuleRepoJacking())
	}

	return res
}

type workflowReachabilityNode struct {
	hasPullRequestTrigger bool
	isReusable            bool
	calls                 []string
}

// pullRequestReachability returns one deterministic local-call path from a pull_request workflow
// to every workflow reachable in the scanned folder. Only static references to workflows in the
// folder are followed.
func pullRequestReachability(files []string) map[string][]string {
	nodes := make(map[string]*workflowReachabilityNode, len(files))
	filesByRef := make(map[string]string, len(files))

	for _, file := range files {
		filesByRef[localWorkflowRef(file)] = file
	}

	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			continue
		}

		workflow, parseErrors := actionlint.Parse(src)
		if workflow == nil || len(parseErrors) != 0 {
			continue
		}

		node := &workflowReachabilityNode{}
		for _, event := range workflow.On {
			switch event.EventName() {
			case "pull_request":
				node.hasPullRequestTrigger = true
			case "workflow_call":
				node.isReusable = true
			}
		}

		for _, job := range workflow.Jobs {
			if job.WorkflowCall == nil || job.WorkflowCall.Uses == nil {
				continue
			}

			if target, ok := filesByRef[job.WorkflowCall.Uses.Value]; ok {
				node.calls = append(node.calls, target)
			}
		}

		sort.Strings(node.calls)
		node.calls = slices.Compact(node.calls)
		nodes[file] = node
	}

	roots := make([]string, 0, len(nodes))
	for file, node := range nodes {
		if node.hasPullRequestTrigger {
			roots = append(roots, file)
		}
	}
	sort.Strings(roots)

	paths := make(map[string][]string, len(nodes))
	queue := make([]string, 0, len(nodes))
	for _, root := range roots {
		paths[root] = []string{root}
		queue = append(queue, root)
	}

	for i := 0; i < len(queue); i++ {
		file := queue[i]
		for _, target := range nodes[file].calls {
			targetNode, ok := nodes[target]
			if !ok || !targetNode.isReusable {
				continue
			}
			if _, seen := paths[target]; seen {
				continue
			}

			path := append([]string(nil), paths[file]...)
			paths[target] = append(path, target)
			queue = append(queue, target)
		}
	}

	return paths
}

func localWorkflowRef(file string) string {
	return "./.github/workflows/" + filepath.Base(file)
}

func runnerLabelReachabilityContext(path []string) string {
	if len(path) == 1 {
		return " This workflow is directly triggered by pull_request."
	}

	refs := make([]string, len(path))
	for i, file := range path {
		refs[i] = localWorkflowRef(file)
	}

	return " This workflow is reachable from pull_request through local reusable workflow calls: " +
		strings.Join(refs, " -> ") + "."
}

func addRunnerLabelReachability(errs []*actionlint.Error, path []string) {
	if len(path) == 0 {
		return
	}

	context := runnerLabelReachabilityContext(path)
	for _, err := range errs {
		if rules.IsUnresolvedRunnerLabelFinding(err) {
			err.Message += context
		}
	}
}

// lintFolder lints the YAML files of a folder one by one, calling OnFile after each.
func (l *OctoLinter) lintFolder(folder string) ([]*actionlint.Error, error) {
	var files []string

	for _, pattern := range []string{"*.yml", "*.yaml"} {
		matches, err := filepath.Glob(filepath.Join(folder, pattern))
		if err != nil {
			return nil, err
		}

		files = append(files, matches...)
	}

	sort.Strings(files)
	reachability := pullRequestReachability(files)

	var all []*actionlint.Error

	for _, f := range files {
		errs, err := l.LintFile(f, nil)
		if err != nil {
			// the other files are still worth scanning
			common.Log.Error(fmt.Errorf("could not scan %q: %w", f, err))

			continue
		}

		addRunnerLabelReachability(errs, reachability[f])

		if l.OnFile != nil && len(errs) > 0 {
			l.OnFile(errs)
		}

		all = append(all, errs...)
	}

	return all, nil
}

// LintRepositoryRecurse search for all GitHub project recursively and run the linter
func (l *OctoLinter) LintRepositoryRecurse(dir string) ([]*actionlint.Error, error) {
	var lintErrors []*actionlint.Error

	found := false

	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		w := filepath.Join(path, ".github", "workflows")
		if s, err := os.Stat(w); err == nil && s.IsDir() {
			found = true

			lintErrorsBatch, err := l.lintFolder(w)
			if err != nil {
				common.Log.Error(fmt.Errorf("could not scan %q: %w", w, err))
			}

			lintErrors = append(lintErrors, lintErrorsBatch...)

			return fs.SkipDir
		}

		return nil
	}); err != nil {
		return nil, fmt.Errorf("could not read files in %q: %w", "./", err)
	}

	// no workflows in a folder that is not a repository: it is a folder of workflows. The root of a repository without
	// workflows has none, its other YAML files (compose files, charts...) are not workflows.
	if _, err := os.Stat(filepath.Join(dir, ".git")); !found && err != nil {
		return l.lintFolder(dir)
	}

	return lintErrors, nil
}

/*
Everything is stolen from here: https://github.com/rhysd/actionlint/blob/main/docs/usage.md#format
Again thanks @rhysd for the great work.
*/
func DisplayErrors(writer io.Writer, format string, errs []*actionlint.Error) error {
	formatter, err := actionlint.NewErrorFormatter(format)
	rules := &[]actionlint.Rule{}
	availableRules := OnRulesCreated(*rules)

	for _, rule := range availableRules {
		formatter.RegisterRule(rule)
	}

	if err != nil {
		return err
	}

	temp := make([]*actionlint.ErrorTemplateFields, 0, len(errs))

	for _, octoscanErr := range errs {
		src, _ := os.ReadFile(octoscanErr.Filepath)
		temp = append(temp, octoscanErr.GetTemplateFields(src))
	}

	return formatter.Print(writer, temp)
}
