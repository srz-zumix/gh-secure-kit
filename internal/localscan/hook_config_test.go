package localscan

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func configHookRepo(t *testing.T) (string, func(...string) string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("Git is not available")
	}
	dir := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "gitconfig"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	run := func(args ...string) string {
		t.Helper()
		out, err := hookGit(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSuffix(string(out), "\n")
	}
	run("init", "--quiet")
	return dir, run
}

func TestConfigHookRegistration(t *testing.T) {
	dir, git := configHookRepo(t)
	if err := requireConfigHooks(dir, ConfigScopeLocal); err != nil {
		t.Skip(err)
	}
	// An inherited Git context must not redirect operations to a different repository.
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), ".git"))
	git("config", "--local", "core.hooksPath", "custom hooks")
	hooks := filepath.Join(dir, "custom hooks")
	if err := os.Mkdir(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	const original = "#!/bin/sh\nexit 0\n"
	file := writeTestHook(t, hooks, "pre-push", original, 0o755)
	git("config", "--local", "hook.other-tool.event", "pre-push")
	git("config", "--local", "hook.other-tool.command", ":")
	git("config", "--global", "hook.other-tool.event", "pre-push")
	git("config", "--global", "hook.other-tool.command", ":")
	for _, level := range []string{"debug", "warn"} {
		if err := InstallConfigHooks(dir, ConfigScopeLocal, []string{"pre-push"}, InstallHookOptions{LogLevel: level}); err != nil {
			t.Fatal(err)
		}
	}
	h, err := readConfigHook(dir, "pre-push", ConfigScopeLocal)
	if err != nil || h.state("pre-push") != HookStateInstalled || !strings.Contains(h.commands[0], "--log-level warn") {
		t.Fatalf("reinstalled registration = %+v, %v", h, err)
	}
	status, err := RepositoryHookStatuses(dir)
	if err != nil || len(status) != 2 || status[1].State != HookStateUnmanaged || status[1].ConfigState != HookStateInstalled {
		t.Fatalf("hook statuses = %+v, %v", status, err)
	}
	removed, err := UninstallConfigHook(dir, ConfigScopeLocal, "pre-push")
	if err != nil || !removed {
		t.Fatalf("uninstall = %v, %v", removed, err)
	}
	removed, err = UninstallConfigHook(dir, ConfigScopeLocal, "pre-push")
	if err != nil || removed {
		t.Fatalf("second uninstall = %v, %v", removed, err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != original {
		t.Fatalf("original file = %q, %v", data, err)
	}
	for _, scope := range []string{"--local", "--global"} {
		if got := git("config", scope, "--get", "hook.other-tool.command"); got != ":" {
			t.Fatalf("%s other hook command = %q", scope, got)
		}
	}
	for _, scope := range []string{"--local", "--global"} {
		key := configHookKey("pre-commit")
		git("config", scope, key+".event", "pre-commit")
		git("config", scope, key+".command", "other-command")
		if err := InstallConfigHooks(dir, ConfigScopeLocal, []string{"pre-commit"}, InstallHookOptions{}); err == nil {
			t.Fatalf("expected a conflict with %s registration", scope)
		}
		if removed, err := UninstallConfigHook(dir, ConfigScopeLocal, "pre-commit"); err != nil || removed {
			t.Fatalf("uninstall of %s conflict = %v, %v", scope, removed, err)
		}
		if got := git("config", scope, "--get", key+".command"); got != "other-command" {
			t.Fatalf("%s conflicting command = %q", scope, got)
		}
		git("config", scope, "--remove-section", key)
	}
}

func TestConfigHookRequiresGitSupportBeforeWriting(t *testing.T) {
	dir, git := configHookRepo(t)
	before := git("config", "--local", "--list")
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
	bin := t.TempDir()
	writeTestHook(t, bin, "git", "#!/bin/sh\nexit 129\n", 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := InstallConfigHooks(dir, ConfigScopeLocal, HookNames, InstallHookOptions{})
	if err == nil || !strings.Contains(err.Error(), "Git 2.54 or later") {
		t.Fatalf("install with unsupported Git = %v", err)
	}
	t.Setenv("PATH", strings.SplitN(os.Getenv("PATH"), string(os.PathListSeparator), 2)[1])
	if after := git("config", "--local", "--list"); before != after {
		t.Fatalf("unsupported install changed the Git config: %q -> %q", before, after)
	}
}

func TestConfigHooksRunWithGit(t *testing.T) {
	dir, git := configHookRepo(t)
	if err := requireConfigHooks(dir, ConfigScopeLocal); err != nil {
		t.Skip(err)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
	bin := t.TempDir()
	writeTestHook(t, bin, "gh", `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_GH_LOG"
case "$*" in *--staged*) exit 1 ;; esac
if [ "$FAKE_GH_FAIL" = "$*" ]; then exit 1; fi
`, 0o755)
	log := filepath.Join(t.TempDir(), "gh.log")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_GH_LOG", log)
	if err := InstallConfigHooks(dir, ConfigScopeLocal, HookNames, InstallHookOptions{}); err != nil {
		t.Fatal(err)
	}
	refs := filepath.Join(t.TempDir(), "refs")
	input := "refs/heads/topic " + testLocalSHA1 + " refs/heads/topic " + testRemoteSHA + "\n" +
		"(delete) " + testZeroSHA + " refs/heads/delete " + testRemoteSHA + "\n" +
		"refs/heads/new " + testLocalSHA2 + " refs/heads/new " + testZeroSHA + "\n"
	if err := os.WriteFile(refs, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	git("config", "--local", "user.name", "Test User")
	git("config", "--local", "user.email", "test@example.invalid")
	if _, err := hookGit(dir, "commit", "--allow-empty", "-m", "test"); err == nil {
		t.Fatal("git commit succeeded despite a failing pre-commit scan")
	}
	const check = "secure-kit secret-scanning local check"
	rangeScan := check + " --rev-range " + testRemoteSHA + ".." + testLocalSHA1
	push := []string{"hook", "run", "--to-stdin=" + refs, "pre-push", "--", "test-remote", "https://example.invalid/repo"}
	git(push...)
	t.Setenv("FAKE_GH_FAIL", rangeScan)
	if _, err := hookGit(dir, push...); err == nil {
		t.Fatal("pre-push hook succeeded despite a failing scan")
	}
	data, err := os.ReadFile(log)
	want := []string{check + " --staged", rangeScan, check + " --unpushed --rev " + testLocalSHA2 + " --remote test-remote", rangeScan}
	if got := strings.Split(strings.TrimSpace(string(data)), "\n"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("scan calls = %q (%v), want %q", got, err, want)
	}
}

func TestResolveHookTargets(t *testing.T) {
	local := HookTargets{Config: true, Scope: ConfigScopeLocal}
	global := HookTargets{Config: true, Scope: ConfigScopeGlobal}
	files := HookTargets{Files: true, Scope: ConfigScopeLocal}
	installs := []struct {
		flags InstallModeFlags
		want  HookTargets
		err   bool
	}{
		{flags: InstallModeFlags{Global: true}, want: global},
		{flags: InstallModeFlags{Global: true, ConfigSet: true, Config: true}, want: global},
		{flags: InstallModeFlags{Global: true, ConfigSet: true}, err: true},
		{flags: InstallModeFlags{Global: true, FileOnly: true}, err: true},
		{flags: InstallModeFlags{ConfigSet: true, Config: true}, want: local},
		{flags: InstallModeFlags{ConfigSet: true, Config: true, FileOnly: true}, err: true},
		{flags: InstallModeFlags{ConfigSet: true}, want: files},
		{flags: InstallModeFlags{FileOnly: true}, want: HookTargets{Files: true}},
	}
	for _, tt := range installs {
		got, err := ResolveInstallTargets(t.TempDir(), tt.flags)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ResolveInstallTargets(%+v) = %+v, %v", tt.flags, got, err)
		}
	}
	uninstalls := []struct {
		flags UninstallModeFlags
		want  HookTargets
		err   bool
	}{
		{want: HookTargets{Files: true, Config: true, Scope: ConfigScopeLocal}},
		{flags: UninstallModeFlags{Force: true}, want: HookTargets{Files: true, Config: true, Scope: ConfigScopeLocal}},
		{flags: UninstallModeFlags{ConfigSet: true, Config: true}, want: local},
		{flags: UninstallModeFlags{ConfigSet: true, Config: true, Force: true}, err: true},
		{flags: UninstallModeFlags{ConfigSet: true}, want: files},
		{flags: UninstallModeFlags{Global: true}, want: global},
		{flags: UninstallModeFlags{Global: true, ConfigSet: true}, err: true},
		{flags: UninstallModeFlags{Global: true, Force: true}, err: true},
	}
	for _, tt := range uninstalls {
		got, err := ResolveUninstallTargets(tt.flags)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("ResolveUninstallTargets(%+v) = %+v, %v", tt.flags, got, err)
		}
	}
}

func TestResolveInstallTargetsDefaultFollowsGitSupport(t *testing.T) {
	dir, _ := configHookRepo(t)
	got, err := ResolveInstallTargets(dir, InstallModeFlags{})
	want := HookTargets{Files: true}
	if requireConfigHooks(dir, ConfigScopeLocal) == nil {
		want = HookTargets{Config: true, Scope: ConfigScopeLocal}
	}
	if err != nil || got != want {
		t.Fatalf("default targets = %+v, %v, want %+v", got, err, want)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
	bin := t.TempDir()
	writeTestHook(t, bin, "git", "#!/bin/sh\nexit 129\n", 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if got, err := ResolveInstallTargets(dir, InstallModeFlags{}); err != nil || got != (HookTargets{Files: true}) {
		t.Fatalf("targets with unsupported Git = %+v, %v", got, err)
	}
}

func TestGlobalConfigHooksAndDedupe(t *testing.T) {
	dir, git := configHookRepo(t)
	if err := requireConfigHooks(dir, ConfigScopeLocal); err != nil {
		t.Skip(err)
	}
	// Global registration works from a directory outside any repository.
	if err := InstallConfigHooks(t.TempDir(), ConfigScopeGlobal, HookNames, InstallHookOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := InstallConfigHooks(dir, ConfigScopeLocal, []string{"pre-push"}, InstallHookOptions{}); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(dir, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallHook(hooks, "pre-push", InstallHookOptions{}); err != nil {
		t.Fatal(err)
	}
	const unmanaged = "#!/bin/sh\nexit 0\n"
	writeTestHook(t, hooks, "pre-commit", unmanaged, 0o755)

	status, err := RepositoryHookStatuses(dir)
	if err != nil || status[0].GlobalConfigState != HookStateInstalled || status[1].GlobalConfigState != HookStateInstalled ||
		status[1].ConfigState != HookStateInstalled || status[1].State != HookStateInstalled {
		t.Fatalf("statuses = %+v, %v", status, err)
	}

	hooksDir, err := HooksDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A disabled registration does not run, so the hook file is the only scan and is kept.
	git("config", "--local", configHookKey("pre-push")+".enabled", "false")
	if actions, err := DedupeHooks(dir, []string{"pre-push"}); err != nil || len(actions) != 1 || actions[0].Target != "local config" {
		t.Fatalf("dedupe with disabled registration = %+v, %v", actions, err)
	}
	if state, err := hookStateAt(filepath.Join(hooksDir, "pre-push")); err != nil || state != HookStateInstalled {
		t.Fatalf("hook file with disabled registration = %v, %v", state, err)
	}
	git("config", "--local", "--unset", configHookKey("pre-push")+".enabled")
	if err := InstallConfigHooks(dir, ConfigScopeLocal, []string{"pre-push"}, InstallHookOptions{}); err != nil {
		t.Fatal(err)
	}
	actions, err := DedupeHooks(dir, HookNames)
	if err != nil || len(actions) != 2 || actions[0].Target != "local config" || actions[1].Target != filepath.Join(hooksDir, "pre-push") {
		t.Fatalf("dedupe = %+v, %v", actions, err)
	}
	status, err = RepositoryHookStatuses(dir)
	if err != nil || status[0].State != HookStateUnmanaged || status[1].State != HookStateNotInstalled ||
		status[1].ConfigState != HookStateNotInstalled || status[1].GlobalConfigState != HookStateInstalled {
		t.Fatalf("statuses after dedupe = %+v, %v", status, err)
	}
	if actions, err := DedupeHooks(dir, HookNames); err != nil || len(actions) != 0 {
		t.Fatalf("second dedupe = %+v, %v", actions, err)
	}

	// A local registration with different options overrides the global one and is kept.
	if err := InstallConfigHooks(dir, ConfigScopeLocal, []string{"pre-push"}, InstallHookOptions{LogLevel: "debug"}); err != nil {
		t.Fatal(err)
	}
	if actions, err := DedupeHooks(dir, []string{"pre-push"}); err != nil || len(actions) != 0 {
		t.Fatalf("dedupe of overriding registration = %+v, %v", actions, err)
	}

	for _, name := range HookNames {
		if removed, err := UninstallConfigHook(dir, ConfigScopeGlobal, name); err != nil || !removed {
			t.Fatalf("global uninstall of %s = %v, %v", name, removed, err)
		}
	}
	if out, _ := hookGit(dir, "config", "--global", "--get-regexp", "^hook\\."); len(out) != 0 {
		t.Fatalf("global config after uninstall = %q", out)
	}
	if h, err := readConfigHook(dir, "pre-push", ConfigScopeLocal); err != nil || h.state("pre-push") != HookStateInstalled {
		t.Fatalf("local registration after global uninstall = %+v, %v", h, err)
	}
}

func TestScanCommandLinesMatchMergedBlock(t *testing.T) {
	for _, name := range HookNames {
		script, err := hookScriptWithFlags(name, " --log-level debug")
		if err != nil {
			t.Fatal(err)
		}
		block, err := mergeBlock(name, " --log-level debug")
		if err != nil {
			t.Fatal(err)
		}
		got, want := scanCommandLines(block), scanCommandLines(script)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: merged block scan lines = %q, want %q", name, got, want)
		}
	}
}
