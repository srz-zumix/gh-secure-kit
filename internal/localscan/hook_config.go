package localscan

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kballard/go-shellquote"
	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

// ConfigScope selects the Git config file that holds a config-based hook registration.
type ConfigScope string

const (
	// ConfigScopeLocal is the repository-local Git config.
	ConfigScopeLocal ConfigScope = "local"
	// ConfigScopeGlobal is the user's global Git config.
	ConfigScopeGlobal ConfigScope = "global"
)

// HookTargets describes which hook installations an install or uninstall command operates on.
type HookTargets struct {
	// Files selects hook files in the repository's hooks directory.
	Files bool
	// Config selects config-based registrations in Scope.
	Config bool
	Scope  ConfigScope
}

// InstallModeFlags carries the install command flags that decide between file and config hooks.
type InstallModeFlags struct {
	// ConfigSet reports whether --config was given explicitly.
	ConfigSet bool
	Config    bool
	Global    bool
	// FileOnly reports whether a file-only flag (--force, --backup or --merge) was given.
	FileOnly bool
}

// ResolveInstallTargets decides whether install writes hook files or config registrations.
// Without an explicit --config, config hooks are used when Git supports them and no
// file-only flag is given.
func ResolveInstallTargets(path string, f InstallModeFlags) (HookTargets, error) {
	if f.Global {
		if f.ConfigSet && !f.Config {
			return HookTargets{}, errors.New("--global registers config-based hooks and cannot be combined with --config=false")
		}
		if f.FileOnly {
			return HookTargets{}, errors.New("--force, --backup and --merge apply only to hook files and cannot be combined with --global")
		}
		return HookTargets{Config: true, Scope: ConfigScopeGlobal}, nil
	}
	if f.ConfigSet {
		if f.Config && f.FileOnly {
			return HookTargets{}, errors.New("--force, --backup and --merge apply only to hook files and cannot be combined with --config")
		}
		return HookTargets{Files: !f.Config, Config: f.Config, Scope: ConfigScopeLocal}, nil
	}
	if !f.FileOnly && ConfigHooksSupported(path, ConfigScopeLocal) {
		return HookTargets{Config: true, Scope: ConfigScopeLocal}, nil
	}
	return HookTargets{Files: true}, nil
}

// UninstallModeFlags carries the uninstall command flags that select what to remove.
type UninstallModeFlags struct {
	// ConfigSet reports whether --config was given explicitly.
	ConfigSet bool
	Config    bool
	Global    bool
	Force     bool
}

// ResolveUninstallTargets decides what uninstall removes. Without --config or --global,
// both hook files and repository-local config registrations are removed.
func ResolveUninstallTargets(f UninstallModeFlags) (HookTargets, error) {
	if f.Global {
		if f.ConfigSet && !f.Config {
			return HookTargets{}, errors.New("--global removes config-based hooks and cannot be combined with --config=false")
		}
		if f.Force {
			return HookTargets{}, errors.New("--force applies only to hook files and cannot be combined with --global")
		}
		return HookTargets{Config: true, Scope: ConfigScopeGlobal}, nil
	}
	if f.ConfigSet {
		if f.Config && f.Force {
			return HookTargets{}, errors.New("--force applies only to hook files and cannot be combined with --config")
		}
		return HookTargets{Files: !f.Config, Config: f.Config, Scope: ConfigScopeLocal}, nil
	}
	return HookTargets{Files: true, Config: true, Scope: ConfigScopeLocal}, nil
}

func hookGit(path string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = path
	// Select the repository by --path, not by an inherited Git invocation.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_IMPLICIT_WORK_TREE",
			"GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_PREFIX":
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, err
}

func configHookKey(name string) string {
	return "hook.gh-secure-kit-secret-scanning-local-" + name
}

// hookConfigValues reads key from scope, or from every config source when scope is empty.
func hookConfigValues(path, key string, scope ConfigScope) ([]string, error) {
	args := []string{"config"}
	if scope != "" {
		args = append(args, "--"+string(scope), "--no-includes")
	}
	out, err := hookGit(path, append(args, "--null", "--get-all", key)...)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, nil // Key not found.
		}
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"), nil
}

type configHook struct {
	events, commands []string
}

// readConfigHook reads the registration from scope, or the effective one when scope is empty.
func readConfigHook(path, name string, scope ConfigScope) (configHook, error) {
	key := configHookKey(name)
	events, err := hookConfigValues(path, key+".event", scope)
	if err != nil {
		return configHook{}, err
	}
	commands, err := hookConfigValues(path, key+".command", scope)
	return configHook{events, commands}, err
}

func isManagedHookCommand(name, command string) bool {
	words, err := shellquote.Split(command)
	return err == nil && len(words) == 4 && words[0] == "sh" && words[1] == "-c" &&
		words[3] == hookMarker && strings.HasPrefix(words[2], hookHeader(name)+"\n")
}

func (h configHook) state(name string) HookState {
	if len(h.events) == 0 && len(h.commands) == 0 {
		return HookStateNotInstalled
	}
	if len(h.events) == 1 && h.events[0] == name && len(h.commands) == 1 && isManagedHookCommand(name, h.commands[0]) {
		return HookStateInstalled
	}
	return HookStateUnmanaged
}

// active reports whether Git runs a managed command for the event, given the
// effective registration merged across all config scopes.
func (h configHook) active(name string) bool {
	return len(h.commands) > 0 && slices.Contains(h.events, name) &&
		isManagedHookCommand(name, h.commands[len(h.commands)-1])
}

// configHookActive reports whether Git runs the managed registration for the event,
// which also requires config-hook support and the registration not being disabled.
func configHookActive(path, name string) bool {
	h, err := readConfigHook(path, name, "")
	if err != nil || !h.active(name) {
		return false
	}
	out, err := hookGit(path, "hook", "list", "-z", name)
	return err == nil && slices.Contains(strings.Split(string(out), "\x00"), strings.TrimPrefix(configHookKey(name), "hook."))
}

func probeConfigHooks(path string) error {
	const probe = "gh-secure-kit-config-hook-probe"
	// Listing the transient registration tests support without executing hooks or writing config.
	out, err := hookGit(path, "-c", "hook."+probe+".event=pre-commit",
		"-c", "hook."+probe+".command=:", "hook", "list", "-z", "pre-commit")
	if err != nil {
		return fmt.Errorf("config-based hooks require Git 2.54 or later and a valid target repository: %w", err)
	}
	if !slices.Contains(strings.Split(string(out), "\x00"), probe) {
		return errors.New("config-based hooks require Git 2.54 or later (Git did not list the configured hook)")
	}
	return nil
}

func requireConfigHooks(path string, scope ConfigScope) error {
	if scope == ConfigScopeGlobal {
		// Git ignores -c hook registrations outside a repository, so probe a scratch one.
		if _, err := hookGit(path, "rev-parse", "--git-dir"); err != nil {
			tmp, err := os.MkdirTemp("", "gh-secure-kit-hook-probe-")
			if err != nil {
				return fmt.Errorf("failed to create a temporary directory to probe Git: %w", err)
			}
			defer func() { _ = os.RemoveAll(tmp) }()
			if _, err := hookGit(tmp, "init", "--quiet"); err != nil {
				return fmt.Errorf("failed to create a temporary repository to probe Git: %w", err)
			}
			path = tmp
		}
	}
	return probeConfigHooks(path)
}

// ConfigHooksSupported reports whether Git supports config-based hooks for the target.
func ConfigHooksSupported(path string, scope ConfigScope) bool {
	return requireConfigHooks(path, scope) == nil
}

// InstallConfigHooks registers the standalone scan commands in the Git config of scope.
func InstallConfigHooks(path string, scope ConfigScope, names []string, opts InstallHookOptions) error {
	if err := requireConfigHooks(path, scope); err != nil {
		return err
	}
	flags, err := scanFlags(opts.LogLevel, opts.Verify, opts.Exclude, opts.VerifyHosts...)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := installConfigHook(path, scope, name, flags); err != nil {
			return fmt.Errorf("failed to install the %s config hook: %w", name, err)
		}
		logger.Info("installed git config hook", "hook", name, "scope", scope)
		// Git runs the config commands and the executable hook file for the event.
		if dir, err := hookGit(path, "rev-parse", "--path-format=absolute", "--git-path", "hooks"); err == nil {
			file := filepath.Join(strings.TrimSuffix(string(dir), "\n"), name)
			if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				warnDuplicateHook(name)
			}
		}
	}
	return nil
}

// readConfigHookScopes reads the local, global and effective registrations, failing when
// a registration in any scope was not generated by this tool or comes from another source.
func readConfigHookScopes(path, name string) (local, global configHook, err error) {
	// Outside a repository, as with a global install from any directory, there is no local config.
	if _, repoErr := hookGit(path, "rev-parse", "--git-dir"); repoErr == nil {
		if local, err = readConfigHook(path, name, ConfigScopeLocal); err != nil {
			return
		}
	}
	if global, err = readConfigHook(path, name, ConfigScopeGlobal); err != nil {
		return
	}
	effective, err := readConfigHook(path, name, "")
	if err != nil {
		return
	}
	if local.state(name) == HookStateUnmanaged || global.state(name) == HookStateUnmanaged ||
		!slices.Equal(effective.events, slices.Concat(global.events, local.events)) ||
		!slices.Equal(effective.commands, slices.Concat(global.commands, local.commands)) {
		err = fmt.Errorf("config key %s conflicts with an existing registration", configHookKey(name))
	}
	return
}

func installConfigHook(path string, scope ConfigScope, name, flags string) error {
	script, err := hookScriptWithFlags(name, flags)
	if err != nil {
		return err
	}
	local, global, err := readConfigHookScopes(path, name)
	if err != nil {
		return err
	}
	current := local
	if scope == ConfigScopeGlobal {
		current = global
	}
	key := configHookKey(name)
	scopeFlag := "--" + string(scope)
	// sh consumes the marker as $0 and receives Git's hook arguments as $1, $2, etc.
	command := shellquote.Join("sh", "-c", script, hookMarker)
	if _, err := hookGit(path, "config", scopeFlag, key+".command", command); err != nil {
		return err
	}
	if current.state(name) == HookStateInstalled {
		return nil // Update the command without adding another event.
	}
	if _, err := hookGit(path, "config", scopeFlag, key+".event", name); err != nil {
		_, cleanupErr := hookGit(path, "config", scopeFlag, "--fixed-value", "--unset", key+".command", command)
		return errors.Join(err, cleanupErr)
	}
	return nil
}

// UninstallConfigHook removes only a recognized registration from the Git config of scope.
func UninstallConfigHook(path string, scope ConfigScope, name string) (bool, error) {
	h, err := readConfigHook(path, name, scope)
	if err != nil || h.state(name) != HookStateInstalled {
		return false, err
	}
	key := configHookKey(name)
	scopeFlag := "--" + string(scope)
	if _, err := hookGit(path, "config", scopeFlag, "--fixed-value", "--unset", key+".event", name); err != nil {
		return false, err
	}
	_, err = hookGit(path, "config", scopeFlag, "--fixed-value", "--unset", key+".command", h.commands[0])
	return err == nil, err
}

// RepositoryHookStatuses reports the file, repository-local config and global config states.
func RepositoryHookStatuses(path string) ([]HookStatus, error) {
	dir, err := HooksDir(path)
	if err != nil {
		return nil, err
	}
	statuses, err := HookStatuses(dir, HookNames)
	if err != nil {
		return nil, err
	}
	for i := range statuses {
		name := statuses[i].Name
		local, err := readConfigHook(path, name, ConfigScopeLocal)
		if err != nil {
			return nil, err
		}
		global, err := readConfigHook(path, name, ConfigScopeGlobal)
		if err != nil {
			return nil, err
		}
		statuses[i].ConfigState = local.state(name)
		statuses[i].GlobalConfigState = global.state(name)
	}
	return statuses, nil
}

// WarnIfConfigHookInstalled warns when installing a file alongside an active config registration.
func WarnIfConfigHookInstalled(path, name string) {
	if configHookActive(path, name) {
		warnDuplicateHook(name)
	}
}

func warnDuplicateHook(name string) {
	logger.Warn("file and config hooks are both configured; the scan may run twice, run 'gh secure-kit secret-scanning local hook dedupe' to resolve it", "hook", name)
}

// DedupeAction describes a duplicate hook installation removed by DedupeHooks.
type DedupeAction struct {
	Hook   string
	Target string
	Reason string
}

// DedupeHooks removes redundant scan installations so each event runs the scan once.
// A repository-local registration identical to the global one is removed.
// A managed hook file or merged block is removed only when its scan commands
// match an active managed config registration for the event and its directory
// resolves to the common Git directory's hooks subdirectory.
// Unmanaged hooks and registrations are never touched.
func DedupeHooks(path string, names []string) ([]DedupeAction, error) {
	dir, err := HooksDir(path)
	if err != nil {
		return nil, err
	}
	var actions []DedupeAction
	for _, name := range names {
		local, global, err := readConfigHookScopes(path, name)
		if err != nil {
			return actions, err
		}
		if local.state(name) == HookStateInstalled && global.state(name) == HookStateInstalled &&
			local.commands[0] == global.commands[0] {
			if _, err := UninstallConfigHook(path, ConfigScopeLocal, name); err != nil {
				return actions, err
			}
			actions = append(actions, DedupeAction{Hook: name, Target: "local config", Reason: "identical to the global config registration"})
		}
		if !configHookActive(path, name) {
			continue
		}
		file := filepath.Join(dir, name)
		state, err := hookStateAt(file)
		if err != nil {
			return actions, err
		}
		if state != HookStateInstalled && state != HookStateMerged {
			continue
		}
		if !repositoryOwnsHooksDir(path, dir) {
			logger.Warn("keeping the hook file because the hooks directory may be shared with other repositories (core.hooksPath)", "hook", name, "file", file)
			continue
		}
		same, err := sameScanCommand(path, name, file)
		if err != nil {
			return actions, err
		}
		if !same {
			logger.Warn("keeping the hook file because its scan options differ from the config registration", "hook", name, "file", file)
			continue
		}
		if _, err := UninstallHook(dir, name, false); err != nil {
			return actions, err
		}
		actions = append(actions, DedupeAction{Hook: name, Target: file, Reason: "the config registration already runs the scan"})
	}
	return actions, nil
}

// repositoryOwnsHooksDir reports whether dir is the repository's own hooks directory,
// as opposed to a core.hooksPath directory that other repositories may share.
func repositoryOwnsHooksDir(path, dir string) bool {
	out, err := hookGit(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return false
	}
	own, err1 := filepath.EvalSymlinks(filepath.Join(strings.TrimSuffix(string(out), "\n"), "hooks"))
	target, err2 := filepath.EvalSymlinks(dir)
	return err1 == nil && err2 == nil && own == target
}

// scanCommandLines extracts the normalized scan command lines from a hook script.
func scanCommandLines(script string) []string {
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "secret-scanning local check") {
			continue
		}
		line = strings.TrimPrefix(line, "exec ")
		line = strings.TrimSuffix(line, " || exit 1")
		// Merged blocks prefix their shell variables to avoid clobbering the original hook.
		line = strings.ReplaceAll(line, "$__ghsk_", "$")
		lines = append(lines, line)
	}
	return lines
}

// sameScanCommand reports whether the hook file runs the scan with the same options
// as the effective config registration for the event.
func sameScanCommand(path, name, file string) (bool, error) {
	h, err := readConfigHook(path, name, "")
	if err != nil || len(h.commands) == 0 {
		return false, err
	}
	words, err := shellquote.Split(h.commands[len(h.commands)-1])
	if err != nil || len(words) != 4 {
		return false, nil
	}
	content, _, err := readHookFile(file)
	if err != nil {
		return false, err
	}
	if start, end, found, err := findMergeBlock(content); err == nil && found {
		content = content[start:end]
	}
	fileLines, configLines := scanCommandLines(content), scanCommandLines(words[2])
	return len(fileLines) > 0 && slices.Equal(fileLines, configLines), nil
}
