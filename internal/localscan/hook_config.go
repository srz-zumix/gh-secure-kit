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

func hookConfigValues(path, key string, local bool) ([]string, error) {
	args := []string{"config"}
	if local {
		args = append(args, "--local", "--no-includes")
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

func readConfigHook(path, name string, local bool) (configHook, error) {
	key := configHookKey(name)
	events, err := hookConfigValues(path, key+".event", local)
	if err != nil {
		return configHook{}, err
	}
	commands, err := hookConfigValues(path, key+".command", local)
	return configHook{events, commands}, err
}

func (h configHook) state(name string) HookState {
	if len(h.events) == 0 && len(h.commands) == 0 {
		return HookStateNotInstalled
	}
	if len(h.events) == 1 && h.events[0] == name && len(h.commands) == 1 {
		words, err := shellquote.Split(h.commands[0])
		if err == nil && len(words) == 4 && words[0] == "sh" && words[1] == "-c" &&
			words[3] == hookMarker && strings.HasPrefix(words[2], hookHeader(name)+"\n") {
			return HookStateInstalled
		}
	}
	return HookStateUnmanaged
}

func requireConfigHooks(path string) error {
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

// InstallConfigHooks registers the standalone scan commands in the repository's local Git config.
func InstallConfigHooks(path string, names []string, opts InstallHookOptions) error {
	if err := requireConfigHooks(path); err != nil {
		return err
	}
	flags, err := scanFlags(opts.LogLevel, opts.Verify, opts.Exclude, opts.VerifyHost)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := installConfigHook(path, name, flags); err != nil {
			return fmt.Errorf("failed to install the %s config hook: %w", name, err)
		}
		logger.Info("installed git config hook", "hook", name)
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

func installConfigHook(path, name, flags string) error {
	script, err := hookScriptWithFlags(name, flags)
	if err != nil {
		return err
	}
	local, err := readConfigHook(path, name, true)
	if err != nil {
		return err
	}
	effective, err := readConfigHook(path, name, false)
	if err != nil {
		return err
	}
	if local.state(name) == HookStateUnmanaged || !slices.Equal(local.events, effective.events) ||
		!slices.Equal(local.commands, effective.commands) {
		return fmt.Errorf("config key %s conflicts with an existing registration", configHookKey(name))
	}
	key := configHookKey(name)
	// sh consumes the marker as $0 and receives Git's hook arguments as $1, $2, etc.
	command := shellquote.Join("sh", "-c", script, hookMarker)
	if _, err := hookGit(path, "config", "--local", key+".command", command); err != nil {
		return err
	}
	if local.state(name) == HookStateInstalled {
		return nil // Update the command without adding another event.
	}
	if _, err := hookGit(path, "config", "--local", key+".event", name); err != nil {
		_, cleanupErr := hookGit(path, "config", "--local", "--fixed-value", "--unset", key+".command", command)
		return errors.Join(err, cleanupErr)
	}
	return nil
}

// UninstallConfigHook removes only a recognized registration from the local Git config.
func UninstallConfigHook(path, name string) (bool, error) {
	h, err := readConfigHook(path, name, true)
	if err != nil || h.state(name) != HookStateInstalled {
		return false, err
	}
	key := configHookKey(name)
	if _, err := hookGit(path, "config", "--local", "--fixed-value", "--unset", key+".event", name); err != nil {
		return false, err
	}
	_, err = hookGit(path, "config", "--local", "--fixed-value", "--unset", key+".command", h.commands[0])
	return err == nil, err
}

// RepositoryHookStatuses reports both file and repository-local config state.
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
		h, err := readConfigHook(path, statuses[i].Name, true)
		if err != nil {
			return nil, err
		}
		statuses[i].ConfigState = h.state(statuses[i].Name)
	}
	return statuses, nil
}

// WarnIfConfigHookInstalled warns when installing a file alongside a config registration.
func WarnIfConfigHookInstalled(path, name string) {
	if h, err := readConfigHook(path, name, false); err == nil && h.state(name) == HookStateInstalled {
		warnDuplicateHook(name)
	}
}

func warnDuplicateHook(name string) {
	logger.Warn("file and config hooks are both configured; the scan may run twice", "hook", name)
}
