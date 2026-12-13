// Package strongswan implements Simpul's driver for strongSwan's swanctl
// interface. It owns one swanctl.conf file: Read parses that file, Plan diffs
// it against the desired config, and Apply writes it, reloads charon, and
// verifies the result.
//
// The driver keeps no state of its own. Every call starts from the file, so a
// restart of Simpul cannot desynchronize it from the device.
package strongswan

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/render"
)

// ConfigError marks a failure caused by Simpul's managed config or credentials
// rather than by the daemon. Reconcile treats it as fatal instead of retrying.
type ConfigError struct {
	Err error
}

func (e *ConfigError) Error() string { return e.Err.Error() }
func (e *ConfigError) Unwrap() error { return e.Err }

// IsConfigError reports whether err came from rendering, resolving, or writing
// the managed config.
func IsConfigError(err error) bool {
	var target *ConfigError
	return errors.As(err, &target)
}

func configError(err error) error {
	if err == nil {
		return nil
	}
	return &ConfigError{Err: err}
}

// Driver applies configuration to the strongSwan instance that reads Path.
type Driver struct {
	// Path is the swanctl.conf file Simpul manages.
	Path string
	// Bin is the swanctl executable used to reload configuration.
	Bin string
	// Runner runs commands; tests replace it to simulate the daemon.
	Runner Runner
	// ViciSocket is charon's control socket. Health uses it, not the
	// swanctl binary, so it works independently of the file.
	ViciSocket string
	// Vici replaces the socket client in tests.
	Vici Vici
}

// New returns a driver for the given swanctl.conf path.
func New(path string) *Driver {
	return &Driver{Path: path, Bin: "swanctl", Runner: OSRunner{}, ViciSocket: DefaultViciSocket}
}

// Name implements driver.Driver.
func (d *Driver) Name() string { return "strongswan" }

// Read parses the managed swanctl.conf. A missing file means the device
// enforces nothing yet, not that the read failed.
func (d *Driver) Read(ctx context.Context, _ driver.Device) (driver.Observed, error) {
	if err := ctx.Err(); err != nil {
		return driver.Observed{}, err
	}
	data, err := os.ReadFile(d.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return driver.Observed{}, nil
	}
	if err != nil {
		return driver.Observed{}, fmt.Errorf("read %s: %w", d.Path, err)
	}
	config, err := parseConfig(data)
	if err != nil {
		return driver.Observed{}, fmt.Errorf("parse %s: %w", d.Path, err)
	}
	return config, nil
}

// Health asks charon what SAs it has, over vici. It never reads the managed
// file, so a daemon that lost its state shows up here even when the file is
// intact, and a down tunnel cannot influence Plan.
func (d *Driver) Health(ctx context.Context, _ driver.Device) (driver.Health, error) {
	if err := ctx.Err(); err != nil {
		return driver.Health{}, err
	}
	vici := d.Vici
	if vici == nil {
		vici = &SocketVici{Socket: d.ViciSocket}
	}
	ctx, cancel := context.WithTimeout(ctx, viciTimeout)
	defer cancel()

	loaded, err := vici.LoadedConnections(ctx)
	if err != nil {
		return driver.Health{}, fmt.Errorf("list loaded connections: %w", err)
	}
	sas, err := vici.ListSAs(ctx)
	if err != nil {
		return driver.Health{}, fmt.Errorf("list SAs: %w", err)
	}
	return buildHealth(loaded, sas), nil
}

// Plan compares the file on disk with want.
func (d *Driver) Plan(ctx context.Context, device driver.Device, want driver.Desired) (driver.Diff, error) {
	observed, err := d.Read(ctx, device)
	if err != nil {
		return driver.Diff{}, err
	}
	fingerprint, err := SecretFingerprint(want.Secrets)
	if err != nil {
		return driver.Diff{}, err
	}
	diff := driver.Compare(observed, want)
	diff.Device = device
	diff.SecretFingerprint = fingerprint
	diff.PlanID = driver.FingerprintWithSecrets(want, fingerprint)
	return diff, nil
}

// Apply writes the desired state, reloads strongSwan, and verifies the result.
//
// An empty diff changes nothing: no backup, no write, no reload. That is what
// makes a second apply against the same state a no-op. If reloading fails the
// previous file is restored and reloaded, so a failed apply leaves the device
// on the configuration it had before.
//
// The managed file keeps secret references rather than values. swanctl has no
// syntax for environment references, so the file handed to it is written to a
// private temporary sibling with the referenced secrets resolved. The managed
// file, its backup, and the repository never contain a value.
func (d *Driver) Apply(ctx context.Context, _ driver.Device, diff driver.Diff, opts driver.ApplyOpts) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.DryRun || diff.Empty() {
		return nil
	}

	text, err := render.Text(diff.Want())
	if err != nil {
		return configError(fmt.Errorf("render config: %w", err))
	}
	// Resolve secrets before touching the device: a missing value must fail
	// the apply without writing a config the daemon cannot authenticate with.
	if _, err := expandSecrets(text, os.LookupEnv); err != nil {
		return configError(err)
	}

	previous, hadPrevious, err := readExisting(d.Path)
	if err != nil {
		return configError(fmt.Errorf("read current config: %w", err))
	}
	if hadPrevious {
		if err := os.WriteFile(d.Path+".bak", previous, 0o600); err != nil {
			return configError(fmt.Errorf("backup %s: %w", d.Path+".bak", err))
		}
	}
	if err := writeAtomic(d.Path, []byte(text)); err != nil {
		return configError(err)
	}

	if reloadErr := d.load(ctx, []byte(text)); reloadErr != nil {
		if restoreErr := restore(d.Path, previous, hadPrevious); restoreErr != nil {
			return configError(fmt.Errorf("reload failed (%v); restoring the previous config failed: %w", reloadErr, restoreErr))
		}
		if again := d.load(ctx, previousOrEmpty(previous, hadPrevious)); again != nil {
			return fmt.Errorf("reload failed (%v); previous config restored but reloading it also failed: %w", reloadErr, again)
		}
		return fmt.Errorf("reload failed; previous config restored: %w", reloadErr)
	}

	return configError(d.verify(ctx, diff))
}

// verify re-reads the file and checks that it now matches the plan. A load that
// exits zero but wrote a config Simpul cannot reproduce is still a failure.
func (d *Driver) verify(ctx context.Context, diff driver.Diff) error {
	observed, err := d.Read(ctx, diff.Device)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if remaining := driver.Compare(observed, diff.Want()); !remaining.Empty() {
		return fmt.Errorf("verify: config on disk still differs from the plan: %s", remaining.Summary())
	}
	return nil
}

// load hands a rendered config to swanctl. Secret references are resolved into
// a private temporary file first, because swanctl reads values, not
// environment references. The managed file is never handed over as-is when it
// contains a reference, and the temporary file is removed before load returns.
func (d *Driver) load(ctx context.Context, text []byte) error {
	expanded, err := expandSecrets(string(text), os.LookupEnv)
	if err != nil {
		return configError(err)
	}

	directory := filepath.Dir(d.Path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return configError(fmt.Errorf("create %s: %w", directory, err))
	}
	temp, err := os.CreateTemp(directory, ".simpul-load-*.conf")
	if err != nil {
		return configError(fmt.Errorf("write load config: %w", err))
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := temp.WriteString(expanded); err != nil {
		temp.Close()
		return configError(fmt.Errorf("write load config: %w", err))
	}
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return configError(fmt.Errorf("chmod %s: %w", tempPath, err))
	}
	if err := temp.Close(); err != nil {
		return configError(fmt.Errorf("write load config: %w", err))
	}

	return d.runLoad(ctx, tempPath)
}

// runLoad asks the daemon to load one file.
func (d *Driver) runLoad(ctx context.Context, path string) error {
	output, err := d.Runner.Run(ctx, d.Bin, "--load-all", "--file", path)
	if err == nil {
		return nil
	}
	if message := strings.TrimSpace(string(output)); message != "" {
		return fmt.Errorf("%s --load-all --file %s failed: %w: %s", d.Bin, path, err, message)
	}
	return fmt.Errorf("%s --load-all --file %s failed: %w", d.Bin, path, err)
}

// secretReference matches the reference render.Text writes for a PSK.
var secretReference = regexp.MustCompile(`secret = "%env:([A-Za-z_][A-Za-z0-9_]*)%"`)

// expandSecrets replaces every secret reference with the value of the named
// environment variable. The value is base64-encoded behind swanctl's "0s"
// prefix, so a PSK containing quotes, backslashes, or spaces survives the
// config syntax unchanged.
func expandSecrets(text string, lookup func(string) (string, bool)) (string, error) {
	var missing []string
	seen := make(map[string]struct{})
	expanded := secretReference.ReplaceAllStringFunc(text, func(line string) string {
		match := secretReference.FindStringSubmatch(line)
		name := match[1]
		value, found := lookup(name)
		if !found || value == "" {
			if _, reported := seen[name]; !reported {
				seen[name] = struct{}{}
				missing = append(missing, name)
			}
			return line
		}
		return `secret = "0s` + base64.StdEncoding.EncodeToString([]byte(value)) + `"`
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("secret references environment %s, which is not set or empty; export it before applying",
			strings.Join(missing, ", "))
	}
	if strings.Contains(expanded, "%env:") {
		return "", fmt.Errorf("config holds a secret reference this driver cannot resolve; it must look like secret = \"%%env:NAME%%\"")
	}
	return expanded, nil
}

// previousOrEmpty returns the config to reload after a failed apply. A device
// with no previous file must end with no managed connections, not with the
// half-loaded file that failed.
func previousOrEmpty(previous []byte, existed bool) []byte {
	if existed {
		return previous
	}
	return []byte("connections {\n}\n\nsecrets {\n}\n")
}

// restore puts the previous file back, or removes the file when there was none.
func restore(path string, previous []byte, existed bool) error {
	if !existed {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeAtomic(path, previous)
}

func readExisting(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// writeAtomic writes a file through a temporary sibling and a rename, so a
// reader never sees a half-written config.
func writeAtomic(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", directory, err)
	}

	temp, err := os.CreateTemp(directory, ".simpul-*.tmp")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)

	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
