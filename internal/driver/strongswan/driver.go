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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/render"
)

// Driver applies configuration to the strongSwan instance that reads Path.
type Driver struct {
	// Path is the swanctl.conf file Simpul manages.
	Path string
	// Bin is the swanctl executable used to reload configuration.
	Bin string
	// Runner runs commands; tests replace it to simulate the daemon.
	Runner Runner
}

// New returns a driver for the given swanctl.conf path.
func New(path string) *Driver {
	return &Driver{Path: path, Bin: "swanctl", Runner: OSRunner{}}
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

// Plan compares the file on disk with want.
func (d *Driver) Plan(ctx context.Context, device driver.Device, want driver.Desired) (driver.Diff, error) {
	observed, err := d.Read(ctx, device)
	if err != nil {
		return driver.Diff{}, err
	}
	diff := driver.Compare(observed, want)
	diff.Device = device
	return diff, nil
}

// Apply writes the desired state, reloads strongSwan, and verifies the result.
//
// An empty diff changes nothing: no backup, no write, no reload. That is what
// makes a second apply against the same state a no-op. If reloading fails the
// previous file is restored and reloaded, so a failed apply leaves the device
// on the configuration it had before.
func (d *Driver) Apply(ctx context.Context, _ driver.Device, diff driver.Diff, opts driver.ApplyOpts) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.DryRun || diff.Empty() {
		return nil
	}

	text, err := render.Text(diff.Want())
	if err != nil {
		return fmt.Errorf("render config: %w", err)
	}

	previous, hadPrevious, err := readExisting(d.Path)
	if err != nil {
		return fmt.Errorf("read current config: %w", err)
	}
	if hadPrevious {
		if err := os.WriteFile(d.Path+".bak", previous, 0o600); err != nil {
			return fmt.Errorf("backup %s: %w", d.Path+".bak", err)
		}
	}
	if err := writeAtomic(d.Path, []byte(text)); err != nil {
		return err
	}

	if reloadErr := d.reload(ctx); reloadErr != nil {
		if restoreErr := restore(d.Path, previous, hadPrevious); restoreErr != nil {
			return fmt.Errorf("reload failed (%v); restoring the previous config failed: %w", reloadErr, restoreErr)
		}
		if again := d.reload(ctx); again != nil {
			return fmt.Errorf("reload failed (%v); previous config restored but reloading it also failed: %w", reloadErr, again)
		}
		return fmt.Errorf("reload failed; previous config restored: %w", reloadErr)
	}

	return d.verify(ctx, diff)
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

// reload asks the daemon to load the managed file.
func (d *Driver) reload(ctx context.Context) error {
	output, err := d.Runner.Run(ctx, d.Bin, "--load-all", "--file", d.Path)
	if err == nil {
		return nil
	}
	if message := strings.TrimSpace(string(output)); message != "" {
		return fmt.Errorf("%s --load-all --file %s failed: %w: %s", d.Bin, d.Path, err, message)
	}
	return fmt.Errorf("%s --load-all --file %s failed: %w", d.Bin, d.Path, err)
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
