// Command simpul validates an intent file and applies it to a device.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/driver/strongswan"
	"github.com/restuhaqza/simpul-net/internal/intent"
	"github.com/restuhaqza/simpul-net/internal/policy"
	"github.com/restuhaqza/simpul-net/internal/render"
	"github.com/restuhaqza/simpul-net/internal/resolve"
	"github.com/restuhaqza/simpul-net/internal/store"
)

// version is printed by "simpul version" and bumped when the tool ships.
const version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches one command and returns the process exit code: 0 on success,
// 1 when the intent or the device fails, and 2 when the command itself is
// wrong or unsafe.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "apply":
		return runApply(args[1:], stdout, stderr)
	case "observe":
		return runObserve(args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "simpul: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `simpul manages IPsec VPN policy from an intent file.

usage:
  simpul validate <intent.yaml>             check an intent file and print its groups
  simpul plan <intent.yaml>                 show what apply would change
  simpul apply <intent.yaml> --reason TEXT  apply a plan and record it in the audit log
  simpul observe                            show the configuration on the device
  simpul version                            print the tool version

device flags for plan, apply, and observe:
  --config PATH        swanctl.conf to manage (default /etc/swanctl/swanctl.conf)
  --swanctl-bin PATH   swanctl executable (default swanctl)
  --device NAME        device label used in output and audit (default localhost)
  --db PATH            audit database (default simpul.db)

apply flags:
  --reason TEXT        required; why this apply is happening
  --actor NAME         who is applying (default $SIMPUL_ACTOR, then $USER)
  --dry-run            plan only, change nothing
`)
}

// deviceFlags are the flags shared by plan, apply, and observe.
type deviceFlags struct {
	config string
	bin    string
	device string
	db     string
}

func (f *deviceFlags) add(fs *flag.FlagSet) {
	fs.StringVar(&f.config, "config", envOr("SIMPUL_SWANCTL_CONF", "/etc/swanctl/swanctl.conf"), "swanctl.conf to manage")
	fs.StringVar(&f.bin, "swanctl-bin", envOr("SIMPUL_SWANCTL_BIN", "swanctl"), "swanctl executable")
	fs.StringVar(&f.device, "device", "localhost", "device label")
	fs.StringVar(&f.db, "db", envOr("SIMPUL_DB", "simpul.db"), "audit database")
}

func (f deviceFlags) target() driver.Device { return driver.Device{Name: f.device} }

// intentCheck is the result of validating an intent, kept together so every
// command reports problems the same way.
type intentCheck struct {
	problems    []intent.Problem
	resolutions []resolve.GroupResolution
	resolveErr  error
}

func (c intentCheck) failed() bool { return len(c.problems) > 0 || c.resolveErr != nil }

// loadIntent loads an intent and checks it: referential integrity, built-in
// policy rules, and group resolution.
func loadIntent(path string) (*intent.Intent, intentCheck, error) {
	in, err := intent.Load(path)
	if err != nil {
		return nil, intentCheck{}, err
	}

	problems := intent.Validate(in)
	problems = append(problems, policy.Check(in)...)
	intent.SortProblems(problems)

	resolutions, resolveErr := resolve.ResolveGroups(in)
	return in, intentCheck{problems: problems, resolutions: resolutions, resolveErr: resolveErr}, nil
}

// writeProblems prints every problem, including group resolution failures.
func writeProblems(w io.Writer, check intentCheck) {
	for _, problem := range check.problems {
		fmt.Fprintf(w, "  - %s\n", problem)
	}
	var groupErr *resolve.Error
	if errors.As(check.resolveErr, &groupErr) {
		for _, problem := range groupErr.Problems {
			fmt.Fprintf(w, "  - %s\n", problem)
		}
	} else if check.resolveErr != nil {
		fmt.Fprintf(w, "  - %s\n", check.resolveErr)
	}
}

func writeSummary(w io.Writer, path string, in *intent.Intent) {
	fmt.Fprintf(w, "intent: %s\n", path)
	fmt.Fprintf(w, "  devices=%d prefixes=%d groups=%d tunnels=%d policies=%d\n",
		len(in.Devices), len(in.Prefixes), len(in.Groups), len(in.Tunnels), len(in.Policies))
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), "usage: simpul version") }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	fmt.Fprintf(stdout, "simpul version %s\n", version)
	return 0
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), "usage: simpul validate <intent.yaml>") }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	path := fs.Arg(0)

	in, check, err := loadIntent(path)
	if err != nil {
		fmt.Fprintf(stderr, "simpul validate: %v\n", err)
		return 1
	}

	writeSummary(stdout, path, in)

	if check.failed() {
		fmt.Fprintln(stderr)
		writeProblems(stderr, check)
		fmt.Fprintf(stderr, "\nFAILED: intent is not valid\n")
		return 1
	}

	width := 0
	for _, resolution := range check.resolutions {
		if len(resolution.Group.Name) > width {
			width = len(resolution.Group.Name)
		}
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "resolved groups:")
	for _, resolution := range check.resolutions {
		fmt.Fprintf(stdout, "  %-*s  %s -> %d %s\n",
			width, resolution.Group.Name, resolution.Group.Selector,
			len(resolution.Prefixes), plural(len(resolution.Prefixes), "prefix", "prefixes"))
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "OK: intent is valid")
	return 0
}

func runPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: simpul plan <intent.yaml> [--config PATH] [--swanctl-bin PATH] [--device NAME]")
	}
	var flags deviceFlags
	flags.add(fs)

	positional, err := parseArgs(fs, args, map[string]bool{"config": true, "swanctl-bin": true, "device": true, "db": true})
	if err != nil {
		return 2
	}
	if len(positional) != 1 {
		fs.Usage()
		return 2
	}
	path := positional[0]

	in, check, err := loadIntent(path)
	if err != nil {
		fmt.Fprintf(stderr, "simpul plan: %v\n", err)
		return 1
	}
	writeSummary(stdout, path, in)
	if check.failed() {
		fmt.Fprintln(stderr)
		writeProblems(stderr, check)
		fmt.Fprintf(stderr, "\nFAILED: intent is not valid\n")
		return 1
	}

	config, err := render.Render(in)
	if err != nil {
		fmt.Fprintf(stderr, "simpul plan: %v\n", err)
		return 1
	}

	ctx := context.Background()
	target := newDriver(flags)
	diff, err := target.Plan(ctx, flags.target(), config)
	if err != nil {
		fmt.Fprintf(stderr, "simpul plan: %v\n", err)
		return 1
	}

	printPlan(stdout, flags, target.Name(), diff)
	return 0
}

func runApply(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: simpul apply <intent.yaml> --reason TEXT [--actor NAME] [--dry-run]

  --config PATH        swanctl.conf to manage
  --swanctl-bin PATH   swanctl executable
  --device NAME        device label
  --db PATH            audit database`)
	}
	var flags deviceFlags
	flags.add(fs)
	reason := fs.String("reason", "", "why this apply is happening (required)")
	actor := fs.String("actor", envOr("SIMPUL_ACTOR", os.Getenv("USER")), "who is applying")
	dryRun := fs.Bool("dry-run", false, "plan only, change nothing")

	positional, err := parseArgs(fs, args, map[string]bool{
		"config": true, "swanctl-bin": true, "device": true, "db": true,
		"reason": true, "actor": true,
	})
	if err != nil {
		return 2
	}
	if len(positional) != 1 {
		fs.Usage()
		return 2
	}
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(stderr, "simpul apply: --reason is required, because every apply is written to the audit log")
		fs.Usage()
		return 2
	}
	path := positional[0]

	in, check, err := loadIntent(path)
	if err != nil {
		fmt.Fprintf(stderr, "simpul apply: %v\n", err)
		return 1
	}
	writeSummary(stdout, path, in)
	if check.failed() {
		fmt.Fprintln(stderr)
		writeProblems(stderr, check)
		fmt.Fprintf(stderr, "\nFAILED: intent is not valid\n")
		return 1
	}

	config, err := render.Render(in)
	if err != nil {
		fmt.Fprintf(stderr, "simpul apply: %v\n", err)
		return 1
	}

	ctx := context.Background()
	target := newDriver(flags)
	diff, err := target.Plan(ctx, flags.target(), config)
	if err != nil {
		fmt.Fprintf(stderr, "simpul apply: %v\n", err)
		return 1
	}
	printPlan(stdout, flags, target.Name(), diff)

	if *dryRun {
		fmt.Fprintln(stdout, "\ndry run: nothing written, nothing audited")
		return 0
	}

	applyErr := target.Apply(ctx, flags.target(), diff, driver.ApplyOpts{Reason: *reason})
	result := "applied"
	if diff.Empty() {
		result = "noop"
	}
	if applyErr != nil {
		result = "failed: " + applyErr.Error()
	}

	auditID, auditErr := recordAudit(ctx, flags.db, store.AuditRecord{
		At:      time.Now(),
		Actor:   actorOrUnknown(*actor),
		Action:  "apply",
		Object:  path,
		PlanID:  diff.PlanID,
		Summary: diff.Summary(),
		Reason:  strings.TrimSpace(*reason),
		Result:  result,
	})

	if applyErr != nil {
		fmt.Fprintf(stderr, "simpul apply: %v\n", applyErr)
		if auditErr != nil {
			fmt.Fprintf(stderr, "simpul apply: the failure could not be audited: %v\n", auditErr)
			return 1
		}
		fmt.Fprintf(stderr, "audit: recorded as %d with result %q\n", auditID, result)
		return 1
	}
	if auditErr != nil {
		fmt.Fprintf(stderr, "simpul apply: config applied but the audit entry failed: %v\n", auditErr)
		return 1
	}

	if diff.Empty() {
		fmt.Fprintln(stdout, "\nno changes: nothing written")
	} else {
		fmt.Fprintf(stdout, "\napplied: wrote %s and reloaded with %s\n", flags.config, flags.bin)
	}
	fmt.Fprintf(stdout, "audit: recorded as %d (%s)\n", auditID, result)
	return 0
}

func runObserve(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: simpul observe [--config PATH] [--swanctl-bin PATH] [--device NAME]")
	}
	var flags deviceFlags
	flags.add(fs)

	positional, err := parseArgs(fs, args, map[string]bool{"config": true, "swanctl-bin": true, "device": true, "db": true})
	if err != nil {
		return 2
	}
	if len(positional) != 0 {
		fs.Usage()
		return 2
	}

	ctx := context.Background()
	target := newDriver(flags)
	observed, err := target.Read(ctx, flags.target())
	if err != nil {
		fmt.Fprintf(stderr, "simpul observe: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "device: %s (%s)\nconfig: %s\n\n", flags.device, target.Name(), flags.config)
	if len(observed.Connections) == 0 && len(observed.Secrets) == 0 {
		fmt.Fprintln(stdout, "no configuration: the device enforces nothing yet")
		return 0
	}

	fmt.Fprintf(stdout, "connections: %d\n", len(observed.Connections))
	for _, connection := range observed.Connections {
		fmt.Fprintf(stdout, "  %s  local=%s remote=%s children=%d\n",
			connection.Name,
			strings.Join(connection.LocalAddrs, ","),
			strings.Join(connection.RemoteAddrs, ","),
			len(connection.Children))
		for _, child := range connection.Children {
			fmt.Fprintf(stdout, "    %s  local_ts=%s remote_ts=%s\n",
				child.Name,
				strings.Join(child.LocalTS, ","),
				strings.Join(child.RemoteTS, ","))
		}
	}

	fmt.Fprintf(stdout, "\nsecrets: %d\n", len(observed.Secrets))
	for _, secret := range observed.Secrets {
		fmt.Fprintf(stdout, "  %s  id=%s ref=%s\n", secret.Name, secret.ID, maskRef(secret.Ref))
	}
	return 0
}

func newDriver(flags deviceFlags) *strongswan.Driver {
	target := strongswan.New(flags.config)
	target.Bin = flags.bin
	return target
}

func printPlan(w io.Writer, flags deviceFlags, driverName string, diff driver.Diff) {
	fmt.Fprintf(w, "device: %s (%s)\n", flags.device, driverName)
	fmt.Fprintf(w, "config: %s\n\n", flags.config)
	fmt.Fprintf(w, "plan id: %s\n", diff.PlanID)
	if diff.Empty() {
		fmt.Fprintln(w, "no changes: the device already matches the intent")
		return
	}

	fmt.Fprintln(w, "\nchanges:")
	for _, change := range diff.Changes {
		fmt.Fprintf(w, "  %s %s\n", change.Kind, change.Object)
		for _, field := range change.Fields {
			fmt.Fprintf(w, "      %s: %s -> %s\n", field.Field, dash(field.Before), dash(field.After))
		}
	}
	fmt.Fprintf(w, "\n%d %s\n", len(diff.Changes), plural(len(diff.Changes), "change", "changes"))
}

func recordAudit(ctx context.Context, dbPath string, record store.AuditRecord) (int64, error) {
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	return s.RecordAudit(ctx, record)
}

// parseArgs lets flags appear before or after the positional argument, which
// the standard flag package does not allow on its own.
func parseArgs(fs *flag.FlagSet, args []string, valueFlags map[string]bool) ([]string, error) {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			name, _, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			flags = append(flags, arg)
			if !hasValue && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}

	if err := fs.Parse(flags); err != nil {
		return nil, err
	}
	return positional, nil
}

// maskRef shows secret references but never prints a literal secret that was
// found on the device.
func maskRef(ref string) string {
	for i, r := range ref {
		letter := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
		digit := r >= '0' && r <= '9'
		if !letter && !(i > 0 && digit) {
			return "<literal secret>"
		}
	}
	if ref == "" {
		return "<none>"
	}
	return "env:" + ref
}

func actorOrUnknown(actor string) string {
	if strings.TrimSpace(actor) == "" {
		return "unknown"
	}
	return strings.TrimSpace(actor)
}

func dash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
