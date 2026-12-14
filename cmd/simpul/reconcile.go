package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/restuhaqza/simpul-net/internal/backoff"
	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/driver/strongswan"
	"github.com/restuhaqza/simpul-net/internal/store"
)

// defaultReconcileInterval is how long reconcile waits between rounds when it
// runs as a loop.
const defaultReconcileInterval = 30 * time.Second

// repairReasonNoLoadedState is generated before the device is written and is
// the only drift class reconcile repairs by itself.
const repairReasonNoLoadedState = "reconcile: daemon has no loaded state"

// reconcileAction is what a round decided to do.
type reconcileAction int

const (
	// reconcileClean means the device matches the baseline and health agrees.
	reconcileClean reconcileAction = iota
	// reconcileReport means drift exists that is never written automatically.
	reconcileReport
	// reconcileRepair means the daemon lost its whole loaded state.
	reconcileRepair
)

// reconcileAssessment is the repair decision for one observation. The rules are
// deliberately narrow: only a daemon that loaded no connection at all, while
// the baseline expects one or more and the managed file still matches, is
// repaired. Changed fields, a file edited or deleted out of band, one missing
// connection among several, extra loaded connections, and any health error are
// reported and never written.
type reconcileAssessment struct {
	Action     reconcileAction
	Reason     string
	Deviations []string
}

func assessReconcile(baseline driver.Config, diff driver.Diff, health driver.Health, healthErr error) reconcileAssessment {
	if healthErr != nil {
		return reconcileAssessment{
			Action:     reconcileReport,
			Reason:     "reconcile: daemon health unavailable; drift cannot be verified and is never repaired automatically",
			Deviations: []string{"daemon health unavailable: " + healthErr.Error()},
		}
	}

	if !diff.Empty() {
		return reconcileAssessment{
			Action: reconcileReport,
			Reason: "reconcile: the managed file differs from the applied plan; it is reported and never written automatically",
		}
	}

	loaded := 0
	for _, connection := range health.Connections {
		if connection.Loaded {
			loaded++
		}
	}
	if len(baseline.Connections) > 0 && loaded == 0 {
		return reconcileAssessment{
			Action:     reconcileRepair,
			Reason:     repairReasonNoLoadedState,
			Deviations: []string{"daemon has no loaded state"},
		}
	}

	deviations := healthDeviations(baseline, health)
	if len(deviations) > 0 {
		return reconcileAssessment{
			Action:     reconcileReport,
			Reason:     "reconcile: the daemon differs from the applied plan; only a daemon with no loaded state is repaired automatically",
			Deviations: deviations,
		}
	}
	return reconcileAssessment{Action: reconcileClean, Reason: "reconcile: no drift from the applied plan"}
}

// reconcileSummary describes the drift in one line for the audit log.
func reconcileSummary(diff driver.Diff, deviations []string) string {
	if !diff.Empty() {
		return diff.Summary()
	}
	if len(deviations) > 0 {
		return strings.Join(deviations, "; ")
	}
	return "no drift"
}

// roundState tells the loop whether a failure should be retried.
type roundState int

const (
	roundOK roundState = iota
	roundTransient
	roundFatal
)

type roundOutcome struct {
	code  int
	state roundState
}

// reconcileOptions is everything a round needs besides the store and driver.
type reconcileOptions struct {
	deviceFlags
	retention     retentionFlags
	apply         bool
	actor         string
	backoffPolicy backoff.Policy
}

func runReconcile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: simpul reconcile [--once] [--apply] [--interval DURATION]

  --once                run one round and exit
  --apply               repair automatically when the daemon has no loaded state (default off)
  --interval DURATION   normal wait between successful rounds when not --once (default 30s)
  --backoff-initial D   first retry delay after a transient device error (default 5s)
  --backoff-max D       maximum retry delay (default 5m)
  --backoff-jitter F    retry jitter fraction, 0 to under 1 (default 0.2)
  --config PATH         swanctl.conf to manage
  --swanctl-bin PATH    swanctl executable
  --vici-socket PATH    charon vici socket used for health
  --device NAME         device label used in output and audit
  --db PATH             history and audit database
  --keep N              snapshots to keep per device (default 100, 0 keeps all)
  --max-age DURATION    delete snapshots older than this (default 720h, 0 disables)
  --actor NAME          who is reconciling (default $SIMPUL_ACTOR, then $USER)`)
	}
	var flags reconcileOptions
	flags.deviceFlags.add(fs)
	flags.retention.add(fs)
	apply := fs.Bool("apply", false, "repair automatically when the daemon has no loaded state")
	once := fs.Bool("once", false, "run one round and exit")
	interval := fs.Duration("interval", defaultReconcileInterval, "normal wait between successful rounds")
	backoffInitial := fs.Duration("backoff-initial", 5*time.Second, "first retry delay after a transient device error")
	backoffMax := fs.Duration("backoff-max", 5*time.Minute, "maximum retry delay")
	backoffJitter := fs.Float64("backoff-jitter", 0.2, "retry jitter fraction, 0 to under 1")
	actor := fs.String("actor", envOr("SIMPUL_ACTOR", os.Getenv("USER")), "who is reconciling")

	valueFlags := map[string]bool{
		"config": true, "swanctl-bin": true, "vici-socket": true, "device": true, "db": true,
		"interval": true, "actor": true, "keep": true, "max-age": true,
		"backoff-initial": true, "backoff-max": true, "backoff-jitter": true,
	}
	positional, err := parseArgs(fs, args, valueFlags)
	if err != nil {
		return 2
	}
	if len(positional) != 0 {
		fs.Usage()
		return 2
	}
	if err := flags.retention.validate(); err != nil {
		fmt.Fprintf(stderr, "simpul reconcile: %v\n", err)
		return 2
	}
	if *interval <= 0 {
		fmt.Fprintln(stderr, "simpul reconcile: --interval must be greater than zero")
		return 2
	}
	flags.backoffPolicy = backoff.Policy{Initial: *backoffInitial, Max: *backoffMax, Jitter: *backoffJitter}
	if err := flags.backoffPolicy.Validate(); err != nil {
		fmt.Fprintf(stderr, "simpul reconcile: %v\n", err)
		return 2
	}
	flags.apply = *apply
	flags.actor = actorOrUnknown(*actor)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	s, err := store.Open(ctx, flags.db)
	if err != nil {
		fmt.Fprintf(stderr, "simpul reconcile: %v\n", err)
		return 1
	}
	defer s.Close()

	target := newDriver(flags.deviceFlags)
	if *once {
		return reconcileRound(ctx, s, target, flags, stdout, stderr).code
	}

	tracker := backoff.NewTracker(flags.backoffPolicy)
	return reconcileLoop(ctx, func(ctx context.Context) roundOutcome {
		return reconcileRound(ctx, s, target, flags, stdout, stderr)
	}, *interval, tracker, flags.device, realSleep, stdout, stderr)
}

type sleepFunc func(context.Context, time.Duration) bool

func realSleep(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

// reconcileLoop runs rounds until interrupted. Transient device errors back
// off per device; fatal store, config, or intent errors stop the daemon.
func reconcileLoop(ctx context.Context, round func(context.Context) roundOutcome, interval time.Duration, tracker *backoff.Tracker, device string, sleep sleepFunc, stdout, stderr io.Writer) int {
	for {
		outcome := round(ctx)
		if ctx.Err() != nil {
			fmt.Fprintln(stdout, "\nreconcile: stopped")
			return 0
		}
		if outcome.state == roundFatal {
			fmt.Fprintf(stderr, "simpul reconcile: fatal error for device %s; stopping\n", device)
			return 1
		}
		wait := interval
		if outcome.state == roundTransient {
			wait = tracker.Failure(device)
			fmt.Fprintf(stderr, "simpul reconcile: device %s has a transient error; retrying in %s\n", device, wait)
		} else {
			tracker.Success(device)
		}
		if !sleep(ctx, wait) {
			fmt.Fprintln(stdout, "\nreconcile: stopped")
			return 0
		}
	}
}

func roundResult(code int, state roundState) roundOutcome {
	return roundOutcome{code: code, state: state}
}

// reconcileRound runs observe, drift, and, when permitted, one repair. Every
// outcome is audited; an automatic repair writes its audit row before the
// device is touched.
func reconcileRound(ctx context.Context, s *store.Store, target *strongswan.Driver, flags reconcileOptions, stdout, stderr io.Writer) roundOutcome {
	fmt.Fprintf(stdout, "device: %s (%s)\n", flags.device, target.Name())
	fmt.Fprintf(stdout, "config: %s\n", flags.config)
	fmt.Fprintf(stdout, "apply: %s\n", onOff(flags.apply))

	applied, found, err := s.LastAppliedPlan(ctx, flags.device)
	if err != nil {
		fmt.Fprintf(stderr, "simpul reconcile: %v\n", err)
		return roundResult(1, roundFatal)
	}
	if !found {
		fmt.Fprintln(stdout, "baseline: none")
		reason := "reconcile: no applied plan baseline for device"
		id, auditErr := s.RecordAudit(ctx, store.AuditRecord{
			At:      time.Now(),
			Actor:   flags.actor,
			Action:  "reconcile",
			Object:  flags.config,
			Summary: "no applied plan baseline",
			Reason:  reason,
			Result:  "no-baseline",
		})
		fmt.Fprintf(stdout, "\nNO BASELINE: device %q has no applied plan; reconcile never repairs it\n", flags.device)
		fmt.Fprintln(stdout, "run simpul apply first to record a baseline")
		if auditErr != nil {
			fmt.Fprintf(stderr, "simpul reconcile: the round could not be audited: %v\n", auditErr)
			return roundResult(1, roundFatal)
		}
		fmt.Fprintf(stdout, "audit: recorded as %d (no-baseline)\n", id)
		return roundResult(1, roundOK)
	}
	fmt.Fprintf(stdout, "baseline: plan %s applied %s\n\n", applied.PlanID, applied.At.Format(time.RFC3339))

	observed, readErr := target.Read(ctx, flags.target())
	if readErr != nil {
		return reconcileFailure(ctx, s, flags, applied.PlanID, "read the device", readErr, roundFatal, stdout, stderr)
	}
	health, healthErr := target.Health(ctx, flags.target())

	healthError := ""
	if healthErr != nil {
		healthError = healthErr.Error()
	}
	if _, err := s.RecordSnapshot(ctx, store.Snapshot{
		Device:      flags.device,
		ConfigPath:  flags.config,
		At:          time.Now(),
		Config:      observed,
		Health:      health,
		HealthError: healthError,
	}); err != nil {
		return reconcileFailure(ctx, s, flags, applied.PlanID, "record the observation", err, roundFatal, stdout, stderr)
	}
	pruned, pruneErr := s.PruneSnapshots(ctx, flags.device, flags.retention.keep, flags.retention.maxAge)
	if pruneErr != nil {
		return reconcileFailure(ctx, s, flags, applied.PlanID, "apply snapshot retention", pruneErr, roundFatal, stdout, stderr)
	}
	if pruned > 0 {
		fmt.Fprintf(stdout, "snapshots: pruned %d\n", pruned)
	}

	diff := driver.Compare(observed, applied.Config)
	diff.Device = flags.target()
	assessment := assessReconcile(applied.Config, diff, health, healthErr)

	if diff.Empty() {
		fmt.Fprintln(stdout, "config: matches the last applied plan")
	} else {
		fmt.Fprintln(stdout, "config drift:")
		printChanges(stdout, diff.Changes)
	}
	printHealth(stdout, health, healthErr)

	if assessment.Action == reconcileClean {
		id, auditErr := s.RecordAudit(ctx, store.AuditRecord{
			At:      time.Now(),
			Actor:   flags.actor,
			Action:  "reconcile",
			Object:  flags.config,
			PlanID:  applied.PlanID,
			Summary: "no drift",
			Reason:  assessment.Reason,
			Result:  "clean",
		})
		if auditErr != nil {
			fmt.Fprintf(stderr, "simpul reconcile: the round could not be audited: %v\n", auditErr)
			return roundResult(1, roundFatal)
		}
		fmt.Fprintln(stdout, "\nOK: no drift from the last applied plan")
		fmt.Fprintf(stdout, "audit: recorded as %d (clean)\n", id)
		return roundResult(0, roundOK)
	}

	if assessment.Action == reconcileRepair && flags.apply {
		return reconcileRepairNow(ctx, s, target, flags, applied, assessment, stdout, stderr)
	}

	reason := assessment.Reason
	if assessment.Action == reconcileRepair {
		reason = "reconcile: --apply not set, repair not attempted"
	}
	if len(assessment.Deviations) > 0 {
		fmt.Fprintln(stdout, "\ndaemon drift:")
		for _, deviation := range assessment.Deviations {
			fmt.Fprintf(stdout, "  - %s\n", deviation)
		}
	}
	deviations := len(diff.Changes) + len(assessment.Deviations)
	fmt.Fprintf(stdout, "\nDRIFT: %d %s from the last applied plan\n", deviations, plural(deviations, "deviation", "deviations"))
	if assessment.Action == reconcileRepair {
		fmt.Fprintln(stdout, "apply: off; a daemon with no loaded state is repaired only with --apply")
	} else {
		fmt.Fprintln(stdout, "apply: this drift is never repaired automatically")
	}
	fmt.Fprintf(stdout, "reason: %s\n", reason)

	id, auditErr := s.RecordAudit(ctx, store.AuditRecord{
		At:      time.Now(),
		Actor:   flags.actor,
		Action:  "reconcile",
		Object:  flags.config,
		PlanID:  applied.PlanID,
		Summary: reconcileSummary(diff, assessment.Deviations),
		Reason:  reason,
		Result:  "drift",
	})
	if auditErr != nil {
		fmt.Fprintf(stderr, "simpul reconcile: the round could not be audited: %v\n", auditErr)
		return roundResult(1, roundFatal)
	}
	fmt.Fprintf(stdout, "audit: recorded as %d (drift)\n", id)
	if healthErr != nil {
		return roundResult(1, roundTransient)
	}
	return roundResult(1, roundOK)
}

// reconcileRepairNow reloads the applied config through the driver. The audit
// row exists with result "repairing" before anything is written, so an apply
// that fails or is interrupted still leaves a trace.
func reconcileRepairNow(ctx context.Context, s *store.Store, target *strongswan.Driver, flags reconcileOptions, applied store.AppliedPlan, assessment reconcileAssessment, stdout, stderr io.Writer) roundOutcome {
	repair := driver.Compare(driver.Config{}, applied.Config)
	repair.Device = flags.target()

	id, auditErr := s.RecordAudit(ctx, store.AuditRecord{
		At:      time.Now(),
		Actor:   flags.actor,
		Action:  "reconcile",
		Object:  flags.config,
		PlanID:  applied.PlanID,
		Summary: repair.Summary(),
		Reason:  assessment.Reason,
		Result:  "repairing",
	})
	if auditErr != nil {
		fmt.Fprintf(stderr, "simpul reconcile: refusing to repair, the audit row could not be written: %v\n", auditErr)
		return roundResult(1, roundFatal)
	}
	fmt.Fprintf(stdout, "\nrepair: %s\n", assessment.Reason)
	fmt.Fprintf(stdout, "reason: %s\n", assessment.Reason)
	fmt.Fprintf(stdout, "audit: recorded as %d (repairing)\n", id)

	applyErr := target.Apply(ctx, flags.target(), repair, driver.ApplyOpts{Reason: assessment.Reason})
	if applyErr != nil {
		result := "failed: " + applyErr.Error()
		fmt.Fprintf(stderr, "simpul reconcile: repair failed: %v\n", applyErr)
		if !finalizeAudit(ctx, s, id, result, stdout, stderr) {
			return roundResult(1, roundFatal)
		}
		state := roundTransient
		if strongswan.IsConfigError(applyErr) {
			state = roundFatal
		}
		return roundResult(1, state)
	}
	fmt.Fprintf(stdout, "repair: reloaded %s through %s\n", flags.config, flags.bin)

	postObserved, postErr := target.Read(ctx, flags.target())
	if postErr != nil {
		result := "failed: post-repair read: " + postErr.Error()
		fmt.Fprintf(stderr, "simpul reconcile: %v\n", postErr)
		if !finalizeAudit(ctx, s, id, result, stdout, stderr) {
			return roundResult(1, roundFatal)
		}
		return roundResult(1, roundFatal)
	}
	postHealth, postHealthErr := target.Health(ctx, flags.target())
	postDiff := driver.Compare(postObserved, applied.Config)
	post := assessReconcile(applied.Config, postDiff, postHealth, postHealthErr)

	fmt.Fprintln(stdout, "\npost-repair:")
	if postDiff.Empty() {
		fmt.Fprintln(stdout, "config: matches the last applied plan")
	} else {
		fmt.Fprintln(stdout, "config drift:")
		printChanges(stdout, postDiff.Changes)
	}
	printHealth(stdout, postHealth, postHealthErr)

	if post.Action == reconcileClean {
		if !finalizeAudit(ctx, s, id, "repaired", stdout, stderr) {
			return roundResult(1, roundFatal)
		}
		fmt.Fprintln(stdout, "OK: repaired and the device matches the last applied plan")
		return roundResult(0, roundOK)
	}

	if len(post.Deviations) > 0 {
		fmt.Fprintln(stdout, "\ndaemon drift:")
		for _, deviation := range post.Deviations {
			fmt.Fprintf(stdout, "  - %s\n", deviation)
		}
	}
	fmt.Fprintln(stdout, "\nDRIFT: the repair did not restore the device")
	if !finalizeAudit(ctx, s, id, "failed: drift remains after repair", stdout, stderr) {
		return roundResult(1, roundFatal)
	}
	return roundResult(1, roundTransient)
}

// reconcileFailure audits a round that could not complete. The caller chooses
// whether the failure is transient or fatal.
func reconcileFailure(ctx context.Context, s *store.Store, flags reconcileOptions, planID, action string, failure error, state roundState, stdout, stderr io.Writer) roundOutcome {
	fmt.Fprintf(stderr, "simpul reconcile: could not %s: %v\n", action, failure)
	id, auditErr := s.RecordAudit(ctx, store.AuditRecord{
		At:      time.Now(),
		Actor:   flags.actor,
		Action:  "reconcile",
		Object:  flags.config,
		PlanID:  planID,
		Summary: "could not " + action,
		Reason:  "reconcile: could not " + action,
		Result:  "failed: " + failure.Error(),
	})
	if auditErr != nil {
		fmt.Fprintf(stderr, "simpul reconcile: the failure could not be audited: %v\n", auditErr)
		return roundResult(1, roundFatal)
	}
	fmt.Fprintf(stdout, "audit: recorded as %d (failed: %s)\n", id, failure)
	return roundResult(1, state)
}

func finalizeAudit(ctx context.Context, s *store.Store, id int64, result string, stdout, stderr io.Writer) bool {
	if err := s.SetAuditResult(ctx, id, result); err != nil {
		fmt.Fprintf(stderr, "simpul reconcile: audit row %d could not be finalized: %v\n", id, err)
		return false
	}
	fmt.Fprintf(stdout, "audit: finalized as %d (%s)\n", id, result)
	return true
}

func onOff(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}
