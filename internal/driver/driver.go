// Package driver defines the contract between Simpul and the device that
// enforces policy: read what is there, plan the difference, then apply it.
//
// Drivers keep no state of their own; everything Simpul knows lives in the
// store. Apply consumes a planned diff and must be idempotent, so running it
// twice against the same state is safe.
package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Device identifies the target a driver talks to.
type Device struct {
	Name    string
	Address string
}

// Config is the vendor-neutral shape of the state a device enforces: IPsec
// connections and the secrets they reference.
type Config struct {
	Connections []Connection `json:"connections"`
	Secrets     []Secret     `json:"secrets"`
}

// Desired is the state Simpul wants a device to enforce.
type Desired = Config

// Observed is the state a device reports.
type Observed = Config

// Connection is one IPsec connection with its traffic selectors.
type Connection struct {
	Name        string   `json:"name"`
	Version     int      `json:"version"`
	Proposals   []string `json:"proposals"`
	LocalAddrs  []string `json:"local_addrs"`
	RemoteAddrs []string `json:"remote_addrs"`
	Local       Auth     `json:"local"`
	Remote      Auth     `json:"remote"`
	Children    []Child  `json:"children"`
}

// Auth is how one end of a connection proves itself.
type Auth struct {
	Method string `json:"method"`
	ID     string `json:"id"`
}

// Child is one traffic selector pair negotiated inside a connection.
type Child struct {
	Name         string   `json:"name"`
	LocalTS      []string `json:"local_ts"`
	RemoteTS     []string `json:"remote_ts"`
	ESPProposals []string `json:"esp_proposals"`
	StartAction  string   `json:"start_action"`
	DPDAction    string   `json:"dpd_action"`
}

// Secret references a credential. Ref names where the value is fetched from;
// the value itself never lives in a Config.
type Secret struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Ref  string `json:"ref"`
}

// SAState is what the daemon reports for a connection's SAs. It is
// deliberately not a field of Connection: health must never affect a plan.
type SAState string

const (
	// SAInstalled means an IKE_SA is established and its CHILD_SA is installed.
	SAInstalled SAState = "installed"
	// SAEstablished means an IKE_SA is established but no CHILD_SA is installed.
	SAEstablished SAState = "established"
	// SAAbsent means the daemon has no established IKE_SA for the connection.
	SAAbsent SAState = "absent"
)

// ConnectionHealth is the daemon's view of one connection.
type ConnectionHealth struct {
	Name string `json:"name"`
	// Loaded reports whether the daemon currently has the connection
	// configuration loaded, whether or not an SA exists.
	Loaded bool    `json:"loaded"`
	State  SAState `json:"state"`
}

// Health is the daemon's SA state per connection. Read observes the
// configuration a device enforces; Health observes whether that configuration
// is alive. The two are kept apart so a down tunnel cannot change a diff.
type Health struct {
	Connections []ConnectionHealth `json:"connections"`
}

// ByName indexes the report by connection name.
func (h Health) ByName() map[string]ConnectionHealth {
	byName := make(map[string]ConnectionHealth, len(h.Connections))
	for _, connection := range h.Connections {
		byName[connection.Name] = connection
	}
	return byName
}

// ChangeKind is what a change does to one object.
type ChangeKind string

const (
	ChangeAdd    ChangeKind = "add"
	ChangeUpdate ChangeKind = "update"
	ChangeDelete ChangeKind = "delete"
)

// FieldDiff is one attribute that differs between observed and desired.
type FieldDiff struct {
	Field  string
	Before string
	After  string
}

// Change is one object to add, update, or delete.
type Change struct {
	Kind   ChangeKind
	Object string
	Fields []FieldDiff
}

// Diff is a plan: the changes that turn observed state into desired state,
// plus the desired state Apply needs to write.
type Diff struct {
	PlanID string
	// ObservedID identifies what the device reported when this diff was
	// planned. PlanID stays tied to the desired config; ObservedID changes
	// when the device drifts, so a caller can bind a plan to both.
	ObservedID string
	Device     Device
	Changes    []Change

	// SecretFingerprint maps each secret name to a hash of its resolved value.
	// It carries no value, only enough to notice a credential rotation that
	// leaves the rest of the configuration unchanged.
	SecretFingerprint map[string]string

	want Config
}

// Empty reports whether applying the diff would change nothing.
func (d Diff) Empty() bool { return len(d.Changes) == 0 }

// Want returns a copy of the desired state this diff was planned from.
func (d Diff) Want() Config { return cloneConfig(d.want) }

// Summary renders the diff as one line suitable for a log or an audit row.
func (d Diff) Summary() string {
	if d.Empty() {
		return "no changes"
	}
	parts := make([]string, len(d.Changes))
	for i, change := range d.Changes {
		part := fmt.Sprintf("%s %s", change.Kind, change.Object)
		if len(change.Fields) > 0 {
			names := make([]string, len(change.Fields))
			for j, field := range change.Fields {
				names[j] = field.Field
			}
			part += " (" + strings.Join(names, ", ") + ")"
		}
		parts[i] = part
	}
	return strings.Join(parts, "; ")
}

// Driver is implemented once per device family. It keeps no state: Read is the
// only way it learns what a device enforces.
type Driver interface {
	// Name identifies the driver, for example "strongswan".
	Name() string
	// Read returns what the device currently enforces.
	Read(ctx context.Context, device Device) (Observed, error)
	// Health returns the daemon's SA state per connection. It is separate from
	// Read so a down tunnel cannot alter the configuration diff.
	Health(ctx context.Context, device Device) (Health, error)
	// Plan compares observed state with want and returns the changes needed.
	Plan(ctx context.Context, device Device, want Desired) (Diff, error)
	// Apply makes the device enforce the diff. Running it twice with the same
	// diff must be safe: an empty diff changes nothing.
	Apply(ctx context.Context, device Device, diff Diff, opts ApplyOpts) error
}

// ApplyOpts carries per-apply options that are not part of the plan.
type ApplyOpts struct {
	// DryRun stops after planning; Apply changes nothing.
	DryRun bool
	// Reason is the operator's explanation for this apply. Drivers may log
	// it, and the caller records it in the audit log.
	Reason string
}

// Compare returns the diff that turns observed into want.
func Compare(observed, want Config) Diff {
	diff := Diff{
		PlanID:     Fingerprint(want),
		ObservedID: Fingerprint(observed),
		want:       cloneConfig(want),
	}

	observedConns := connectionsByName(observed.Connections)
	wantConns := connectionsByName(want.Connections)
	for _, name := range sortedNames(observedConns, wantConns) {
		before, beforeOK := observedConns[name]
		after, afterOK := wantConns[name]
		switch {
		case !afterOK:
			diff.Changes = append(diff.Changes, Change{Kind: ChangeDelete, Object: "connection " + name})
		case !beforeOK:
			diff.Changes = append(diff.Changes, Change{Kind: ChangeAdd, Object: "connection " + name})
		default:
			if fields := connectionFields(before, after); len(fields) > 0 {
				diff.Changes = append(diff.Changes, Change{Kind: ChangeUpdate, Object: "connection " + name, Fields: fields})
			}
		}
	}

	observedSecrets := secretsByName(observed.Secrets)
	wantSecrets := secretsByName(want.Secrets)
	for _, name := range sortedNames(observedSecrets, wantSecrets) {
		before, beforeOK := observedSecrets[name]
		after, afterOK := wantSecrets[name]
		switch {
		case !afterOK:
			diff.Changes = append(diff.Changes, Change{Kind: ChangeDelete, Object: "secret " + name})
		case !beforeOK:
			diff.Changes = append(diff.Changes, Change{Kind: ChangeAdd, Object: "secret " + name})
		default:
			var fields []FieldDiff
			if before.ID != after.ID {
				fields = append(fields, FieldDiff{Field: "id", Before: before.ID, After: after.ID})
			}
			if before.Ref != after.Ref {
				fields = append(fields, FieldDiff{Field: "ref", Before: before.Ref, After: after.Ref})
			}
			if len(fields) > 0 {
				diff.Changes = append(diff.Changes, Change{Kind: ChangeUpdate, Object: "secret " + name, Fields: fields})
			}
		}
	}

	sort.SliceStable(diff.Changes, func(i, j int) bool {
		left, right := diff.Changes[i], diff.Changes[j]
		if kindRank(left.Kind) != kindRank(right.Kind) {
			return kindRank(left.Kind) < kindRank(right.Kind)
		}
		return left.Object < right.Object
	})
	return diff
}

// Fingerprint is a stable identifier for a desired config. Two applies of the
// same config share a plan id, which makes the audit log easy to correlate.
func Fingerprint(cfg Config) string {
	canonical := canonicalConfig(cfg)
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:8])
}

// FingerprintWithSecrets folds a secret-value fingerprint into the plan id. The
// fingerprint holds only hashes, so a plan id can be logged or stored. Two
// plans of the same config differ when a referenced credential changed without
// the intent changing.
func FingerprintWithSecrets(cfg Config, fingerprint map[string]string) string {
	if len(fingerprint) == 0 {
		return Fingerprint(cfg)
	}
	names := make([]string, 0, len(fingerprint))
	for name := range fingerprint {
		names = append(names, name)
	}
	sort.Strings(names)

	var material strings.Builder
	material.WriteString(Fingerprint(cfg))
	for _, name := range names {
		material.WriteString("\x00")
		material.WriteString(name)
		material.WriteString("\x00")
		material.WriteString(fingerprint[name])
	}
	sum := sha256.Sum256([]byte(material.String()))
	return hex.EncodeToString(sum[:8])
}

// SecretRotations returns an update change for each secret whose resolved
// value fingerprint differs from the last applied one. It only shows hash
// prefixes, never a value.
func SecretRotations(applied, current map[string]string) []Change {
	if len(applied) == 0 || len(current) == 0 {
		return nil
	}
	names := make([]string, 0, len(current))
	for name := range current {
		names = append(names, name)
	}
	sort.Strings(names)

	var changes []Change
	for _, name := range names {
		before, hadBefore := applied[name]
		after, hasAfter := current[name]
		if !hadBefore || !hasAfter || before == after {
			continue
		}
		changes = append(changes, Change{
			Kind:   ChangeUpdate,
			Object: "secret " + name,
			Fields: []FieldDiff{{Field: "value hash", Before: shortHash(before), After: shortHash(after)}},
		})
	}
	return changes
}

func shortHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func canonicalConfig(cfg Config) Config {
	canonical := cloneConfig(cfg)
	sort.SliceStable(canonical.Connections, func(i, j int) bool {
		return canonical.Connections[i].Name < canonical.Connections[j].Name
	})
	sort.SliceStable(canonical.Secrets, func(i, j int) bool {
		return canonical.Secrets[i].Name < canonical.Secrets[j].Name
	})
	return canonical
}

func kindRank(kind ChangeKind) int {
	switch kind {
	case ChangeDelete:
		return 0
	case ChangeUpdate:
		return 1
	default:
		return 2
	}
}

func connectionsByName(connections []Connection) map[string]Connection {
	byName := make(map[string]Connection, len(connections))
	for _, connection := range connections {
		byName[connection.Name] = connection
	}
	return byName
}

func secretsByName(secrets []Secret) map[string]Secret {
	byName := make(map[string]Secret, len(secrets))
	for _, secret := range secrets {
		byName[secret.Name] = secret
	}
	return byName
}

func sortedNames[T any](left, right map[string]T) []string {
	seen := make(map[string]struct{}, len(left)+len(right))
	for name := range left {
		seen[name] = struct{}{}
	}
	for name := range right {
		seen[name] = struct{}{}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func connectionFields(before, after Connection) []FieldDiff {
	var fields []FieldDiff
	add := func(name, before, after string) {
		if before != after {
			fields = append(fields, FieldDiff{Field: name, Before: before, After: after})
		}
	}

	add("version", strconv.Itoa(before.Version), strconv.Itoa(after.Version))
	add("proposals", strings.Join(before.Proposals, ", "), strings.Join(after.Proposals, ", "))
	add("local_addrs", strings.Join(before.LocalAddrs, ", "), strings.Join(after.LocalAddrs, ", "))
	add("remote_addrs", strings.Join(before.RemoteAddrs, ", "), strings.Join(after.RemoteAddrs, ", "))
	add("local.auth", before.Local.Method, after.Local.Method)
	add("local.id", before.Local.ID, after.Local.ID)
	add("remote.auth", before.Remote.Method, after.Remote.Method)
	add("remote.id", before.Remote.ID, after.Remote.ID)

	return append(fields, childFields(before.Children, after.Children)...)
}

func childFields(before, after []Child) []FieldDiff {
	beforeByName := make(map[string]Child, len(before))
	for _, child := range before {
		beforeByName[child.Name] = child
	}
	afterByName := make(map[string]Child, len(after))
	for _, child := range after {
		afterByName[child.Name] = child
	}

	var fields []FieldDiff
	for _, name := range sortedNames(beforeByName, afterByName) {
		old, oldOK := beforeByName[name]
		current, currentOK := afterByName[name]
		field := "children." + name
		switch {
		case !oldOK:
			fields = append(fields, FieldDiff{Field: field, Before: "-", After: "present"})
		case !currentOK:
			fields = append(fields, FieldDiff{Field: field, Before: "present", After: "-"})
		default:
			add := func(attribute, before, after string) {
				if before != after {
					fields = append(fields, FieldDiff{Field: field + "." + attribute, Before: before, After: after})
				}
			}
			add("local_ts", strings.Join(old.LocalTS, ", "), strings.Join(current.LocalTS, ", "))
			add("remote_ts", strings.Join(old.RemoteTS, ", "), strings.Join(current.RemoteTS, ", "))
			add("esp_proposals", strings.Join(old.ESPProposals, ", "), strings.Join(current.ESPProposals, ", "))
			add("start_action", old.StartAction, current.StartAction)
			add("dpd_action", old.DPDAction, current.DPDAction)
		}
	}
	return fields
}

func cloneConfig(cfg Config) Config {
	cloned := Config{
		Connections: make([]Connection, len(cfg.Connections)),
		Secrets:     append([]Secret(nil), cfg.Secrets...),
	}
	for i, connection := range cfg.Connections {
		cloned.Connections[i] = connection
		cloned.Connections[i].Proposals = append([]string(nil), connection.Proposals...)
		cloned.Connections[i].LocalAddrs = append([]string(nil), connection.LocalAddrs...)
		cloned.Connections[i].RemoteAddrs = append([]string(nil), connection.RemoteAddrs...)
		cloned.Connections[i].Children = make([]Child, len(connection.Children))
		for j, child := range connection.Children {
			cloned.Connections[i].Children[j] = child
			cloned.Connections[i].Children[j].LocalTS = append([]string(nil), child.LocalTS...)
			cloned.Connections[i].Children[j].RemoteTS = append([]string(nil), child.RemoteTS...)
			cloned.Connections[i].Children[j].ESPProposals = append([]string(nil), child.ESPProposals...)
		}
	}
	return cloned
}
