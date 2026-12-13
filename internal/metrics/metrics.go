// Package metrics keeps a small Prometheus text exposition registry for the
// API process. It deliberately has no external dependency: Simpul only needs
// counters, one histogram, and a few gauges.
package metrics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Metric names follow Prometheus naming conventions. Counters end in _total,
// the histogram carries its unit, and gauges are plain nouns.
const (
	PlanTotal         = "simpul_plan_total"
	ApplyTotal        = "simpul_apply_total"
	DriftTotal        = "simpul_drift_total"
	RepairTotal       = "simpul_repair_total"
	ApplyDuration     = "simpul_apply_duration_seconds"
	LoadedConnections = "simpul_loaded_connections"
	LastDriftAge      = "simpul_last_drift_age_seconds"
)

var applyBuckets = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

type counterSeries struct {
	help   string
	values map[string]uint64
}

type histogramSeries struct {
	help    string
	buckets []float64
	values  map[string]*histogramValue
}

type histogramValue struct {
	counts []uint64
	sum    float64
	count  uint64
}

type gaugeSeries struct {
	help   string
	values map[string]float64
}

// Registry is safe for concurrent use.
type Registry struct {
	mu         sync.Mutex
	counters   map[string]*counterSeries
	histograms map[string]*histogramSeries
	gauges     map[string]*gaugeSeries
}

// NewRegistry registers the metrics Simpul exposes so HELP and TYPE lines are
// always present, even before the first sample.
func NewRegistry() *Registry {
	r := &Registry{
		counters:   make(map[string]*counterSeries),
		histograms: make(map[string]*histogramSeries),
		gauges:     make(map[string]*gaugeSeries),
	}
	r.counter(PlanTotal, "Plans produced for a device.")
	r.counter(ApplyTotal, "Apply attempts for a device.")
	r.counter(DriftTotal, "Drift checks for a device.")
	r.counter(RepairTotal, "Automatic repairs recorded for a device.")
	r.histogram(ApplyDuration, "Apply duration in seconds.", applyBuckets)
	r.gauge(LoadedConnections, "Connections the daemon has loaded for a device.")
	r.gauge(LastDriftAge, "Seconds since the last drift check for a device.")
	return r
}

func (r *Registry) counter(name, help string) {
	r.counters[name] = &counterSeries{help: help, values: make(map[string]uint64)}
}

func (r *Registry) histogram(name, help string, buckets []float64) {
	r.histograms[name] = &histogramSeries{
		help:    help,
		buckets: append([]float64(nil), buckets...),
		values:  make(map[string]*histogramValue),
	}
}

func (r *Registry) gauge(name, help string) {
	r.gauges[name] = &gaugeSeries{help: help, values: make(map[string]float64)}
}

// Inc adds one to a counter for the device.
func (r *Registry) Inc(name, device string) {
	r.Add(name, device, 1)
}

// Add adds value to a counter for the device.
func (r *Registry) Add(name, device string, value uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	series, ok := r.counters[name]
	if !ok {
		series = &counterSeries{values: make(map[string]uint64)}
		r.counters[name] = series
	}
	series.values[device] += value
}

// SetCounter replaces a counter value, for counters reconstructed from the
// store at scrape time.
func (r *Registry) SetCounter(name, device string, value uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	series, ok := r.counters[name]
	if !ok {
		series = &counterSeries{values: make(map[string]uint64)}
		r.counters[name] = series
	}
	series.values[device] = value
}

// Observe records one duration sample.
func (r *Registry) Observe(name, device string, seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	series, ok := r.histograms[name]
	if !ok {
		series = &histogramSeries{buckets: append([]float64(nil), applyBuckets...), values: make(map[string]*histogramValue)}
		r.histograms[name] = series
	}
	value := series.values[device]
	if value == nil {
		value = &histogramValue{counts: make([]uint64, len(series.buckets))}
		series.values[device] = value
	}
	for i, boundary := range series.buckets {
		if seconds <= boundary {
			value.counts[i]++
		}
	}
	value.sum += seconds
	value.count++
}

// Set replaces a gauge value.
func (r *Registry) Set(name, device string, value float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	series, ok := r.gauges[name]
	if !ok {
		series = &gaugeSeries{values: make(map[string]float64)}
		r.gauges[name] = series
	}
	series.values[device] = value
}

// Text renders the registry in the Prometheus text exposition format.
func (r *Registry) Text() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out strings.Builder
	for _, name := range sortedKeys(r.counters) {
		series := r.counters[name]
		writeMeta(&out, name, series.help, "counter")
		for _, device := range sortedKeys(series.values) {
			fmt.Fprintf(&out, "%s{device=\"%s\"} %d\n", name, escapeLabel(device), series.values[device])
		}
	}
	for _, name := range sortedKeys(r.histograms) {
		series := r.histograms[name]
		writeMeta(&out, name, series.help, "histogram")
		for _, device := range sortedKeys(series.values) {
			value := series.values[device]
			for i, boundary := range series.buckets {
				fmt.Fprintf(&out, "%s_bucket{device=\"%s\",le=%q} %d\n",
					name, escapeLabel(device), strconv.FormatFloat(boundary, 'g', -1, 64), value.counts[i])
			}
			fmt.Fprintf(&out, "%s_bucket{device=\"%s\",le=\"+Inf\"} %d\n", name, escapeLabel(device), value.count)
			fmt.Fprintf(&out, "%s_sum{device=\"%s\"} %s\n", name, escapeLabel(device), formatFloat(value.sum))
			fmt.Fprintf(&out, "%s_count{device=\"%s\"} %d\n", name, escapeLabel(device), value.count)
		}
	}
	for _, name := range sortedKeys(r.gauges) {
		series := r.gauges[name]
		writeMeta(&out, name, series.help, "gauge")
		for _, device := range sortedKeys(series.values) {
			fmt.Fprintf(&out, "%s{device=\"%s\"} %s\n", name, escapeLabel(device), formatFloat(series.values[device]))
		}
	}
	return out.String()
}

func writeMeta(out *strings.Builder, name, help, kind string) {
	if help != "" {
		fmt.Fprintf(out, "# HELP %s %s\n", name, help)
	}
	fmt.Fprintf(out, "# TYPE %s %s\n", name, kind)
}

func formatFloat(value float64) string {
	return strconv.FormatFloat(value, 'g', -1, 64)
}

func escapeLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return strings.ReplaceAll(value, `"`, `\"`)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
