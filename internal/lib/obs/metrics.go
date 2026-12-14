// SPDX-License-Identifier: AGPL-3.0-only

package obs

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// DefaultLatencyBucketsMs are the default millisecond histogram buckets for DuckDuck RPC/Guard latency.
var DefaultLatencyBucketsMs = []float64{0.5, 1, 2.5, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000}

const maxReservoirSamples = 16384

// Label represents a Prometheus metric label key-value pair.
type Label struct {
	Name  string
	Value string
}

// Registry is a lightweight, concurrency-safe Prometheus text-format metrics registry.
type Registry struct {
	mu         sync.RWMutex
	counters   map[string]*Counter
	histograms map[string]*Histogram
	help       map[string]string
	metricType map[string]string
}

// NewRegistry creates an empty Prometheus metrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		counters:   make(map[string]*Counter),
		histograms: make(map[string]*Histogram),
		help:       make(map[string]string),
		metricType: make(map[string]string),
	}
}

// Counter returns (or registers) a monotonic Counter identified by name and optional labels.
func (r *Registry) Counter(name, help string, labels ...Label) *Counter {
	cleanLabels := sanitizeLabels(labels)
	seriesKey := buildSeriesKey(name, cleanLabels)

	r.mu.Lock()
	defer r.mu.Unlock()

	if c, ok := r.counters[seriesKey]; ok {
		return c
	}
	if _, exists := r.help[name]; !exists && help != "" {
		r.help[name] = help
	}
	r.metricType[name] = "counter"
	c := &Counter{
		name:   name,
		labels: cleanLabels,
	}
	r.counters[seriesKey] = c
	return c
}

// Histogram returns (or registers) a Histogram identified by name, upper bucket bounds, and optional labels.
// If buckets is empty, DefaultLatencyBucketsMs is used.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...Label) *Histogram {
	cleanLabels := sanitizeLabels(labels)
	seriesKey := buildSeriesKey(name, cleanLabels)

	r.mu.Lock()
	defer r.mu.Unlock()

	if h, ok := r.histograms[seriesKey]; ok {
		return h
	}
	if _, exists := r.help[name]; !exists && help != "" {
		r.help[name] = help
	}
	r.metricType[name] = "histogram"

	bounds := buckets
	if len(bounds) == 0 {
		bounds = DefaultLatencyBucketsMs
	}
	sortedBounds := make([]float64, len(bounds))
	copy(sortedBounds, bounds)
	sort.Float64s(sortedBounds)

	h := &Histogram{
		name:   name,
		labels: cleanLabels,
		bounds: sortedBounds,
		counts: make([]uint64, len(sortedBounds)),
	}
	r.histograms[seriesKey] = h
	return h
}

// Counter is a concurrency-safe monotonically increasing counter.
type Counter struct {
	mu     sync.Mutex
	name   string
	labels []Label
	val    float64
}

// Inc increments the counter by 1.
func (c *Counter) Inc() {
	c.Add(1)
}

// Add increments the counter by delta (non-positive or NaN deltas are ignored).
func (c *Counter) Add(delta float64) {
	if delta <= 0 || math.IsNaN(delta) || math.IsInf(delta, 0) {
		return
	}
	c.mu.Lock()
	c.val += delta
	c.mu.Unlock()
}

// Value returns the current counter value.
func (c *Counter) Value() float64 {
	c.mu.Lock()
	v := c.val
	c.mu.Unlock()
	return v
}

// Histogram tracks value distributions across cumulative Prometheus buckets and computes
// p50/p95/p99 percentiles over a bounded sample window.
type Histogram struct {
	mu      sync.Mutex
	name    string
	labels  []Label
	bounds  []float64
	counts  []uint64
	total   uint64
	sum     float64
	samples []float64
	nextIdx int
}

// Observe records a single non-NaN measurement into the histogram.
func (h *Histogram) Observe(v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	h.total++
	h.sum += v
	for i, ub := range h.bounds {
		if v <= ub {
			h.counts[i]++
		}
	}
	if len(h.samples) < maxReservoirSamples {
		h.samples = append(h.samples, v)
	} else {
		h.samples[h.nextIdx] = v
		h.nextIdx = (h.nextIdx + 1) % maxReservoirSamples
	}
}

// Count returns the total number of observed values.
func (h *Histogram) Count() uint64 {
	h.mu.Lock()
	n := h.total
	h.mu.Unlock()
	return n
}

// Sum returns the sum of all observed values.
func (h *Histogram) Sum() float64 {
	h.mu.Lock()
	s := h.sum
	h.mu.Unlock()
	return s
}

// Quantile returns the empirical quantile q in [0, 1] (e.g. 0.50, 0.95, 0.99).
// Returns 0 when no samples have been recorded.
func (h *Histogram) Quantile(q float64) float64 {
	if q < 0 {
		q = 0
	}
	if q > 1 {
		q = 1
	}

	h.mu.Lock()
	if len(h.samples) == 0 {
		h.mu.Unlock()
		return 0
	}
	cp := make([]float64, len(h.samples))
	copy(cp, h.samples)
	h.mu.Unlock()

	sort.Float64s(cp)
	if q == 0 {
		return cp[0]
	}
	if q == 1 {
		return cp[len(cp)-1]
	}
	rank := int(math.Ceil(q*float64(len(cp)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(cp) {
		rank = len(cp) - 1
	}
	return cp[rank]
}

// Percentiles returns the empirical p50, p95, and p99 values recorded in the histogram.
func (h *Histogram) Percentiles() (p50, p95, p99 float64) {
	h.mu.Lock()
	if len(h.samples) == 0 {
		h.mu.Unlock()
		return 0, 0, 0
	}
	cp := make([]float64, len(h.samples))
	copy(cp, h.samples)
	h.mu.Unlock()

	sort.Float64s(cp)
	return quantileFromSorted(cp, 0.50), quantileFromSorted(cp, 0.95), quantileFromSorted(cp, 0.99)
}

func quantileFromSorted(sorted []float64, q float64) float64 {
	rank := int(math.Ceil(q*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

// RenderPrometheus renders all registered metrics in Prometheus text exposition format 0.0.4.
func (r *Registry) RenderPrometheus() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// Collect all distinct metric names in sorted order for deterministic output.
	names := make([]string, 0, len(r.metricType))
	for name := range r.metricType {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		if help := r.help[name]; help != "" {
			b.WriteString("# HELP ")
			b.WriteString(name)
			b.WriteByte(' ')
			b.WriteString(strings.ReplaceAll(help, "\n", " "))
			b.WriteByte('\n')
		}
		mType := r.metricType[name]
		b.WriteString("# TYPE ")
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(mType)
		b.WriteByte('\n')

		switch mType {
		case "counter":
			var keys []string
			for k, c := range r.counters {
				if c.name == name {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				c := r.counters[k]
				b.WriteString(c.name)
				writePromLabels(&b, c.labels)
				b.WriteByte(' ')
				b.WriteString(strconv.FormatFloat(c.Value(), 'g', -1, 64))
				b.WriteByte('\n')
			}
		case "histogram":
			var keys []string
			for k, h := range r.histograms {
				if h.name == name {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				h := r.histograms[k]
				h.mu.Lock()
				for i, ub := range h.bounds {
					b.WriteString(h.name)
					b.WriteString("_bucket")
					writePromLabelsWithLE(&b, h.labels, strconv.FormatFloat(ub, 'g', -1, 64))
					b.WriteByte(' ')
					b.WriteString(strconv.FormatUint(h.counts[i], 10))
					b.WriteByte('\n')
				}
				b.WriteString(h.name)
				b.WriteString("_bucket")
				writePromLabelsWithLE(&b, h.labels, "+Inf")
				b.WriteByte(' ')
				b.WriteString(strconv.FormatUint(h.total, 10))
				b.WriteByte('\n')

				b.WriteString(h.name)
				b.WriteString("_sum")
				writePromLabels(&b, h.labels)
				b.WriteByte(' ')
				b.WriteString(strconv.FormatFloat(h.sum, 'g', -1, 64))
				b.WriteByte('\n')

				b.WriteString(h.name)
				b.WriteString("_count")
				writePromLabels(&b, h.labels)
				b.WriteByte(' ')
				b.WriteString(strconv.FormatUint(h.total, 10))
				b.WriteByte('\n')
				h.mu.Unlock()
			}
		}
	}
	return b.String()
}

func sanitizeLabels(labels []Label) []Label {
	if len(labels) == 0 {
		return nil
	}
	out := make([]Label, len(labels))
	for i, lb := range labels {
		val, _ := ScrubString(lb.Value)
		out[i] = Label{Name: lb.Name, Value: val}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func buildSeriesKey(name string, sortedLabels []Label) string {
	var b strings.Builder
	b.WriteString(name)
	for _, lb := range sortedLabels {
		b.WriteByte('\x00')
		b.WriteString(lb.Name)
		b.WriteByte('=')
		b.WriteString(lb.Value)
	}
	return b.String()
}

func writePromLabels(b *strings.Builder, labels []Label) {
	if len(labels) == 0 {
		return
	}
	b.WriteByte('{')
	for i, lb := range labels {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(lb.Name)
		b.WriteString(`="`)
		b.WriteString(escapePromLabelValue(lb.Value))
		b.WriteByte('"')
	}
	b.WriteByte('}')
}

func writePromLabelsWithLE(b *strings.Builder, labels []Label, le string) {
	b.WriteByte('{')
	for i, lb := range labels {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(lb.Name)
		b.WriteString(`="`)
		b.WriteString(escapePromLabelValue(lb.Value))
		b.WriteByte('"')
	}
	if len(labels) > 0 {
		b.WriteByte(',')
	}
	fmt.Fprintf(b, `le="%s"`, le)
	b.WriteByte('}')
}

func escapePromLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}
