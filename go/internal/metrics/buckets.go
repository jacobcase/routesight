// Package metrics owns frozen histogram bucket boundaries, the isolated
// Prometheus registry, and the Prometheus remote-write 1.0 push loop
// (docs/design.md §Metrics).
package metrics

// Frozen v1.0 histogram bucket boundaries (seconds unless noted).
// Single source of truth per docs/design.md §Histogram buckets.
var (
	LatencyBuckets = []float64{
		0.0001, 0.0002, 0.0005, 0.001, 0.002, 0.005,
		0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0,
	}
	BurstDeliveryRatioBuckets = []float64{
		0, 0.5, 0.75, 0.9, 0.95, 0.99, 0.999,
	}
	CPApplyDurationBuckets = []float64{
		0.001, 0.005, 0.025, 0.1, 0.5, 2.5, 10.0, 60.0,
	}
)
