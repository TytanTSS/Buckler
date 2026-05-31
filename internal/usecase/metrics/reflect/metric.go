package reflect

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
)

type Metric struct {
	LastVal *atomic.Uint64
	Cnt     prometheus.Counter
}
