package metrics

import "github.com/TytanTSS/Buckler/internal/model"

type Repository interface {
	GetMetrics() (*model.Metrics, error)
}
