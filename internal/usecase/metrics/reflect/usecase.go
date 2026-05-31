package reflect

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TytanTSS/Buckler/internal/config"
	"github.com/TytanTSS/Buckler/internal/model"
	"github.com/TytanTSS/Buckler/internal/repository/metrics"
	"github.com/iancoleman/strcase"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

type usecase struct {
	repo metrics.Repository

	metrics map[string]*Metric

	logger zerolog.Logger
}

func New(
	repo metrics.Repository,
	logger zerolog.Logger,
) *usecase {
	return &usecase{
		repo:    repo,
		metrics: make(map[string]*Metric),
		logger:  logger,
	}
}

func (u *usecase) MetricsUpdater(ctx context.Context) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("context done: %w", ctx.Err())
		case <-ticker.C:
			m, err := u.repo.GetMetrics()
			if err != nil {
				u.logger.Error().Err(err).Msg("Get metrics")
				continue
			}

			t := reflect.TypeFor[model.Metrics]()
			v := reflect.ValueOf(*m)

			wg := sync.WaitGroup{}

			//nolint:makezero // pre-allocate a slice for a structure with a fixed length
			fields := make([]string, t.NumField())
			for i := range fields {
				wg.Go(func() {
					u.processField(t, v, i)
				})
			}

			wg.Wait()
		}
	}
}

func (u *usecase) processField(t reflect.Type, v reflect.Value, i int) {
	name := t.Field(i).Name
	tp := t.Field(i).Type

	if tp.Kind() != reflect.Uint64 {
		u.logger.Warn().
			Err(errors.New("incorrect metric type")).
			Str("label", name).
			Send()
		return
	}

	metric, ok := u.metrics[name]
	if !ok {
		u.logger.Warn().
			Err(errors.New("not implemented metric")).
			Str("label", name).
			Send()
		return
	}

	value := v.FieldByName(name).Uint()

	metric.Cnt.Add(float64(value - metric.LastVal.Load()))
	metric.LastVal.Store(value)
}

func (u *usecase) InitMetrics(subsystem string) error {
	t := reflect.TypeFor[model.Metrics]()

	//nolint:makezero // pre-allocate a slice for a structure with a fixed length
	fields := make(
		[]string,
		t.NumField(),
	)
	for i := range fields {
		name := t.Field(i).Name
		u.metrics[name] = &Metric{
			LastVal: &atomic.Uint64{},
			Cnt: prometheus.NewCounter(
				prometheus.CounterOpts{
					Namespace: config.ExporterServiceName,
					Subsystem: subsystem,
					Name:      strcase.ToSnake(name),
				},
			),
		}
	}

	return nil
}

func (u *usecase) MetricsList() []prometheus.Collector {
	//nolint:prealloc //pre-allocate a slice for a collectors with a fixed length
	collectors := make(
		[]prometheus.Collector,
		0,
	)
	for _, metric := range u.metrics {
		collectors = append(collectors, metric.Cnt)
	}
	return collectors
}
