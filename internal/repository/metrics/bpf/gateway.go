package bpf

import (
	"errors"
	"fmt"
	"os"
	"reflect"

	"github.com/TytanTSS/Buckler/internal/model"
	"github.com/TytanTSS/Buckler/internal/repository/metrics"
	"github.com/cilium/ebpf"
	"github.com/rs/zerolog"
)

var (
	_ metrics.Repository = &repository{}

	ErrMapNotAlive = errors.New("map not alive")
)

type repository struct {
	metricsPinPath string

	metricsMap *ebpf.Map

	logger zerolog.Logger
}

func New(
	metricsPinPath string,
	logger zerolog.Logger,
) *repository {
	return &repository{
		metricsPinPath: metricsPinPath,
		logger:         logger,
	}
}

func (r *repository) GetMetrics() (*model.Metrics, error) {
	if !r.mapAlive() {
		r.logger.Error().Err(ErrMapNotAlive).Send()
		return nil, ErrMapNotAlive
	}

	nCpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("possible CPU count: %w", err)
	}

	//nolint:makezero //pre-allocate slice for parsing from eBPF
	perCpuVals := make(
		[]model.Metrics,
		nCpu,
	)

	var key uint32
	if err = r.metricsMap.Lookup(key, &perCpuVals); err != nil {
		return nil, fmt.Errorf("lookup metrics map: %w", err)
	}

	mc := &model.Metrics{}
	mv := reflect.ValueOf(mc).Elem()

	for i := range perCpuVals {
		pv := reflect.ValueOf(perCpuVals[i])
		for i := range pv.NumField() {
			field := pv.Field(i)
			if !field.CanUint() {
				continue
			}
			mv.Field(i).SetUint(mv.Field(i).Uint() + field.Uint())
		}
	}

	return mc, nil
}

func (r *repository) mapAlive() bool {
	if _, err := os.Stat(r.metricsPinPath); err != nil {
		r.logger.Error().Err(err).Msg("Not found pinned map")
		return false
	}
	if err := r.loadMap(); err != nil {
		r.logger.Error().Err(err).Msg("Load map")
	}

	return true
}

func (r *repository) loadMap() (err error) {
	if r.metricsMap, err = ebpf.LoadPinnedMap(r.metricsPinPath, nil); err != nil {
		return fmt.Errorf("load pinned map: %s: %w", r.metricsPinPath, err)
	}
	return nil
}
