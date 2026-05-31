package config

import (
	"errors"
	"flag"
	"fmt"

	"github.com/rs/zerolog"
)

const (
	ServiceName         = "buckler"
	ExporterServiceName = "buckler_exporter"

	MetricsPinPath = "/sys/fs/bpf/buckler/maps/metrics_map"
)

type AppConfig struct {
	BindAddr       string
	PrometheusPort string

	LoggerLevel zerolog.Level
}

func New() (_ *AppConfig, err error) {

	logLevel := flag.String("--loglevel", "trace", "Log level")
	if logLevel == nil {
		return nil, errors.New("invalid arguments")
	}

	bindAddr := flag.String("--bind-addr", "", "Bind address")
	if bindAddr == nil {
		return nil, errors.New("invalid arguments")
	}

	prometheusPort := flag.String("--prometheus-port", "", "Prometheus port")
	if prometheusPort == nil {
		return nil, errors.New("invalid arguments")
	}

	cfg := &AppConfig{
		BindAddr:       *bindAddr,
		PrometheusPort: *prometheusPort,
	}

	if cfg.LoggerLevel, err = zerolog.ParseLevel(*logLevel); err != nil {
		return nil, fmt.Errorf("parse logger level: %w", err)
	}

	return cfg, nil
}
