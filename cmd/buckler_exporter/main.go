package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/TytanTSS/Buckler/internal/config"
	"github.com/TytanTSS/Buckler/internal/repository/metrics/bpf"
	"github.com/TytanTSS/Buckler/internal/usecase/metrics/reflect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
)

func main() {
	ctx, cancel := signal.NotifyContext(
		context.Background(),
		syscall.SIGHUP,
		syscall.SIGINT,
		syscall.SIGTERM,
		syscall.SIGQUIT,
	)
	defer cancel()

	consoleWriter := zerolog.ConsoleWriter{
		Out:        os.Stdout,
		TimeFormat: time.RFC3339,
	}
	logger := zerolog.New(consoleWriter).With().Timestamp().Logger()

	cfg, err := config.New()
	if err != nil {
		logger.Fatal().Err(err).Msg("Create config")
	}

	logger = logger.Level(cfg.LoggerLevel)

	repo := bpf.New(
		config.MetricsPinPath,
		logger.With().Str("scope", "ebpf-repo").Logger(),
	)

	metrics := reflect.New(
		repo,
		logger.With().Str("scope", "metrics-reflect").Logger(),
	)

	prometheus.MustRegister(metrics.MetricsList()...)

	http.Handle("/metrics", promhttp.Handler())

	var wg sync.WaitGroup

	wg.Go(func() {
		if err := http.ListenAndServe(net.JoinHostPort(cfg.BindAddr, cfg.PrometheusPort), nil); err != nil {
			logger.Error().Err(err).Msg("Listen and serve")
		}
	})

	wg.Go(func() {
		if err = metrics.MetricsUpdater(ctx); err != nil &&
			!errors.Is(err, context.Canceled) {
			logger.Error().Err(err).Msg("Metrics updater")
		}
	})

	wg.Wait()
}
