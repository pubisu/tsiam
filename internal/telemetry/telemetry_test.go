package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noExporters(t *testing.T) {
	t.Helper()
	for _, env := range []string{"OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER"} {
		t.Setenv(env, "")
	}
}

func TestSetupJSON(t *testing.T) {
	noExporters(t)
	var buf bytes.Buffer
	tel, err := Setup(t.Context(), Options{Level: "warn", JSON: true, Writer: &buf})
	require.NoError(t, err)
	defer func() { require.NoError(t, tel.Shutdown(context.Background())) }()
	tel.Logger.Info("dropped")
	tel.Logger.Warn("kept", slog.String("audience", "a"))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 1)
	var rec map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &rec))
	assert.Equal(t, "kept", rec["msg"])
	assert.Equal(t, "a", rec["audience"])
	assert.NotNil(t, tel.Meter)
	counter, err := tel.Meter.Int64Counter("test_counter")
	require.NoError(t, err)
	counter.Add(t.Context(), 1)
}

func TestSetupText(t *testing.T) {
	noExporters(t)
	var buf bytes.Buffer
	tel, err := Setup(t.Context(), Options{Level: "debug", Writer: &buf})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tel.Shutdown(context.Background())) })
	tel.Logger.Debug("hello", slog.Int("n", 1))
	out := buf.String()
	assert.Contains(t, out, "hello")
	assert.Contains(t, out, "n=1")
	assert.NotContains(t, out, "\x1b[", "no colors when not writing to a terminal")
	stamp, _, _ := strings.Cut(out, " ")
	_, err = time.Parse(time.RFC3339, stamp)
	require.NoError(t, err, "timestamps have the offset from UTC")
}

func TestSetupConsoleExporters(t *testing.T) {
	// The console exporters write to stdout; this only checks that they're created and shut down
	t.Setenv("OTEL_LOGS_EXPORTER", "console")
	t.Setenv("OTEL_METRICS_EXPORTER", "console")
	t.Setenv("OTEL_TRACES_EXPORTER", "none")
	var buf bytes.Buffer
	tel, err := Setup(t.Context(), Options{Level: "error", JSON: true, Writer: &buf})
	require.NoError(t, err)
	assert.False(t, tel.Logger.Enabled(t.Context(), slog.LevelWarn), "the OpenTelemetry handler respects the level")
	require.NoError(t, tel.Shutdown(context.Background()))
}

func TestSetupInvalidLevel(t *testing.T) {
	_, err := Setup(t.Context(), Options{Level: "loud"})
	require.ErrorContains(t, err, "invalid log level")
}

func TestServiceNameFromEnvironment(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "custom")
	res, err := newResource(t.Context())
	require.NoError(t, err)
	v, ok := res.Set().Value("service.name")
	require.True(t, ok)
	assert.Equal(t, "custom", v.AsString())
	_, ok = res.Set().Value("service.instance.id")
	assert.True(t, ok)
}
