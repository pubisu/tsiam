package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func noExporters(t *testing.T) {
	t.Helper()
	for _, env := range []string{
		"OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER",
		"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
	} {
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

// Errors from OpenTelemetry, such as failed exports, are logged whatever the level is, and not exported
func TestOpenTelemetryErrors(t *testing.T) {
	noExporters(t)
	var exported bytes.Buffer
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(&exported, r.Body)
		assert.NoError(t, err)
	}))
	defer collector.Close()
	t.Setenv("OTEL_LOGS_EXPORTER", "otlp")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	var buf bytes.Buffer
	tel, err := Setup(t.Context(), Options{Level: "error", JSON: true, Writer: &buf})
	require.NoError(t, err)
	otel.Handle(errors.New("the collector refused the metrics"))
	tel.Logger.Error("another error")
	require.NoError(t, tel.Shutdown(context.Background()))
	assert.Contains(t, buf.String(), "the collector refused the metrics")
	assert.Contains(t, buf.String(), "another error")
	assert.Contains(t, exported.String(), "another error")
	assert.NotContains(t, exported.String(), "the collector refused the metrics")
}

func TestEndpointWithoutExporter(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want bool
	}{
		"nothing set":           {nil, false},
		"endpoint":              {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:9"}, true},
		"endpoint for one kind": {map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:9"}, true},
		"endpoint and exporter": {map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:9", "OTEL_METRICS_EXPORTER": "none"}, false},
		"exporter, no endpoint": {map[string]string{"OTEL_METRICS_EXPORTER": "none"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			noExporters(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			var buf bytes.Buffer
			tel, err := Setup(t.Context(), Options{Level: "info", JSON: true, Writer: &buf})
			require.NoError(t, err)
			require.NoError(t, tel.Shutdown(context.Background()))
			assert.Equal(t, tc.want, strings.Contains(buf.String(), "nothing is exported"), buf.String())
		})
	}
}

func TestTraceIDHandler(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(TraceIDHandler(slog.NewTextHandler(&buf, nil))).With(slog.String("node", "n1"))
	log.Info("outside a request")
	assert.NotContains(t, buf.String(), "trace_id")
	buf.Reset()
	sc := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}})
	log.InfoContext(trace.ContextWithSpanContext(t.Context(), sc), "in a request")
	assert.Contains(t, buf.String(), "node=n1 trace_id=01000000000000000000000000000000")
}

func TestExportedSpansHaveNoErrorText(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(withoutErrorText{exp}))
	_, span := tp.Tracer("test").Start(t.Context(), "Encrypt")
	err := errors.New("alias/secret-name is not found")
	span.SetAttributes(attribute.String("gocdk_method", "Encrypt"), attribute.String("gocdk_error", err.Error()))
	span.RecordError(err)
	span.AddEvent("retry")
	span.SetStatus(codes.Error, err.Error())
	span.End()
	spans := exp.GetSpans()
	require.Len(t, spans, 1)
	assert.Equal(t, sdktrace.Status{Code: codes.Error}, spans[0].Status)
	assert.Equal(t, []attribute.KeyValue{attribute.String("gocdk_method", "Encrypt")}, spans[0].Attributes)
	require.Len(t, spans[0].Events, 1)
	assert.Equal(t, "retry", spans[0].Events[0].Name)
	require.NoError(t, tp.Shutdown(t.Context()))
}
