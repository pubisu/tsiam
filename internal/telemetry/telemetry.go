// Package telemetry sets up logging, metrics, and tracing.
//
// Logs always go to the configured writer. OpenTelemetry exporters are enabled with the standard environment variables (OTEL_LOGS_EXPORTER, OTEL_METRICS_EXPORTER, OTEL_TRACES_EXPORTER, and so on), and nothing is exported when they're unset.
package telemetry

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/lmittmann/tint"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/pubisu/tsiam/internal/buildinfo"
)

// Time format of text logs: the offset from UTC makes them comparable with other systems' logs
const textTimeFormat = "2006-01-02T15:04:05.000Z07:00"

// Options configures Setup.
type Options struct {
	// debug, info, warn, or error
	Level string
	// JSON logs instead of text
	JSON bool
	// Where logs are written; os.Stdout if nil
	Writer io.Writer
}

// Telemetry holds the logger and the OpenTelemetry providers.
type Telemetry struct {
	Logger *slog.Logger
	Meter  metric.Meter

	shutdown []func(context.Context) error
}

// Setup creates the logger and providers, and registers the providers globally.
// If it fails, it shuts down the providers it created.
func Setup(ctx context.Context, opts Options) (_ *Telemetry, err error) {
	var level slog.Level
	err = level.UnmarshalText([]byte(opts.Level))
	if err != nil {
		return nil, fmt.Errorf("invalid log level %q: %w", opts.Level, err)
	}
	res, err := newResource(ctx)
	if err != nil {
		return nil, err
	}
	t := &Telemetry{}
	defer func() {
		if err == nil {
			return
		}
		shutdownErr := t.Shutdown(context.WithoutCancel(ctx))
		if shutdownErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to shut down telemetry: %w", shutdownErr))
		}
	}()
	// Logs
	w := opts.Writer
	if w == nil {
		w = os.Stdout
	}
	var handler slog.Handler
	if opts.JSON {
		handler = slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})
	} else {
		handler = tint.NewTextHandler(w, &tint.Options{Level: level, TimeFormat: textTimeFormat, NoColor: !isTerminal(w)})
	}
	handler = TraceIDHandler(handler)
	// Errors such as failed exports, at a level that log.level can't hide. They aren't exported: a failure to export logs
	// would add another record to export.
	local := slog.New(handler)
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		local.Error("OpenTelemetry reported an error", slog.Any("error", err))
	}))
	if endpointWithoutExporter() {
		local.Warn("An OTLP endpoint is set, but nothing is exported: set OTEL_LOGS_EXPORTER, OTEL_METRICS_EXPORTER, or OTEL_TRACES_EXPORTER to otlp")
	}
	if exporterEnabled("OTEL_LOGS_EXPORTER") {
		exp, err := autoexport.NewLogExporter(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create log exporter: %w", err)
		}
		lp := sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)))
		t.shutdown = append(t.shutdown, lp.Shutdown)
		otel.SetLoggerProvider(lp)
		handler = slog.NewMultiHandler(handler, levelFilter{level: level, Handler: otelslog.NewHandler(buildinfo.AppName, otelslog.WithLoggerProvider(lp))})
	}
	t.Logger = slog.New(handler)
	// Metrics
	mpOpts := []sdkmetric.Option{sdkmetric.WithResource(res)}
	if exporterEnabled("OTEL_METRICS_EXPORTER") {
		reader, err := autoexport.NewMetricReader(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create metric reader: %w", err)
		}
		mpOpts = append(mpOpts, sdkmetric.WithReader(reader))
	}
	mp := sdkmetric.NewMeterProvider(mpOpts...)
	t.shutdown = append(t.shutdown, mp.Shutdown)
	otel.SetMeterProvider(mp)
	t.Meter = mp.Meter(buildinfo.AppName)
	err = runtime.Start(runtime.WithMeterProvider(mp))
	if err != nil {
		return nil, fmt.Errorf("failed to start runtime metrics: %w", err)
	}
	// Traces
	tpOpts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	if exporterEnabled("OTEL_TRACES_EXPORTER") {
		exp, err := autoexport.NewSpanExporter(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to create span exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(withoutErrorText{exp}))
	}
	tp := sdktrace.NewTracerProvider(tpOpts...)
	t.shutdown = append(t.shutdown, tp.Shutdown)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	return t, nil
}

// Shutdown flushes and stops the providers, in reverse order of creation.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	for i := len(t.shutdown) - 1; i >= 0; i-- {
		errs = append(errs, t.shutdown[i](ctx))
	}
	t.shutdown = nil
	return errors.Join(errs...)
}

// An exporter is enabled when its variable is set to anything but "none"
func exporterEnabled(env string) bool {
	v := os.Getenv(env)
	return v != "" && v != "none"
}

// Reports whether an OTLP endpoint is set, but none of the variables that choose what is exported to it
func endpointWithoutExporter() bool {
	for _, env := range []string{"OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER"} {
		if os.Getenv(env) != "" {
			return false
		}
	}
	for _, env := range []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"} {
		if os.Getenv(env) != "" {
			return true
		}
	}
	return false
}

// The service name and attributes from OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES override the defaults
func newResource(ctx context.Context) (*resource.Resource, error) {
	res, err := resource.New(ctx,
		resource.WithTelemetrySDK(),
		resource.WithAttributes(
			semconv.ServiceName(buildinfo.AppName),
			semconv.ServiceVersion(buildinfo.Version),
			semconv.ServiceInstanceID(rand.Text()),
		),
		resource.WithFromEnv(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create OpenTelemetry resource: %w", err)
	}
	return res, nil
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// The OpenTelemetry handler doesn't filter by level
type levelFilter struct {
	slog.Handler

	level slog.Level
}

func (h levelFilter) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= h.level && h.Handler.Enabled(ctx, l)
}

func (h levelFilter) WithAttrs(attrs []slog.Attr) slog.Handler {
	return levelFilter{Handler: h.Handler.WithAttrs(attrs), level: h.level}
}

func (h levelFilter) WithGroup(name string) slog.Handler {
	return levelFilter{Handler: h.Handler.WithGroup(name), level: h.level}
}

// TraceIDHandler returns a handler that adds the trace ID in a record's context to it, so all the records of a request can be found.
// The OpenTelemetry handler doesn't need it.
func TraceIDHandler(h slog.Handler) slog.Handler {
	return traceIDHandler{h}
}

type traceIDHandler struct {
	slog.Handler
}

func (h traceIDHandler) Handle(ctx context.Context, r slog.Record) error {
	sc := trace.SpanContextFromContext(ctx)
	if sc.HasTraceID() {
		r = r.Clone()
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceIDHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDHandler{h.Handler.WithAttrs(attrs)}
}

func (h traceIDHandler) WithGroup(name string) slog.Handler {
	return traceIDHandler{h.Handler.WithGroup(name)}
}
