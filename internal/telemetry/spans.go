package telemetry

import (
	"context"
	"slices"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

// Span attributes that hold an error's text, or name a key: gocloud.dev's, and those of Google's libraries when their
// experimental tracing is on
var keyAttributes = []attribute.Key{"gocdk_error", "status.message", "gcp.resource.destination.id"}

// Leaves error messages out of the exported spans. The libraries that reach a KMS record its errors as they are, and those
// quote the key's name. Spans keep the error's status, and tsiam logs the error without the key.
type withoutErrorText struct {
	sdktrace.SpanExporter
}

func (e withoutErrorText) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	out := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, s := range spans {
		out[i] = spanWithoutErrorText{s}
	}
	return e.SpanExporter.ExportSpans(ctx, out)
}

type spanWithoutErrorText struct {
	sdktrace.ReadOnlySpan
}

func (s spanWithoutErrorText) Status() sdktrace.Status {
	return sdktrace.Status{Code: s.ReadOnlySpan.Status().Code}
}

func (s spanWithoutErrorText) Attributes() []attribute.KeyValue {
	return slices.DeleteFunc(slices.Clone(s.ReadOnlySpan.Attributes()), func(kv attribute.KeyValue) bool {
		return slices.Contains(keyAttributes, kv.Key)
	})
}

func (s spanWithoutErrorText) Events() []sdktrace.Event {
	return slices.DeleteFunc(slices.Clone(s.ReadOnlySpan.Events()), func(e sdktrace.Event) bool {
		return e.Name == semconv.ExceptionEventName
	})
}
