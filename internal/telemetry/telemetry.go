// Package telemetry exports OpenTelemetry traces of drills.
package telemetry

import (
	"context"
	"os"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Setup starts exporting traces if the standard OpenTelemetry variables name an
// OTLP endpoint. Otherwise nothing is recorded and nothing is sent. The
// returned function sends what is left and must be called at the end.
func Setup(ctx context.Context, version string) (shutdown func() error, err error) {
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") == "" {
		return func() error { return nil }, nil
	}
	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", "ssc"), attribute.String("service.version", version))),
	)
	otel.SetTracerProvider(provider)
	return func() error {
		// The spans are worth sending even after an interrupt.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return provider.Shutdown(ctx)
	}, nil
}
