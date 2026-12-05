"""OpenTelemetry tracing setup and instrumentation helpers."""

import httpx
from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


def get_tracer(tracer_provider: TracerProvider | None = None) -> trace.Tracer:
    """Return an OpenTelemetry tracer bound to the given or global TracerProvider."""
    return trace.get_tracer("agent_gate", tracer_provider=tracer_provider)


def setup_telemetry(
    app: FastAPI,
    *,
    http_client: httpx.AsyncClient,
    endpoint: str,
    service_name: str = "agent-gate",
) -> TracerProvider:
    """Configure OTLP tracing and instrument FastAPI + shared httpx.AsyncClient."""
    resource = Resource.create({"service.name": service_name})
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(endpoint=endpoint)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)

    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    HTTPXClientInstrumentor.instrument_client(http_client, tracer_provider=provider)
    return provider


def shutdown_telemetry(
    app: FastAPI,
    *,
    http_client: httpx.AsyncClient,
    provider: TracerProvider,
) -> None:
    """Uninstrument FastAPI/httpx and flush/shutdown the TracerProvider."""
    try:
        HTTPXClientInstrumentor.uninstrument_client(http_client)
    finally:
        try:
            FastAPIInstrumentor.uninstrument_app(app)
        finally:
            provider.shutdown()
