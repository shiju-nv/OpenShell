// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use openshell_otel_test_support::TracingCapture;
use opentelemetry_sdk::trace::Sampler;

pub use openshell_otel_test_support::span_attribute;

/// A capture whose OCSF events carry the active trace context.
pub fn request_tracing(sampler: Option<Sampler>) -> TracingCapture {
    crate::telemetry::tests::init_trace_extractor();
    TracingCapture::new(sampler)
}
