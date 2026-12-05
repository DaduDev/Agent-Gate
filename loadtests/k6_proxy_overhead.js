/*
 * k6 Load Benchmark: agent-gate proxy overhead under 100 concurrent virtual users.
 *
 * Local run:
 *   1. docker compose up -d && uv run alembic upgrade head
 *   2. uv run uvicorn examples.mock_agent.tool_server:app --host 127.0.0.1 --port 8001
 *   3. ALLOW_PRIVATE_DOWNSTREAM_URLS=true uv run uvicorn agent_gate.main:app --host 0.0.0.0 --port 8000
 *   4. k6 run loadtests/k6_proxy_overhead.js
 *
 * Docker k6 run (Windows / macOS):
 *   docker run --rm -i -e GATEWAY_URL=http://host.docker.internal:8000 -e DOWNSTREAM_URL=http://127.0.0.1:8001 grafana/k6 run - < loadtests/k6_proxy_overhead.js
 */

import http from 'k6/http';
import { check } from 'k6';
import { Trend } from 'k6/metrics';

const GATEWAY_URL = __ENV.GATEWAY_URL || 'http://127.0.0.1:8000';
const DOWNSTREAM_URL = __ENV.DOWNSTREAM_URL || __ENV.TOOL_SERVER_URL || 'http://127.0.0.1:8001';
const TENANT_ID = __ENV.TENANT_ID || 'k6-bench-tenant';

export const agentGateOverheadMs = new Trend('agent_gate_overhead_ms', true);

export const options = {
  vus: 100,
  duration: '15s',
  summaryTrendStats: ['avg', 'min', 'med', 'max', 'p(90)', 'p(95)', 'p(99)'],
  thresholds: {
    agent_gate_overhead_ms: ['p(95)<15'],
    http_req_failed: ['rate<0.01'],
  },
};

export function setup() {
  const policyRes = http.put(
    `${GATEWAY_URL}/v1/policies/${TENANT_ID}/slow_stream_tool`,
    JSON.stringify({
      access_level: 'read',
      enabled: true,
      require_approval: false,
      max_calls_per_run: 1000000,
      max_budget_micros: 1000000000000,
      param_schema: {},
    }),
    { headers: { 'Content-Type': 'application/json' } }
  );

  check(policyRes, {
    'policy setup returned 200': (r) => r.status === 200,
  });
}

export default function () {
  const payload = JSON.stringify({
    tenant_id: TENANT_ID,
    run_id: `k6-vu-${__VU}-iter-${__ITER}`,
    step_index: __ITER,
    tool_name: 'slow_stream_tool',
    caller_role: 'read',
    args: {
      delay_seconds: 0.2,
      payload: { vu: __VU, iter: __ITER },
    },
    mode: 'live',
    estimated_cost_micros: 100,
    downstream_url: `${DOWNSTREAM_URL}/tools/slow_stream_tool`,
  });

  const res = http.post(`${GATEWAY_URL}/v1/tools/execute`, payload, {
    headers: { 'Content-Type': 'application/json' },
  });

  const ok = check(res, {
    'execute returned 200': (r) => r.status === 200,
    'decision is allow': (r) => r.json('decision') === 'allow',
  });

  if (ok) {
    const overhead = res.json('gateway_overhead_ms');
    if (typeof overhead === 'number') {
      agentGateOverheadMs.add(overhead);
    }
  }
}
