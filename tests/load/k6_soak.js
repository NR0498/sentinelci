// k6 Soak & Load Certification Script (OBJ-031)
// Target SLOs: 100 RPS sustained, p95 < 250ms, error rate < 0.1%, 0 memory leaks over 2h.
// Run against staging:
//   k6 run -e BASE_URL=https://staging.sentinelci.example.com -e API_TOKEN=sci_... tests/load/k6_soak.js

import http from "k6/http";
import { check, sleep } from "k6";

const BASE_URL = __ENV.BASE_URL || "http://127.0.0.1:8000";
const API_TOKEN = __ENV.API_TOKEN || "";

export const options = {
  scenarios: {
    api_soak: {
      executor: "constant-arrival-rate",
      rate: Number(__ENV.TARGET_RPS || 100),
      timeUnit: "1s",
      duration: __ENV.DURATION || "2h",
      preAllocatedVUs: 50,
      maxVUs: 200,
    },
  },
  thresholds: {
    http_req_duration: ["p(95)<250", "p(99)<600"],
    http_req_failed: ["rate<0.001"],
  },
};

export default function () {
  const headers = API_TOKEN ? { Authorization: `Bearer ${API_TOKEN}` } : {};

  const healthRes = http.get(`${BASE_URL}/readyz`);
  check(healthRes, {
    "readyz 200": (r) => r.status === 200,
  });

  if (API_TOKEN) {
    const orgsRes = http.get(`${BASE_URL}/api/v1/organizations?limit=20`, { headers });
    check(orgsRes, {
      "orgs 200": (r) => r.status === 200,
    });
  }

  sleep(0.1);
}
