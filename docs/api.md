# Backend API contract

This contract describes the local synthetic service. The project owner owns `apps/fraud-web/`; core tests require no frontend build. All existing replay response fields remain compatible.

## Endpoints

| Endpoint | Success | Authentication | Failure |
|---|---|---|---|
| API GET `http://127.0.0.1:13000/api/healthz` | 204, empty body | Loopback synthetic service | Process unavailable |
| API GET `/api/readyz` | 204 when gateway is ready and accessible | Same as above; configured service mTLS upstream | 503 |
| API GET `/api/replay` | 200, envelope below | Same as above; configured service mTLS upstream | 503 |
| Gateway GET `http://127.0.0.1:18080/healthz` | 204 | Synthetic loopback; client certificate in mTLS mode | TLS handshake failure |
| Gateway GET `/readyz` | 204 when rows are loaded | `replay:read` for SIM-COHORT in mTLS mode | 401/403/503 |
| Gateway GET `/v1/replay` | 200, array of rows | `replay:read` for SIM-COHORT in mTLS mode | 401/403 |
| Gateway GET `/metrics` | 200, Prometheus text | `metrics:read` for SIM-COHORT in mTLS mode | 401/403 |
| Either service POST `/transfer` | No payment handler | Not applicable | 404 |

API example:

```sh
curl --fail http://127.0.0.1:13000/api/replay
```

```json
{
  "mode": "SYNTHETIC",
  "rows": [{
    "reference": "SIM-1001",
    "time": "2026-12-17T09:00:00+07:00",
    "sender": "SIM-A01",
    "receiver": "SIM-R00",
    "amountLak": 200000,
    "medianLak": 200000,
    "attempts5m": 1,
    "signals": {
      "version": "synthetic-velocity-v1",
      "attempts1m": 1,
      "attempts10m": 1,
      "attempts1h": 1,
      "attempts24h": 1,
      "distinctRecipients5m": 1,
      "attemptAmount5mLak": "200000"
    },
    "amountPoints": 6,
    "frequencyPoints": 0,
    "score": 6,
    "action": "ALLOW"
  }]
}
```

LAK values are integer synthetic amounts. `score` is a sample rule score, not a calibrated fraud probability. ALLOW, MONITOR and BLOCK describe simulated decisions and never trigger a real payment. Error responses disclose no TLS/key details. API gateway failure uses HTTP 503 and the message `Replay gateway unavailable`.

`signals` is an additive optional analysis object. The attempted-value total is an exact decimal string. It describes authenticated-attempt fixtures, not settled money or an account balance. Existing row fields and the scoring policy remain unchanged; current scores still use the amount/median ratio and five-minute attempts. See [the fixture feature catalog](features.md).

Gateway responses include independently generated `X-Trace-ID` and `X-Request-ID` values. Supplied trace, member and authorization headers cannot establish a certificate identity. Metrics use a fixed set of route labels; they never label account tokens or request IDs.

## Synthetic mTLS

Generate temporary test certificates in a new empty directory:

```sh
go run ./tools/testpki --out artifacts/test-pki
```

Set `LMPS_GATEWAY_TLS_CONFIG` to the absolute `server-config.json` path and `LMPS_API_TLS_CONFIG` to the absolute `client-config.json` path in that directory, then run the backend. The gateway switches its existing loopback port to TLS 1.3 and requires a client certificate signed by the test CA. The API uses its separate client identity. Missing/invalid configuration fails; TLS failures do not fall back to plaintext.

```sh
curl --cacert artifacts/test-pki/ca.crt --cert artifacts/test-pki/client.crt --key artifacts/test-pki/client.key https://127.0.0.1:18080/v1/replay
```

Allowlisted certificate fingerprints map to a subject, synthetic member and permissions. Unknown certificates signed by the CA receive 403; missing, untrusted and expired certificates fail TLS. Revocation and scope changes are evaluated on every request, including an existing connection. `Policy.Replace` supports atomic changes; an authenticated configuration-control endpoint has not been implemented. Manual fixture rotation requires restarting the local services with the replacement test configuration.

Plaintext mode remains available for loopback synthetic replay. This is not a member-bank authentication contract or an SSO-enabled management API. Both applications reject `LMPS_ENV` values other than `local`, `ci`, or the unset local default. Live routes and ENFORCE are unavailable.
