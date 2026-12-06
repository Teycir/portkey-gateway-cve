# Portkey AI Gateway — SSRF via unvalidated `/v1/proxy/*` route

**Finding ID:** PTK-SSRF-01
**Product:** `@portkey-ai/gateway` (Portkey AI Gateway)
**Affected version:** 1.15.2, commit `669825cbe89ee51569918b8f78a9db486fd69dd4`
**Class:** Server-Side Request Forgery (CWE-918) — missing authorization middleware on one route
**Severity:** Critical (CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N` = **9.3**, provisional — assumes default self-hosted configuration with no gateway authentication; if authentication is required, PR:N no longer applies and the score would be lower)

## Summary

Portkey resolves the upstream base URL from the request header `x-portkey-custom-host`
(`src/handlers/services/requestContext.ts:127`, used at
`src/handlers/services/providerContext.ts:97`). Every route that can reach that header is
guarded by the `requestValidator` middleware, which rejects private, loopback, link-local and
CGNAT destinations through `isValidCustomHost`
(`src/middlewares/requestValidator/index.ts:260`).

One route is registered without that middleware:

```ts
// src/index.ts
app.post('/v1/proxy/*', proxyHandler);              // line 287 — no requestValidator
app.post('/v1/*', requestValidator, proxyHandler);  // line 290 — validated
```

`proxyHandler` passes the raw headers straight into
`constructConfigFromRequestHeaders` and then `tryTargetsRecursively`, so the
`x-portkey-custom-host` value is used verbatim as the upstream URL. The gateway performs the
request from inside the deployment's network and **returns the internal response body to the
caller**, making this a non-blind SSRF.

## Proof (runtime, differential)

Same request headers, two routes, one local gateway on `127.0.0.1:8787` and an HTTP listener
bound to a private address `172.17.0.1:9009` (reached only from the host's internal network):

```
POST /v1/proxy/openai/chat/completions
x-portkey-provider: openai
x-portkey-custom-host: http://172.17.0.1:9009
  -> HTTP 200, body returned: {"internal_secret":"INTERNAL-ONLY-MARKER","path":"/openai/chat/completions"}
  -> listener recorded the full request body from the internal network

POST /v1/chat/completions          (identical headers)
  -> HTTP 400 {"status":"failure","message":"Invalid custom host"}
  -> listener recorded nothing
```

Raw transcripts: [`evidence/proxy-route-ssrf.txt`](evidence/proxy-route-ssrf.txt),
[`evidence/validated-route-control.txt`](evidence/validated-route-control.txt).
Live listener capture: [`evidence/live-hit.json`](evidence/live-hit.json).
Reproduce with [`pocs/ssrf_proxy_route.sh`](pocs/ssrf_proxy_route.sh).

### Live verification (2026-12-06)

The PoC was executed against a live gateway instance (`@portkey-ai/gateway` 1.15.2,
commit `669825c`) running on `127.0.0.1:8787`, started with:

```
npx tsx src/start-server.ts --port=8787 --headless
```

Results matched the expected differential exactly — see `evidence/live-hit.json` for the
full request the gateway sent to the internal listener at `172.17.0.1:9009`.

### Source code evidence

The vulnerable route and its validated siblings are captured in:

- [`evidence/source-vulnerable-route.txt`](evidence/source-vulnerable-route.txt) —
  `src/index.ts:287` (`app.post('/v1/proxy/*', proxyHandler)`) with no `requestValidator`,
  plus the validated sibling routes at lines 290–295 for comparison.

### Automated verification

[`scripts/verify_ssrf.sh`](scripts/verify_ssrf.sh) runs the full differential test
against a live gateway and listener, with pre-flight dependency and reachability checks,
and exits with a CI-friendly code:

| Exit code | Meaning |
|-----------|---------|
| 0 | VULNERABLE — proof confirmed (proxy route reaches internal host, validated route blocks it) |
| 1 | NOT VULNERABLE — fix appears applied (both routes block private host) |
| 2 | PREFLIGHT FAILURE — gateway/listener unreachable or missing dependencies |

```
GATEWAY=http://127.0.0.1:8787 \
INTERNAL_IP=172.17.0.1 \
PORT=9009 \
./scripts/verify_ssrf.sh
```

### Fix verification

The fix was temporarily applied, the gateway restarted on port 8788, and the
differential test re-run. Both `/v1/proxy/*` and `/v1/*` returned HTTP 400
`Invalid custom host`, and the internal listener recorded no new request —
confirming the fix closes the SSRF. See
[`evidence/fix-verified.txt`](evidence/fix-verified.txt). The source was then
reverted to its original (unpatched) state.

## Impact

The demonstrated impact is meaningful:

- **Network access from the gateway to a private destination** — confirmed: the gateway issued a POST request from its internal network to `172.17.0.1:9009`.
- **Attacker-controlled POST body forwarded internally** — confirmed: the listener received the attacker's JSON body.
- **Internal HTTP response returned to the attacker** — confirmed: the gateway returned `{"internal_secret":"INTERNAL-ONLY-MARKER","path":"/openai/chat/completions"}` to the caller.

The evidence demonstrates access to an internal HTTP service and retrieval of its response. It does not demonstrate access to cloud metadata endpoints (e.g., `169.254.169.254`) or other cloud services — those are potential, not demonstrated. State-changing operations against internal endpoints are theoretically possible given the POST method and attacker-controlled body, but were not exercised in this proof.

In the default self-hosted configuration (no gateway authentication), no credentials are required. If authentication is enabled, the route is reachable by any holder of a valid gateway key. `TRUSTED_CUSTOM_HOSTS` does not mitigate this: the proxy route never consults it.

## Fix

Apply the existing middleware to the route, mirroring every sibling:

```ts
app.post('/v1/proxy/*', requestValidator, proxyHandler);
```

Defence in depth: re-validate `customHost` inside `getFullURL`, so no future route can reach
the header unchecked.

## Disclosure

Not yet contacted the vendor. Reporting channel per `SECURITY.md`: `support@portkey.ai`.
No public disclosure has occurred; this repository is a private working copy at the time of
writing.

## Affected-version scope

The vulnerability has been confirmed on `@portkey-ai/gateway` 1.15.2,
commit `669825cbe89ee51569918b8f78a9db486fd69dd4`. This establishes the
tested version; the complete affected-version range has not been investigated
and should be determined before publication:

- Whether the unvalidated `/v1/proxy/*` route exists in earlier releases.
- Whether subsequent releases retain the same missing middleware.
- Whether the deprecated route has been removed or modified in later versions.

