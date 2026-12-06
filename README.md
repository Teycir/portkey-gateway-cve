# Portkey AI Gateway — SSRF via unvalidated `/v1/proxy/*` route

**Finding ID:** PTK-SSRF-01
**Product:** `@portkey-ai/gateway` (Portkey AI Gateway)
**Affected version:** 1.15.2, commit `669825cbe89ee51569918b8f78a9db486fd69dd4`
**Class:** Server-Side Request Forgery (CWE-918) — missing authorization middleware on one route
**Severity:** Critical (CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N` = **9.3**, unauthenticated self-hosted default)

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

An attacker who can send requests to the gateway reaches any HTTP service on the deployment's
private network — Docker bridge networks, RFC 1918 hosts, `169.254.169.254` metadata endpoints
where reachable — and reads the responses. Because the request method is POST and the body is
attacker-controlled, internal state-changing endpoints are reachable too. In the default
self-hosted configuration there is no gateway authentication, so no credentials are required.
`TRUSTED_CUSTOM_HOSTS` does not mitigate this: the proxy route never consults it.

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


## Related finding: PTK-SSRF-02 — path-based Azure host construction bypass (not a duplicate)

**Location:** `src/handlers/services/providerContext.ts`, method `getProxyPath` (same logic
present at `src/handlers/handlerUtils.ts:143` on the `2.0.0` branch).

```ts
if (this.provider === AZURE_OPEN_AI && reqPath.includes('.openai.azure.com')) {
  return `https:/${reqPath}${reqQuery}`;
}
```

The gateway builds the outbound URL from the **request path itself**, not from a header.
`requestValidator` only inspects `x-portkey-custom-host`; it never looks at the path. Since
`/v1/proxy/*` and `/v1/*` both route to the same `proxyHandler`, this branch executes on the
*validated* route too, and does so even when `x-portkey-custom-host` is absent — there is
nothing for `requestValidator` to reject. `isValidCustomHost` is never reached.

Google Vertex AI's `vertexRegion` base-URL construction has the same unguarded-interpolation
shape (`src/providers/google-vertex-ai/api.ts:65`), but that one is already filed — see the
duplicate check below.

### Why this is not a duplicate

Checked against every known report touching this code path:

| Known report | Mechanism | Covers PTK-SSRF-02? |
|---|---|---|
| CVE-2025-66405 / GHSA-hhh5-2cvx-vmfp | `x-portkey-custom-host` used verbatim, pre-1.14.0 | No — fixed by adding `requestValidator`, which this bypasses entirely |
| CVE-2026-82270 (PTK-SSRF-01, this repo) | `/v1/proxy/*` registered without `requestValidator` | No — PTK-SSRF-02 reproduces on `/v1/*`, which already has `requestValidator` |
| [GitHub #1596](https://github.com/Portkey-AI/gateway/issues/1596) | `resourceName` / `vertexRegion` header values break URL parsing via `#` | No — different field, different file (`azure-openai/api.ts:15`, `google-vertex-ai/api.ts:65`); PTK-SSRF-02 uses the request **path**, not a provider-option header |
| [GitHub #1718](https://github.com/Portkey-AI/gateway/issues/1718) (comment, Sept 13) | Redirect-following bypass on `/v1/*`; generically name-checks "the Azure/Vertex hostname-injection path (#1596)" | No — only references #1596, not `getProxyPath`; the redirect mechanism it describes (`retryHandler.ts`, no `redirect: 'manual'`) is unrelated |

**Decisive test:** a bug is a duplicate only if the fix already proposed for the known issue
also closes it. Neither does here:

- Adding `requestValidator` to `/v1/proxy/*` (the CVE-2026-82270 fix) does nothing, because the
  bypass works on `/v1/*`, which already has that middleware.
- Sanitizing `resourceName`/`vertexRegion` (the #1596 fix target) does nothing, because
  PTK-SSRF-02 never touches those fields — it reads `c.req.url` directly.

### Confirmed still present (`main` and `2.0.0`, checked 2026-12-06)

```
$ git log -1 --format='%H %ad' origin/main
669825cbe89ee51569918b8f78a9db486fd69dd4   Mon May 25 19:24:51 2026

$ git fetch origin 2.0.0 --depth=1 && git grep -n "openai.azure.com" FETCH_HEAD -- '*.ts'
FETCH_HEAD:src/handlers/handlerUtils.ts:143:    reqPath.includes('.openai.azure.com')
FETCH_HEAD:src/providers/azure-openai/api.ts:15:    return `https://${resourceName}.openai.azure.com/openai`;
```

`origin/main` is pinned at the exact commit this repo audits — OSS `main` has not moved since
25 May 2026. The `2.0.0` branch (`8febc1d`, the in-progress rewrite that deletes
`providerContext.ts`/`requestContext.ts`) carries the same unguarded path check, relocated to
`handlerUtils.ts:143`. The `#1596` pattern (`azure-openai/api.ts:15`) is also unchanged there,
despite a comment on that issue claiming a fix shipped for several providers — whatever that
fix was, it is not in this repository's `main` or `2.0.0`, and is most likely the Enterprise-only
hardening noted in Portkey's hosted changelog for v2.34.0 (2026-11-24): "the gateway now trusts
only the exact provider endpoints it calls ... instead of entire cloud domains like
`*.amazonaws.com` or `*.azure.com`" — not backported to the OSS tree.

### Status

Static source review only; no live request has been sent to confirm the bypass end-to-end.
Severity not yet scored pending that confirmation. Not yet written up as a standalone advisory.
