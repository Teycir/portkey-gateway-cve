# Portkey AI Gateway — SSRF via unvalidated `/v1/proxy/*` route

**Finding ID:** PTK-SSRF-01
**Product:** `@portkey-ai/gateway` (Portkey AI Gateway)
**Affected version:** 1.15.2, commit `669825cbe89ee51569918b8f78a9db486fd69dd4`
**Class:** Server-Side Request Forgery (CWE-918) — missing authorization middleware on one route
**Severity:** High (CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N` = **9.3**, unauthenticated self-hosted default)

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
Reproduce with [`pocs/ssrf_proxy_route.sh`](pocs/ssrf_proxy_route.sh).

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
