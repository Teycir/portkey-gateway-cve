# Authentication Source Evidence — PTK-SSRF-01

## Gateway does not apply authentication middleware to proxy routes

### src/index.ts — route registrations

The proxy routes (`/v1/proxy/*` and `/v1/*`) do NOT use `adminAuthMiddleware`.
They only use `requestValidator` (on `/v1/*`) or no middleware at all
(on `/v1/proxy/*`):

```ts
app.post('/v1/proxy/*', proxyHandler);                                    // line 287 — NO middleware
app.post('/v1/*', requestValidator, proxyHandler);                        // line 290 — requestValidator only
app.get('/v1/:path{(?!realtime).*}', requestValidator, proxyHandler);     // line 293 — requestValidator only
app.delete('/v1/*', requestValidator, proxyHandler);                       // line 295 — requestValidator only
```

### src/middlewares/adminAuth/index.ts — admin auth scope

`adminAuthMiddleware` (lines 80-107) protects only the `/public/` admin UI routes:

```ts
app.post('/public/auth', adminAuthLoginHandler);
app.get('/public/auth/session', adminAuthSessionStatusHandler);
app.get('/public/logs', serveIndex);
app.get('/public/', serveIndex);
```

It is NOT applied to any `/v1/*` route.

### Authentication configuration

`conf.json` contains an optional `admin_token` field:

```json
{
  "credentials": {
    "portkey": {
      "apiKey": "..."
    }
  },
  "cache": false
}
```

The `admin_token` is read from `conf.json` by `getConfiguredAdminToken()`
(`src/middlewares/adminAuth/index.ts:8-20`). If not set, admin UI auth throws
an error, but this does NOT affect API route access.

### Conclusion

In the default self-hosted deployment (conf.json without `admin_token`, started
with `--headless`), the `/v1/proxy/*` route is accessible without any
authentication. The `authorization: Bearer undefined` header observed in the
listener capture reflects that no upstream API key was supplied — the gateway
forwards it verbatim to the internal target.

The unauthenticated SSRF claim (PR:N in CVSS) is therefore conditional on the
default self-hosted configuration without gateway authentication. If a deployment
enables gateway-level authentication (not present in the audited source tree),
PR:N would not apply and the CVSS score would be lower.