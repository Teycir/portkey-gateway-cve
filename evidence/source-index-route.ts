// === SOURCE EXCERPT: src/index.ts (commit 669825cbe89ee51569918b8f78a9db486fd69dd4) ===
// Vulnerable route registration — line 287

/**
 * @deprecated
 * Support the /v1 proxy endpoint
 */
app.post('/v1/proxy/*', proxyHandler);

// === Validated siblings (for comparison) — lines 290-295 ===

app.post('/v1/*', requestValidator, proxyHandler);
app.get('/v1/:path{(?!realtime).*}', requestValidator, proxyHandler);
app.delete('/v1/*', requestValidator, proxyHandler);

// SHA-256 of src/index.ts at this commit: captured separately
