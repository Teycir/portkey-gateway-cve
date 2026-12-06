// === SOURCE EXCERPT: src/middlewares/requestValidator/index.ts ===
// requestValidator middleware — applies isValidCustomHost to custom-host header

export const requestValidator = (c: Context, next: any) => {
  // ... content-type validation ...
  // ... provider header validation ...

  const customHostHeader = requestHeaders[`x-${POWERED_BY}-custom-host`];
  if (customHostHeader && !isValidCustomHost(customHostHeader, c)) {
    return new Response(
      JSON.stringify({
        status: 'failure',
        message: `Invalid custom host`,
      }),
      {
        status: 400,
        headers: { 'content-type': 'application/json' },
      },
    );
  }

  // ... config validation, forward_headers validation ...
  return next();
};

// The /v1/proxy/* route does NOT use this middleware — it calls proxyHandler directly.
// Every sibling route (/v1/*, /v1/files/*, etc.) wraps its handler with requestValidator.
