// === SOURCE EXCERPT: src/handlers/services/providerContext.ts — getFullURL ===
// Lines 96-107

async getFullURL(context: RequestContext): Promise<string> {
  const baseURL = context.customHost || (await this.getBaseURL(context));
  let url: string;
  if (context.endpoint === 'proxy') {
    url = this.getProxyPath(context, baseURL);
  } else {
    const endpointPath = this.getEndpointPath(context);
    url = `${baseURL}${endpointPath}`;
  }

  return url;
}

// When context.endpoint === 'proxy' (as it is for /v1/proxy/*), getProxyPath is called.
// getProxyPath (lines 64-94) builds the upstream URL from context.honoContext.req.url,
// combining baseURL (which comes from context.customHost = x-portkey-custom-host header)
// with the request path and query string. No host validation occurs here.