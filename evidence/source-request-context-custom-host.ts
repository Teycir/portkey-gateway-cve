// === SOURCE EXCERPT: src/handlers/services/requestContext.ts — customHost getter ===
// Lines 127-133

get customHost(): string {
  return (
    this.requestHeaders[HEADER_KEYS.CUSTOM_HOST] ||
    this.providerOption.customHost ||
    ''
  );
}

// HEADER_KEYS.CUSTOM_HOST resolves to 'x-portkey-custom-host'
// This getter is used at src/handlers/services/providerContext.ts:97:
//   const baseURL = context.customHost || (await this.getBaseURL(context));
