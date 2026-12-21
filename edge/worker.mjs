// Legacy catalog compatibility. Never proxy credentials or old payment authorizations.
const origin = "https://scanpay-ob3w.onrender.com";
const paths = new Set([
  "/", "/api/v1/health", "/api/v1/stats", "/api/v1/products",
  "/api/v1/trust/check", "/api/v1/trust/status", "/api/v1/trust/check/recover",
  "/api/v1/scan", "/api/v1/scan/quick", "/v2/scan", "/v2/scan/quick",
  "/.well-known/x402", "/.well-known/agent-card.json", "/.well-known/mcp.json",
  "/bazaar.json", "/openapi.json", "/llms.txt", "/SKILL.md", "/PAY.md", "/mcp"
]);
const headers = { "Cache-Control":"no-store", "Access-Control-Allow-Origin":"*" };
export default {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    const safe = ["GET","HEAD"].includes(request.method);
    const canonical = origin + (paths.has(path) ? path : "/.well-known/x402");
    if (request.method === "OPTIONS") {
      return new Response(null,{status:204,headers:{...headers,Allow:"GET, HEAD, OPTIONS"}});
    }
    if (!safe || ["payment-signature","x-payment","authorization","x-api-key","x-scanpay-session"].some(h => request.headers.has(h))) {
      return Response.json({error:"use_canonical_origin",canonical,
        authorize_payment:false,next_action:"reconcile_any_existing_payment_first"},
        {status:409,headers});
    }
    // The old host serves discovery and challenges only. Strip all incoming headers and queries.
    if (!paths.has(path) || path==="/mcp" || path.endsWith("/recover")) {
      return new Response(null,{status:302,headers:{...headers,Location:origin+"/.well-known/x402"}});
    }
    try {
      const response=await fetch(canonical,{method:request.method,redirect:"manual",signal:AbortSignal.timeout(20000)});
      if (![200,402,429].includes(response.status)) throw Error("origin unavailable");
      const out = new Headers(headers);
      for (const h of ["content-type","payment-required","www-authenticate","retry-after","access-control-expose-headers"]) {
        if (response.headers.has(h)) out.set(h,response.headers.get(h));
      }
      out.set("Link",'<'+canonical+'>; rel="canonical"');
      return new Response(request.method==="HEAD" ? null : response.body,{status:response.status,headers:out});
    } catch {
      return Response.json({error:"unavailable",canonical,authorize_payment:false},
        {status:503,headers:{...headers,"Retry-After":"60"}});
    }
  }
};
