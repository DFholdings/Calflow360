export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isPage = request.method === "GET" && ["/", "/index", "/index.html"].includes(url.pathname);
    let upstream = request;
    if (isPage) {
      url.pathname = "/";
      const headers = new Headers(request.headers);
      headers.delete("if-none-match");
      headers.delete("if-modified-since");
      upstream = new Request(url, { method: "GET", headers });
    }
    const response = await env.PORTAL.fetch(upstream);
    if (!isPage || !response.ok || !(response.headers.get("content-type") || "").includes("text/html")) return response;
    const headers = new Headers(response.headers);
    headers.delete("content-length");
    headers.delete("etag");
    headers.set("cache-control", "no-store");
    const page = new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    const clearPlaceholder = { element(element) { element.removeAttribute("placeholder"); } };
    return new HTMLRewriter()
      .on('input[name="shop"]', clearPlaceholder)
      .on('input[name="year"]', clearPlaceholder)
      .on('input[name="make"]', clearPlaceholder)
      .on('input[name="model"]', clearPlaceholder)
      .transform(page);
  }
};