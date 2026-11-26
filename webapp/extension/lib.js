// Pure helpers: filtering and removing secrets. No Chrome APIs here, so they can be tested with Node.

const QUERY_SECRETS = new Set(["api_key", "apikey", "access_token", "token", "key", "auth", "jwt",
  "password", "passwd", "secret", "signature", "sig", "session", "sessionid", "code"]);
const KEY_HEADERS = new Set(["x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "x-token"]);
const STATIC_TYPES = new Set(["Image", "Stylesheet", "Script", "Font", "Media", "Manifest", "TextTrack",
  "Preflight", "CSPViolationReport", "Ping", "SignedExchange", "Prefetch"]);
export const MAX_BODY = 1000000;

/** Turn what the person typed ("https://shop.com/x", "*.shop.com", "localhost:5000") into clean entries. */
export function parseHosts(text) {
  return String(text || "").split(/[\s,]+/).map(s => s.trim().toLowerCase()
    .replace(/^[a-z]+:\/\//, "").replace(/\/.*$/, "")).filter(Boolean);
}

/** shop.com matches shop.com and any subdomain; *.shop.com the same; host:port must match the port. */
export function hostAllowed(urlString, entries) {
  let u;
  try { u = new URL(urlString); } catch { return false; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  const name = u.hostname.toLowerCase();
  return entries.some(e => {
    if (e.includes(":") && !e.startsWith("[")) return u.host.toLowerCase() === e;
    const base = e.startsWith("*.") ? e.slice(2) : e;
    return name === base || name.endsWith("." + base);
  });
}

export function isStaticType(type) { return STATIC_TYPES.has(type); }

/** Keep the kind of credential (Bearer, cookie names...) but never the secret itself. */
export function redactHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const name = k.toLowerCase();
    const value = String(v);
    if (name === "authorization" || name === "proxy-authorization") {
      const scheme = value.trim().split(" ")[0];
      out[name] = ["bearer", "basic", "digest"].includes(scheme.toLowerCase()) ? scheme + " [redacted]" : "[redacted]";
    } else if (KEY_HEADERS.has(name)) {
      out[name] = "[redacted]";
    } else if (name === "cookie") {
      out[name] = value.split(";").map(p => p.split("=")[0].trim()).filter(Boolean).map(n => n + "=[redacted]").join("; ");
    } else if (name === "set-cookie") {
      out[name] = value.split("\n").map(l => l.split("=")[0].trim()).filter(Boolean).map(n => n + "=[redacted]").join("\n");
    } else {
      out[name] = value;
    }
  }
  return out;
}

/** Remove user:password@ and the values of secret-looking query parameters. */
export function redactUrl(urlString) {
  let u;
  try { u = new URL(urlString); } catch { return ""; }
  u.username = "";
  u.password = "";
  for (const key of [...u.searchParams.keys()]) {
    if (QUERY_SECRETS.has(key.toLowerCase())) u.searchParams.set(key, "REDACTED");
  }
  return u.toString();
}

function mask(v) {
  if (Array.isArray(v)) return v.map(mask);
  if (v && typeof v === "object") {
    const o = {};
    for (const [k, x] of Object.entries(v)) o[k] = mask(x);
    return o;
  }
  if (typeof v === "string") return "x";
  if (typeof v === "number") return Number.isInteger(v) ? 0 : 0.5;
  return v;
}

/** The server only needs field names and types from request bodies, so every value is replaced. */
export function redactRequestBody(body, contentType) {
  if (!body) return "";
  const ct = String(contentType || "").toLowerCase();
  if (ct.includes("x-www-form-urlencoded")) {
    return body.split("&").map(p => decodeURIComponent(p.split("=")[0].replace(/\+/g, " ")))
      .filter(Boolean).map(n => encodeURIComponent(n) + "=x").join("&");
  }
  try { return JSON.stringify(mask(JSON.parse(body))); } catch { return ""; }
}

export function isTextMime(mime) {
  const m = String(mime || "").toLowerCase();
  return m.includes("json") || m.includes("xml") || m.startsWith("text/");
}

/** Build the event the website's ingest API expects. */
export function buildEvent(entry) {
  const reqHeaders = redactHeaders(entry.reqHeaders);
  return {
    timestamp: new Date(entry.time || Date.now()).toISOString(),
    method: entry.method,
    url: redactUrl(entry.url),
    status_code: entry.status,
    request_headers: reqHeaders,
    request_body: redactRequestBody(entry.reqBody, reqHeaders["content-type"]),
    response_headers: redactHeaders(entry.respHeaders),
    response_body: (entry.respBody || "").slice(0, MAX_BODY),
  };
}
