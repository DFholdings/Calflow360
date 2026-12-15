// intel/auth.js
var cache = /* @__PURE__ */ new Map();
function decode(segment) {
  const s = segment.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(s.padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
}
async function authorizeStaff(request, env, fetcher = fetch) {
  const host = new URL(request.url).hostname;
  if (env.INTEL_LOCAL_DEV === "true" && ["localhost", "127.0.0.1", "[::1]"].includes(host)) return { email: "local-preview@calflow.invalid", role: "admin" };
  try {
    const domain = String(env.ACCESS_TEAM_DOMAIN || "").replace(/^https:\/\//, "").replace(/\/$/, "");
    if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(domain) || !env.ACCESS_AUD) return null;
    const token = request.headers.get("Cf-Access-Jwt-Assertion") || "";
    if (token.length > 16e3) return null;
    const pieces = token.split(".");
    if (pieces.length !== 3) return null;
    const header = JSON.parse(new TextDecoder().decode(decode(pieces[0])));
    const claims = JSON.parse(new TextDecoder().decode(decode(pieces[1])));
    const now = Date.now() / 1e3;
    if (header.alg !== "RS256" || !header.kid || claims.iss !== `https://${domain}` || !Array.isArray(claims.aud) || !claims.aud.includes(env.ACCESS_AUD) || !Number.isFinite(claims.exp) || claims.exp <= now || claims.nbf !== void 0 && (!Number.isFinite(claims.nbf) || claims.nbf > now)) return null;
    let keys = cache.get(domain);
    if (!keys || keys.expires < Date.now()) {
      const r = await fetcher(`https://${domain}/cdn-cgi/access/certs`, { redirect: "manual", signal: AbortSignal.timeout(5e3) });
      if (!r.ok) return null;
      const data = await r.json();
      if (!Array.isArray(data.keys)) return null;
      keys = { values: data.keys, expires: Date.now() + 15 * 60 * 1e3 };
      cache.set(domain, keys);
    }
    const jwk = keys.values.find((k) => k.kid === header.kid && k.kty === "RSA");
    if (!jwk) {
      cache.delete(domain);
      return null;
    }
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, decode(pieces[2]), new TextEncoder().encode(`${pieces[0]}.${pieces[1]}`));
    const email = String(claims.email || "").trim().toLowerCase();
    const allowed = String(env.ADMIN_EMAILS || "").toLowerCase().split(",").map((s) => s.trim());
    return valid && email && allowed.includes(email) ? { email, role: "admin" } : null;
  } catch {
    return null;
  }
}

// intel/core.js
var SCORE_VERSION = "calflow-intel-v1";
var CENTER = { lat: 29.4241, lon: -98.4936, radiusMiles: 50 };
var clean = (v, max = 500) => String(v ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, max);
function publicUrl(value) {
  if (!value) return "";
  try {
    const u = new URL(String(value));
    const h = u.hostname.toLowerCase();
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password || u.port || h === "localhost" || !h.includes(".") || h.endsWith(".local") || h.endsWith(".internal") || /^[\d.]+$/.test(h) || h.includes(":") || h.startsWith("[")) return "";
    u.hash = "";
    for (const k of [...u.searchParams.keys()]) if (/^(utm_|fbclid|gclid)/i.test(k)) u.searchParams.delete(k);
    return u.href;
  } catch {
    return "";
  }
}
var normalized = (v) => clean(v).normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]/g, "");
function iso(v, endOfDay = false) {
  if (!v) return null;
  const d = new Date(endOfDay && /^\d{4}-\d{2}-\d{2}$/.test(String(v)) ? `${v}T23:59:59.999Z` : v);
  return Number.isFinite(d.getTime()) ? d.toISOString() : null;
}
function distanceMiles(lat, lon) {
  const rad = (n) => n * Math.PI / 180;
  const a = Math.sin(rad(lat - CENTER.lat) / 2) ** 2 + Math.cos(rad(CENTER.lat)) * Math.cos(rad(lat)) * Math.sin(rad(lon - CENTER.lon) / 2) ** 2;
  return 3958.7613 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}
async function digest(value) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))), (b) => b.toString(16).padStart(2, "0")).join("");
}
function scoreCandidate(c, now = (/* @__PURE__ */ new Date()).toISOString()) {
  const reasons = [];
  const add = (code, points, explanation) => reasons.push({ code, points, explanation });
  const publishedText = `${c.name} ${c.description} ${c.naics || ""}`.toLowerCase();
  const text = `${publishedText} ${c.category}`;
  const exact = /\badas\b|advanced driver assistance|windshield|auto(?:motive)? glass|collision|vehicle (?:camera|radar)|automotive diagnostics|vehicle diagnostics|automotive electrical|fleet maintenance|fleet repair|truck repair|auto repair|auto body/.test(publishedText);
  const procurementFit = exact || /\b(?:vehicle|automotive|fleet|truck|car)\b.{0,30}\b(?:repair|service|maintenance|diagnostic|calibration)\b|\b8111\d*\b/.test(publishedText);
  const relevant = c.kind === "business" ? exact || /\b(?:automotive|dealership|car repair|car_repair|car rental|car_rental|car dealer|fleet|vehicle repair|vehicle maintenance|alignment|auto repair|auto_glass|collision)\b/.test(text) : procurementFit;
  if (exact) add("service-fit", 35, "Published text mentions a CalFlow-related service; scope still needs review.");
  else if (relevant) add("sector-fit", 20, "Published business category or contract text indicates an automotive fit.");
  else add("unverified-fit", 0, "No automotive service fit established by the available text.");
  let distance = null;
  if (c.lat !== null && c.lon !== null) {
    distance = distanceMiles(c.lat, c.lon);
    if (distance <= CENTER.radiusMiles) add("local", 20, `Published coordinates are ${distance.toFixed(1)} miles from central San Antonio.`);
    else add("outside-radius", 0, `Published coordinates are ${distance.toFixed(1)} miles away; outside the initial 50-mile area.`);
  } else if (/^san antonio$/i.test(c.city)) add("city", 15, "Published city is San Antonio; exact service distance is unverified.");
  else if (/^(tx|texas)$/i.test(c.state)) add("texas", 5, "Published location is Texas; local service distance is unverified.");
  else add("unknown-location", 0, "No verified local service location.");
  const expired = c.deadline && new Date(c.deadline).getTime() < new Date(now).getTime();
  const closed = /^(inactive|closed|archived|cancelled|canceled)$/i.test(c.procurementStatus || "");
  if (c.kind === "opportunity" && !expired && !closed && relevant) {
    add("published-opportunity", c.deadline ? 20 : 10, c.deadline ? "Published solicitation with a future deadline; eligibility and exact scope require review." : "Published solicitation; deadline and availability must be verified.");
  } else if (c.kind === "award" && relevant) add("historical-award", 10, "Historical award identifies a possible prime-contractor relationship, not an open bid or confirmed subcontract need.");
  if (expired || closed) add("closed-opportunity", -35, "Deadline has passed or source marks the opportunity inactive.");
  const age = c.postedAt ? (new Date(now) - new Date(c.postedAt)) / 864e5 : null;
  if (age !== null && age >= 0 && age <= 30) add("recent-publication", 10, "Source publication date is within 30 days.");
  if (c.website || c.phone || c.email) add("public-contact", 5, "At least one public business contact channel is supplied.");
  if (c.sourceUrl && c.evidence.length) add("traceable-source", 10, "Source URL and public evidence retained for human verification.");
  const score = Math.max(0, Math.min(100, reasons.reduce((n, r) => n + r.points, 0)));
  return {
    score,
    scoreReasons: reasons,
    scoreVersion: SCORE_VERSION,
    confidence: !relevant ? "low" : exact && c.kind === "opportunity" && !expired && !closed ? "medium" : "low",
    demandStatus: c.kind === "award" ? "historical_award" : c.kind === "opportunity" ? expired || closed ? "closed_requirement" : "published_requirement" : "inferred_fit",
    distanceMiles: distance === null ? null : Math.round(distance * 10) / 10
  };
}
async function normalizeCandidate(raw, now = (/* @__PURE__ */ new Date()).toISOString()) {
  if (!raw || !["business", "opportunity", "award"].includes(raw.kind)) throw new Error("Record kind must be business, opportunity or award");
  const source = clean(raw.source, 40), sourceId = clean(raw.sourceId, 200), name = clean(raw.name, 250);
  const sourceUrl = publicUrl(raw.sourceUrl);
  if (!source || !sourceId || !name || !sourceUrl) throw new Error("Each record needs source, sourceId, name and a public HTTP(S) sourceUrl");
  const c = {
    kind: raw.kind,
    source,
    sourceId,
    name,
    sourceUrl,
    category: clean(raw.category, 120),
    description: clean(raw.description, 4e3),
    website: publicUrl(raw.website),
    phone: clean(raw.phone, 80),
    email: clean(raw.email, 150),
    address: clean(raw.address, 300),
    city: clean(raw.city, 100),
    state: clean(raw.state, 40),
    agency: clean(raw.agency, 250),
    naics: clean(raw.naics, 60),
    procurementStatus: clean(raw.procurementStatus, 40),
    postedAt: iso(raw.postedAt),
    deadline: iso(raw.deadline, true),
    amount: raw.amount != null && Number.isFinite(Number(raw.amount)) ? Number(raw.amount) : null,
    lat: raw.lat != null && raw.lat !== "" && Number.isFinite(Number(raw.lat)) && Math.abs(Number(raw.lat)) <= 90 ? Number(raw.lat) : null,
    lon: raw.lon != null && raw.lon !== "" && Number.isFinite(Number(raw.lon)) && Math.abs(Number(raw.lon)) <= 180 ? Number(raw.lon) : null,
    evidence: []
  };
  if (c.lat === null || c.lon === null) {
    c.lat = null;
    c.lon = null;
  }
  if (c.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(c.email)) c.email = "";
  for (const e of (Array.isArray(raw.evidence) ? raw.evidence : []).slice(0, 12)) {
    const url = publicUrl(e.url), text = clean(e.text, 1e3);
    if (url && text) c.evidence.push({ type: clean(e.type || "category", 40), text, url, observedAt: iso(e.observedAt) || now });
  }
  if (!c.evidence.length) throw new Error("Each record needs at least one public evidence excerpt and URL");
  let identity = `${c.source}:${c.sourceId}`;
  if (c.kind === "business" && c.address && c.city && c.state)
    identity = `${normalized(c.name)}:${normalized(c.address)}:${normalized(c.city)}:${normalized(c.state)}`;
  c.dedupeKey = `${c.kind}:${await digest(identity)}`;
  c.id = `intel_${(await digest(c.dedupeKey)).slice(0, 32)}`;
  return { ...c, ...scoreCandidate(c, now) };
}

// intel/sources.js
var SOURCE_CATALOG = [
  { id: "osm", name: "OpenStreetMap businesses", url: "https://www.openstreetmap.org/copyright", mode: "automated", note: "Public directory entries within 50 miles of San Antonio; no buying intent implied. OSM contributors, ODbL." },
  { id: "usaspending", name: "USAspending awards", url: "https://www.usaspending.gov/", mode: "automated", note: "Historical federal automotive awards performed in Texas. Potential subcontracting research, not open solicitations." },
  { id: "sam", name: "SAM.gov opportunities", url: "https://sam.gov/opportunities", mode: "automated", note: "Requires a SAM.gov public API key. Texas automotive repair notices." },
  { id: "texas-esbd", name: "Texas ESBD", url: "https://www.txsmartbuy.gov/esbd", mode: "manual", note: "Public bid portal; review and import public evidence until a permitted, stable automated feed is validated." },
  { id: "bexar", name: "Bexar County bids", url: "https://www.bexar.org/581/Purchasing-Department", mode: "manual", note: "Public procurement portal; vendor registration or manual review may be needed." },
  { id: "san-antonio", name: "San Antonio procurement", url: "https://webapp1.sanantonio.gov/BidContractOpps/Default.aspx", mode: "automated", note: "Automotive matches from the first public bid-table page only. Review the portal for all pages and amendments." }
];
function sourceConfiguration(env = {}) {
  const enabled = new Set(String(env.INTEL_ENABLED_SOURCES ?? "osm,usaspending,sam,san-antonio").split(",").map((x) => x.trim()));
  return SOURCE_CATALOG.map((s) => ({ ...s, status: s.mode === "manual" ? "manual" : !enabled.has(s.id) ? "disabled" : s.id === "sam" && !env.SAM_API_KEY ? "key_required" : "ready" }));
}
var SourceError = class extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = "SourceError";
    this.status = status;
  }
};
async function requestJson(url, init, fetcher, maxBytes = 2e6, asText = false) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3e4);
  try {
    const response2 = await fetcher(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
      headers: { "Accept": "application/json", "User-Agent": "CalFlowIntel/1.0 (public business and procurement research)", ...init.headers || {} }
    });
    if (!response2.ok) throw new SourceError(`Public source returned HTTP ${response2.status}; retry on the next refresh.`, response2.status);
    if (Number(response2.headers.get("content-length")) > maxBytes) throw new SourceError("Public source response exceeded the size limit.");
    const reader = response2.body?.getReader();
    if (!reader) throw new SourceError("Public source returned an empty response.");
    const chunks = [];
    let length = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxBytes) {
        await reader.cancel();
        throw new SourceError("Public source response exceeded the size limit.");
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    const text = new TextDecoder().decode(bytes);
    if (asText) return text;
    try {
      return JSON.parse(text);
    } catch {
      throw new SourceError("Public source did not return valid JSON.");
    }
  } catch (error) {
    if (error instanceof SourceError) throw error;
    throw new SourceError(controller.signal.aborted ? "Public source timed out after 30 seconds." : "Public source could not be reached.");
  } finally {
    clearTimeout(timer);
  }
}
var ev = (type, text, url, observedAt) => ({ type, text, url, observedAt });
var dateOnly = (date) => new Date(date).toISOString().slice(0, 10);
var samDate = (date) => {
  const d = dateOnly(date);
  return `${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(0, 4)}`;
};
var pagesLimit = (env) => Math.min(2, Math.max(1, Number.parseInt(env.INTEL_MAX_PAGES || "2", 10) || 2));
function mapOsm(element, now) {
  const t = element.tags || {};
  const sourceUrl = `https://www.openstreetmap.org/${element.type}/${element.id}`;
  const label = t.shop === "car" ? "dealership" : t.amenity === "car_rental" ? "rental" : /glass/i.test(`${t.name || ""} ${t["service:vehicle:glass"] || ""}`) ? "auto_glass" : /body|collision|paint/i.test(`${t.name || ""} ${t.craft || ""} ${t["service:vehicle:bodywork"] || ""}`) ? "collision" : "repair";
  const address = [t["addr:housenumber"], t["addr:street"]].filter(Boolean).join(" ");
  const website = t.website || t["contact:website"];
  const phone = t.phone || t["contact:phone"];
  const email = t.email || t["contact:email"];
  const lat = element.lat ?? element.center?.lat, lon = element.lon ?? element.center?.lon;
  const categoryText = Object.entries(t).filter(([k]) => ["shop", "craft", "amenity"].includes(k)).map(([k, v]) => `${k}=${v}`).join("; ");
  return {
    kind: "business",
    source: "osm",
    sourceId: `${element.type}/${element.id}`,
    name: t.name || t.brand || "",
    category: label,
    description: `Public OpenStreetMap directory listing (${categoryText}). Service demand has not been confirmed.`,
    sourceUrl,
    website,
    phone,
    email,
    address,
    city: t["addr:city"] || "",
    state: t["addr:state"] || "",
    lat,
    lon,
    evidence: [
      ev("category", categoryText, sourceUrl, now),
      ev("location", `Public map coordinates: ${lat}, ${lon}`, sourceUrl, now),
      ...website || phone || email ? [ev("contact", `Public business listing: ${[website, phone, email].filter(Boolean).join("; ")}`, sourceUrl, now)] : []
    ]
  };
}
async function collectOsm(env, now, fetcher) {
  const limit = pagesLimit(env) * 100;
  const query = `[out:json][timeout:25];(nwr(around:80467,29.4241,-98.4936)["shop"~"^(car|car_repair)$"];nwr(around:80467,29.4241,-98.4936)["craft"="car_repair"];nwr(around:80467,29.4241,-98.4936)["amenity"="car_rental"];);out center tags ${limit};out count;`;
  const body = await requestJson("https://overpass.private.coffee/api/interpreter", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ data: query }).toString()
  }, fetcher);
  if (!Array.isArray(body.elements)) throw new SourceError("OpenStreetMap response schema changed.");
  if (body.remark) throw new SourceError("OpenStreetMap query reported incomplete results; the next refresh will retry.");
  const total = Number(body.elements.find((e) => e.type === "count")?.tags?.total);
  const elements = body.elements.filter((e) => ["node", "way", "relation"].includes(e.type)).slice(0, limit);
  return {
    candidates: elements.map((e) => mapOsm(e, now)).filter((c) => c.name),
    fetched: elements.length,
    partial: !Number.isFinite(total) || total > limit,
    cursor: { limit, matched: Number.isFinite(total) ? total : null },
    message: total > limit ? `Directory is a bounded sample: ${limit} of ${total} map entries. Narrow the area for fuller coverage.` : "Public directory scan; listed services are not confirmed buying intent."
  };
}
function mapAward(row, now) {
  const sourceId = row.generated_internal_id;
  const sourceUrl = `https://www.usaspending.gov/award/${encodeURIComponent(sourceId)}`;
  const place = row["Primary Place of Performance"] || {};
  const naics = typeof row.NAICS === "object" ? row.NAICS?.code : row.NAICS;
  return {
    kind: "award",
    source: "usaspending",
    sourceId,
    name: row["Recipient Name"] || "",
    category: "fleet",
    description: row.Description || "",
    sourceUrl,
    city: place.city_name || "",
    state: place.state_code || "",
    postedAt: row["Start Date"],
    amount: row["Award Amount"],
    agency: row["Awarding Agency"],
    naics,
    evidence: [
      ev("award", `Historical award ${row["Award ID"] || sourceId}; recipient ${row["Recipient Name"] || "unspecified"}. Award amount is the prime award value, not CalFlow revenue.`, sourceUrl, now),
      ev("category", `NAICS ${naics || "unknown"}: ${row.NAICS?.description || "automotive repair"}`, sourceUrl, now),
      ev("location", `Place of performance: ${[place.city_name, place.state_code].filter(Boolean).join(", ")}. Recipient location may differ.`, sourceUrl, now)
    ]
  };
}
async function collectAwards(env, now, fetcher) {
  const candidates = [];
  let hasNext = false, fetched = 0, page = 1;
  const start = new Date(now);
  start.setUTCFullYear(start.getUTCFullYear() - 1);
  for (; page <= pagesLimit(env); page++) {
    const body = await requestJson("https://api.usaspending.gov/api/v2/search/spending_by_award/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filters: {
          award_type_codes: ["A", "B", "C", "D"],
          time_period: [{ start_date: dateOnly(start), end_date: dateOnly(now) }],
          place_of_performance_locations: [{ country: "USA", state: "TX" }],
          naics_codes: { require: ["8111"] }
        },
        fields: ["Award ID", "Recipient Name", "Award Amount", "Description", "Start Date", "End Date", "Awarding Agency", "Primary Place of Performance", "NAICS", "Recipient UEI"],
        page,
        limit: 100,
        sort: "Award Amount",
        order: "desc"
      })
    }, fetcher);
    if (!Array.isArray(body.results) || typeof body.page_metadata?.hasNext !== "boolean") throw new SourceError("USAspending response schema changed.");
    fetched += body.results.length;
    candidates.push(...body.results.filter((r) => r.generated_internal_id && r["Recipient Name"]).map((r) => mapAward(r, now)));
    hasNext = body.page_metadata.hasNext;
    if (!hasNext) break;
  }
  return {
    candidates,
    fetched,
    partial: hasNext,
    cursor: { nextPage: hasNext ? page : null, windowStart: dateOnly(start), windowEnd: dateOnly(now) },
    message: hasNext ? `Top ${fetched} awards sampled. More matches exist; this scan is not exhaustive.` : "Historical awards with transactions in the last year. No subcontracting availability is assumed."
  };
}
function mapSam(row, now) {
  const sourceUrl = `https://sam.gov/opp/${encodeURIComponent(row.noticeId)}/view`;
  const place = row.placeOfPerformance || {};
  const city = place.city?.name || "", state = place.state?.code || "";
  return {
    kind: "opportunity",
    source: "sam",
    sourceId: row.noticeId,
    name: row.title || "",
    category: "repair",
    description: `${row.type || "Federal notice"}; solicitation ${row.solicitationNumber || "not provided"}. Review the official notice for scope, eligibility and amendments.`,
    sourceUrl,
    city,
    state,
    postedAt: row.postedDate,
    deadline: row.responseDeadLine || row.responseDeadline,
    agency: row.fullParentPathName || row.department || "",
    naics: row.naicsCode,
    procurementStatus: /^no$/i.test(String(row.active)) ? "inactive" : String(row.active || "").toLowerCase() === "yes" ? "active" : "",
    evidence: [
      ev("procurement", `Public ${row.type || "procurement"} notice: ${row.title || ""}; active=${row.active || "unknown"}. A notice is not a qualified bid.`, sourceUrl, now),
      ev("category", `NAICS ${row.naicsCode || "unknown"}`, sourceUrl, now),
      ev("location", `Place of performance: ${[city, state].filter(Boolean).join(", ") || "Not stated"}`, sourceUrl, now)
    ]
  };
}
async function collectSam(env, now, fetcher) {
  if (!env.SAM_API_KEY) throw new SourceError("SAM.gov API key is not configured.");
  const candidates = [];
  let fetched = 0, total = 0;
  const start = new Date(now);
  start.setUTCDate(start.getUTCDate() - 30);
  for (let page = 0; page < pagesLimit(env); page++) {
    const url = new URL("https://api.sam.gov/opportunities/v2/search");
    Object.entries({ api_key: env.SAM_API_KEY, postedFrom: samDate(start), postedTo: samDate(now), state: "TX", ncode: "811111", limit: "100", offset: String(page * 100) }).forEach(([k, v]) => url.searchParams.set(k, v));
    const body = await requestJson(url.toString(), { method: "GET" }, fetcher);
    if (!Array.isArray(body.opportunitiesData) || !Number.isFinite(Number(body.totalRecords))) throw new SourceError("SAM.gov response schema changed.");
    total = Number(body.totalRecords);
    fetched += body.opportunitiesData.length;
    candidates.push(...body.opportunitiesData.filter((r) => r.noticeId && r.title).map((r) => mapSam(r, now)));
    if (fetched >= total || !body.opportunitiesData.length) break;
  }
  return {
    candidates,
    fetched,
    partial: fetched < total,
    cursor: { nextOffset: fetched < total ? fetched : null, total },
    message: "Texas NAICS 811111 notices posted in the last 30 days; broader automotive codes require additional source coverage."
  };
}
async function collectSource(id, env, now, fetcher = fetch) {
  if (id === "osm") return collectOsm(env, now, fetcher);
  if (id === "usaspending") return collectAwards(env, now, fetcher);
  if (id === "sam") return collectSam(env, now, fetcher);
  if (id === "san-antonio") {
    const html = await requestJson("https://webapp1.sanantonio.gov/BidContractOpps/Default.aspx", { method: "GET" }, fetcher, 1e6, true);
    return parseSanAntonio(html, now);
  }
  throw new SourceError("This source requires manual review and evidence import.");
}
var htmlText = (s) => String(s).replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
function parseSanAntonio(html, now) {
  const table = html.match(/<table\b[^>]*id="ContentPlaceHolder1_gvBidContractOpps"[^>]*>([\s\S]*?)<\/table>/i)?.[1];
  if (!table) throw new SourceError("San Antonio bid-table format changed; manual review is needed.");
  const candidates = [];
  let fetched = 0;
  for (const row of table.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
    const cells = [...row[1].matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/gi)].map((m) => m[1]);
    const link = cells[0]?.match(/<a\b[^>]*href="Content\.aspx\?id=(\d+)(?:&amp;|&)page=Default"[^>]*>([\s\S]*?)<\/a>/i);
    if (!link || cells.length < 6) continue;
    fetched++;
    const title = htmlText(link[2]);
    if (!/\b(?:automotive|vehicle|fleet|windshield|collision|adas|car repair|truck|bus|buses|alignment|calibration)\b/i.test(title)) continue;
    const sourceUrl = `https://webapp1.sanantonio.gov/BidContractOpps/Content.aspx?id=${link[1]}&page=Default`;
    const deadlineText = htmlText(cells[5]);
    const dates = [...deadlineText.matchAll(/\b(\d{2})\/(\d{2})\/(\d{4})\b/g)];
    const deadline = dates.at(-1);
    candidates.push({
      kind: "opportunity",
      source: "san-antonio",
      sourceId: link[1],
      name: title,
      category: "fleet",
      sourceUrl,
      city: "San Antonio",
      state: "TX",
      agency: `City of San Antonio \u2014 ${htmlText(cells[2])}`,
      postedAt: htmlText(cells[3]),
      deadline: deadline ? `${deadline[3]}-${deadline[1]}-${deadline[2]}` : null,
      procurementStatus: /cancel(?:led|ed)/i.test(title) ? "cancelled" : "active",
      description: `${htmlText(cells[1])}. Deadline as listed: ${deadlineText}. Verify closing time, scope and amendments on the official detail page.`,
      evidence: [ev("procurement", title, sourceUrl, now), ev("location", "City of San Antonio procurement; exact job location requires scope review.", sourceUrl, now), ev("procurement", `Public deadline cell: ${deadlineText}`, sourceUrl, now)]
    });
  }
  if (!fetched && !/no (?:records|data)|no bids/i.test(html)) throw new SourceError("San Antonio bid rows could not be parsed.");
  return {
    candidates,
    fetched,
    partial: true,
    cursor: { page: 1, pagination: "manual" },
    message: "Only the first public bid-table page is scanned. Other pages and attachments require manual review; automotive title matches may be vehicle purchases rather than service bids."
  };
}

// intel/ingest.js
var chunked = (items, size) => Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, (i + 1) * size));
var aliasKey = (c) => JSON.stringify([c.source, c.sourceId]);
var RECORD_FIELDS = {
  id: "id",
  dedupe_key: "dedupeKey",
  kind: "kind",
  source: "source",
  source_id: "sourceId",
  name: "name",
  category: "category",
  source_url: "sourceUrl",
  website: "website",
  phone: "phone",
  email: "email",
  address: "address",
  city: "city",
  state: "state",
  lat: "lat",
  lon: "lon",
  description: "description",
  posted_at: "postedAt",
  deadline: "deadline",
  amount: "amount",
  agency: "agency",
  naics: "naics",
  procurement_status: "procurementStatus",
  score: "score",
  score_reasons_json: "scoreReasons",
  confidence: "confidence",
  demand_status: "demandStatus",
  created_at: "createdAt",
  updated_at: "updatedAt",
  last_seen_at: "lastSeenAt"
};
var columns = Object.keys(RECORD_FIELDS);
var values = Object.values(RECORD_FIELDS).map((p) => `json_extract(value,'$.${p}')`).join(",");
var UPSERT_RECORDS = `INSERT INTO intel_records (${columns.join(",")}) SELECT ${values} FROM json_each(?) WHERE true
  ON CONFLICT(dedupe_key) DO UPDATE SET ${columns.filter((k) => !["id", "dedupe_key", "created_at"].includes(k)).map((k) => `${k}=excluded.${k}`).join(",")}`;
var UPSERT_ALIASES = `INSERT INTO intel_aliases(source,source_id,record_id)
  SELECT json_extract(value,'$.source'),json_extract(value,'$.sourceId'),json_extract(value,'$.recordId') FROM json_each(?) WHERE true
  ON CONFLICT(source,source_id) DO UPDATE SET record_id=excluded.record_id`;
var UPSERT_EVIDENCE = `INSERT INTO intel_evidence(id,record_id,source,source_id,type,text,url,observed_at)
  SELECT json_extract(value,'$.id'),json_extract(value,'$.recordId'),json_extract(value,'$.source'),json_extract(value,'$.sourceId'),
    json_extract(value,'$.type'),json_extract(value,'$.text'),json_extract(value,'$.url'),json_extract(value,'$.observedAt') FROM json_each(?) WHERE true
  ON CONFLICT(id) DO UPDATE SET observed_at=excluded.observed_at`;
async function ingestCandidates(env, candidates, now = (/* @__PURE__ */ new Date()).toISOString()) {
  const result = { fetched: candidates.length, inserted: 0, updated: 0, rejected: 0, errors: [] };
  const normalized2 = [];
  for (const raw of candidates.slice(0, 200)) {
    try {
      normalized2.push(await normalizeCandidate(raw, now));
    } catch (error) {
      result.rejected++;
      if (result.errors.length < 5) result.errors.push(String(error.message).slice(0, 200));
    }
  }
  if (candidates.length > 200) {
    result.rejected += candidates.length - 200;
    result.errors.push("Ingestion is limited to 200 records per source refresh.");
  }
  for (const group of chunked(normalized2, 100)) {
    const ids = JSON.stringify(group.map((c) => ({ source: c.source, sourceId: c.sourceId, dedupeKey: c.dedupeKey })));
    const [matching, aliases] = await env.DB.batch([
      env.DB.prepare(`SELECT id,dedupe_key FROM intel_records WHERE dedupe_key IN (SELECT json_extract(value,'$.dedupeKey') FROM json_each(?))`).bind(ids),
      env.DB.prepare(`SELECT a.source,a.source_id,r.id,r.dedupe_key FROM intel_aliases a JOIN intel_records r ON r.id=a.record_id
        JOIN json_each(?) j ON a.source=json_extract(j.value,'$.source') AND a.source_id=json_extract(j.value,'$.sourceId')`).bind(ids)
    ]);
    const byKey = new Map((matching.results || []).map((r) => [r.dedupe_key, r]));
    const byAlias = new Map((aliases.results || []).map((r) => [JSON.stringify([r.source, r.source_id]), r]));
    const records = /* @__PURE__ */ new Map(), links = /* @__PURE__ */ new Map(), evidence = /* @__PURE__ */ new Map();
    for (const c of group) {
      const prior = byAlias.get(aliasKey(c)) || byKey.get(c.dedupeKey);
      if (prior) {
        c.id = prior.id;
        c.dedupeKey = prior.dedupe_key;
        result.updated++;
      } else {
        result.inserted++;
      }
      const known = { id: c.id, dedupe_key: c.dedupeKey };
      byKey.set(c.dedupeKey, known);
      byAlias.set(aliasKey(c), known);
      records.set(c.id, { ...c, createdAt: now, updatedAt: now, lastSeenAt: now });
      links.set(aliasKey(c), { source: c.source, sourceId: c.sourceId, recordId: c.id });
      for (const e of c.evidence) {
        const id = await digest(JSON.stringify([c.id, c.source, c.sourceId, e.type, e.text, e.url]));
        evidence.set(id, { ...e, id, source: c.source, sourceId: c.sourceId, recordId: c.id });
      }
    }
    await env.DB.batch([
      env.DB.prepare(UPSERT_RECORDS).bind(JSON.stringify([...records.values()])),
      env.DB.prepare(UPSERT_ALIASES).bind(JSON.stringify([...links.values()])),
      env.DB.prepare(UPSERT_EVIDENCE).bind(JSON.stringify([...evidence.values()]))
    ]);
  }
  return result;
}
async function getSourceCatalog(env) {
  const rows = await env.DB.prepare("SELECT * FROM intel_sources").all();
  const saved = new Map((rows.results || []).map((r) => [r.id, r]));
  return sourceConfiguration(env).map((source) => {
    const previous = saved.get(source.id);
    return {
      ...previous,
      ...source,
      status: source.status === "ready" && previous ? previous.status : source.status,
      last_partial: Boolean(previous?.last_partial),
      last_count: previous?.last_count || 0
    };
  });
}
async function acquireIntelLock(env, owner, now = (/* @__PURE__ */ new Date()).toISOString()) {
  const expires = new Date(new Date(now).getTime() + 10 * 6e4).toISOString();
  const claim = await env.DB.prepare(`INSERT INTO intel_locks(key,owner,expires_at) VALUES('refresh',?,?)
    ON CONFLICT(key) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at WHERE intel_locks.expires_at <= ?`).bind(owner, expires, now).run();
  return Number(claim.meta?.changes || 0) === 1;
}
async function releaseIntelLock(env, owner) {
  await env.DB.prepare("DELETE FROM intel_locks WHERE key='refresh' AND owner=?").bind(owner).run();
}
async function saveSource(env, source, now, status, counts = {}, error = null, cursor = null) {
  await env.DB.prepare(`INSERT INTO intel_sources(id,name,url,mode,status,last_attempt_at,last_success_at,last_error,last_count,last_partial,cursor_json)
    VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,mode=excluded.mode,status=excluded.status,
    last_attempt_at=excluded.last_attempt_at,last_success_at=COALESCE(excluded.last_success_at,intel_sources.last_success_at),
    last_error=excluded.last_error,last_count=excluded.last_count,last_partial=excluded.last_partial,cursor_json=excluded.cursor_json`).bind(
    source.id,
    source.name,
    source.url,
    source.mode,
    status,
    now,
    ["ok", "partial"].includes(status) ? now : null,
    error,
    counts.inserted + counts.updated || 0,
    status === "partial" ? 1 : 0,
    cursor ? JSON.stringify(cursor) : null
  ).run();
}
async function refreshIntel(env, { source, trigger = "manual" } = {}, fetcher = fetch) {
  const now = (/* @__PURE__ */ new Date()).toISOString(), runId = crypto.randomUUID();
  const config = sourceConfiguration(env);
  if (source && !config.some((s) => s.id === source)) throw new Error("Unknown intelligence source");
  if (!await acquireIntelLock(env, runId, now)) return { ok: false, status: "busy", reason: "A refresh or import is already running.", results: [] };
  const totals = { fetched: 0, inserted: 0, updated: 0, rejected: 0 }, results = [];
  let runStarted = false;
  try {
    await env.DB.prepare("UPDATE intel_runs SET status='interrupted',finished_at=?,error='Previous refresh did not finish before its lease expired.' WHERE status='running' AND started_at<?").bind(now, new Date(new Date(now).getTime() - 10 * 6e4).toISOString()).run();
    await env.DB.prepare("INSERT INTO intel_runs(id,trigger,source,status,started_at) VALUES(?,?,?,'running',?)").bind(runId, trigger, source || null, now).run();
    runStarted = true;
    const last = await env.DB.prepare("SELECT id,last_attempt_at FROM intel_sources").all();
    const attempts = new Map((last.results || []).map((s) => [s.id, s.last_attempt_at]));
    for (const s of config.filter((s2) => !source || s2.id === source)) {
      if (s.status !== "ready") {
        results.push({ source: s.id, status: s.status, message: s.note, fetched: 0, inserted: 0, updated: 0, rejected: 0 });
        continue;
      }
      if (attempts.get(s.id) && new Date(now) - new Date(attempts.get(s.id)) < 15 * 6e4) {
        results.push({ source: s.id, status: "cooldown", message: "Wait at least 15 minutes between source scans.", fetched: 0, inserted: 0, updated: 0, rejected: 0 });
        continue;
      }
      await saveSource(env, s, now, "running");
      try {
        const collected = await collectSource(s.id, env, now, fetcher);
        const counts = await ingestCandidates(env, collected.candidates, now);
        counts.fetched = collected.fetched;
        const partial = Boolean(collected.partial || counts.rejected);
        const status2 = partial ? "partial" : "ok";
        const item = { source: s.id, status: status2, ...counts, partial, message: collected.message, cursor: collected.cursor };
        await saveSource(env, s, now, status2, counts, null, collected.cursor);
        for (const key of Object.keys(totals)) totals[key] += counts[key];
        results.push(item);
      } catch (error) {
        const message = error.name === "SourceError" ? error.message : "Source records could not be stored. Check the database migration and local logs.";
        await saveSource(env, s, now, "error", {}, message);
        results.push({ source: s.id, status: "error", message, fetched: 0, inserted: 0, updated: 0, rejected: 0 });
      }
    }
    const attempted = results.filter((r) => ["ok", "partial", "error"].includes(r.status));
    const status = !attempted.length ? "skipped" : attempted.every((r) => r.status === "error") ? "failed" : attempted.some((r) => ["error", "partial"].includes(r.status)) ? "partial" : "success";
    await env.DB.prepare("UPDATE intel_runs SET status=?,finished_at=?,fetched=?,inserted=?,updated=?,rejected=?,details_json=? WHERE id=?").bind(status, (/* @__PURE__ */ new Date()).toISOString(), totals.fetched, totals.inserted, totals.updated, totals.rejected, JSON.stringify(results), runId).run();
    await env.DB.prepare("DELETE FROM intel_runs WHERE started_at < ? AND status != 'running'").bind(new Date(new Date(now).getTime() - 90 * 864e5).toISOString()).run();
    return { ok: status !== "failed", runId, status, ...totals, results };
  } catch (error) {
    if (runStarted) await env.DB.prepare("UPDATE intel_runs SET status='failed',finished_at=?,error='Refresh failed; check database migration and local logs.' WHERE id=?").bind((/* @__PURE__ */ new Date()).toISOString(), runId).run();
    throw error;
  } finally {
    await releaseIntelLock(env, runId);
  }
}

// intel/api.js
var STATUSES = ["new", "reviewing", "qualified", "dismissed", "won", "lost"];
var KINDS = ["business", "opportunity", "award"];
function response(request, env, body, status = 200) {
  const origin = request.headers.get("Origin");
  const headers = { "Content-Type": "application/json", "Cache-Control": "no-store", Vary: "Origin", "X-Content-Type-Options": "nosniff" };
  if (origin === env.ALLOWED_ORIGIN || origin === new URL(request.url).origin) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Credentials"] = "true";
    headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS";
    headers["Access-Control-Allow-Headers"] = "Content-Type";
  }
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
}
async function readBody(request) {
  if (!/^application\/json(?:;|$)/i.test(request.headers.get("Content-Type") || "")) throw Object.assign(new Error("Use application/json"), { status: 415 });
  if (Number(request.headers.get("Content-Length") || 0) > 256e3) throw Object.assign(new Error("Import is limited to 256 KB"), { status: 413 });
  const reader = request.body?.getReader();
  if (!reader) throw Object.assign(new Error("JSON body required"), { status: 400 });
  let size = 0;
  const chunks = [];
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 256e3) {
      await reader.cancel();
      throw Object.assign(new Error("Import is limited to 256 KB"), { status: 413 });
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const c of chunks) {
    bytes.set(c, offset);
    offset += c.length;
  }
  try {
    const body = JSON.parse(new TextDecoder().decode(bytes));
    if (!body || typeof body !== "object" || Array.isArray(body)) throw Error();
    return body;
  } catch {
    throw Object.assign(new Error("Invalid JSON object"), { status: 400 });
  }
}
function presentRecord(row, evidence = []) {
  const scoring = scoreCandidate({ ...row, postedAt: row.posted_at, sourceUrl: row.source_url, procurementStatus: row.procurement_status, evidence: evidence.length ? evidence : [{ url: row.source_url }] });
  return {
    ...row,
    score: scoring.score,
    score_reasons: scoring.scoreReasons,
    score_version: scoring.scoreVersion,
    confidence: scoring.confidence,
    demand_status: scoring.demandStatus,
    distance_miles: scoring.distanceMiles
  };
}
var prioritySQL = "CASE WHEN kind='opportunity' AND ((deadline IS NOT NULL AND deadline < ?) OR procurement_status IN ('closed','inactive','archived','cancelled','canceled')) THEN 0 ELSE score END";
async function handleIntel(request, env) {
  const reply = (b, s) => response(request, env, b, s);
  if (request.method === "OPTIONS") return reply(null, 204);
  const user = await authorizeStaff(request, env);
  if (!user) return reply({ ok: false, error: "Staff sign-in required. Cloudflare Access team domain, audience and authorized staff must be configured." }, 401);
  if (!env.DB) return reply({ ok: false, error: "D1 binding is not configured" }, 503);
  const origin = request.headers.get("Origin");
  if (!["GET", "HEAD"].includes(request.method) && origin && origin !== env.ALLOWED_ORIGIN && origin !== new URL(request.url).origin)
    return reply({ ok: false, error: "Origin not allowed" }, 403);
  const url = new URL(request.url), path = url.pathname;
  try {
    if (path === "/intel/summary" && request.method === "GET") {
      const now = (/* @__PURE__ */ new Date()).toISOString();
      const rows = await env.DB.prepare(`SELECT kind, COUNT(*) n, SUM(CASE WHEN (${prioritySQL})>=60 THEN 1 ELSE 0 END) high FROM intel_records GROUP BY kind`).bind(now).all();
      const counts = { total: 0, business: 0, opportunity: 0, award: 0, highPriority: 0 };
      for (const r of rows.results) {
        counts[r.kind] = r.n;
        counts.total += r.n;
        counts.highPriority += Number(r.high || 0);
      }
      const [sources, runs] = await Promise.all([getSourceCatalog(env), env.DB.prepare("SELECT * FROM intel_runs ORDER BY started_at DESC LIMIT 20").all()]);
      return reply({ ok: true, user, counts, sources, runs: runs.results, scope: "San Antonio 50-mile businesses; Texas federal opportunities and historical awards" });
    }
    if (path === "/intel/records" && request.method === "GET") {
      const q = (url.searchParams.get("q") || "").trim().slice(0, 200), kind = url.searchParams.get("kind"), status = url.searchParams.get("status");
      if (kind && !KINDS.includes(kind) || status && !STATUSES.includes(status)) return reply({ ok: false, error: "Invalid filter" }, 400);
      const page = Math.max(1, Math.min(1e4, parseInt(url.searchParams.get("page"), 10) || 1)), pageSize = 50;
      const minScore = Math.max(0, Math.min(100, Number(url.searchParams.get("minScore")) || 0));
      const args = [(/* @__PURE__ */ new Date()).toISOString(), minScore];
      let where = ` WHERE (${prioritySQL}) >= ?`;
      if (kind) {
        where += " AND kind=?";
        args.push(kind);
      }
      if (status) {
        where += " AND status=?";
        args.push(status);
      }
      if (q) {
        where += " AND (name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' OR city LIKE ? ESCAPE '\\' OR agency LIKE ? ESCAPE '\\')";
        const pattern = `%${q.replace(/[\\%_]/g, "\\$&")}%`;
        args.push(pattern, pattern, pattern, pattern);
      }
      const count = await env.DB.prepare(`SELECT COUNT(*) n FROM intel_records${where}`).bind(...args).first();
      const rows = await env.DB.prepare(`SELECT * FROM intel_records${where} ORDER BY (${prioritySQL}) DESC, last_seen_at DESC, id LIMIT ? OFFSET ?`).bind(...args, (/* @__PURE__ */ new Date()).toISOString(), pageSize, (page - 1) * pageSize).all();
      return reply({ ok: true, records: rows.results.map((r) => presentRecord(r)), total: count.n, page, pageSize });
    }
    const match = path.match(/^\/intel\/records\/(intel_[a-f0-9]{32})$/);
    if (match) {
      const row = await env.DB.prepare("SELECT * FROM intel_records WHERE id=?").bind(match[1]).first();
      if (!row) return reply({ ok: false, error: "Record not found" }, 404);
      if (request.method === "GET") {
        const evidence = await env.DB.prepare("SELECT * FROM intel_evidence WHERE record_id=? ORDER BY observed_at DESC LIMIT 100").bind(row.id).all();
        return reply({ ok: true, record: presentRecord(row, evidence.results), evidence: evidence.results });
      }
      if (request.method === "PATCH") {
        const body = await readBody(request);
        if (body.status !== void 0 && !STATUSES.includes(body.status)) return reply({ ok: false, error: "Invalid review status" }, 400);
        if (body.notes !== void 0 && (typeof body.notes !== "string" || body.notes.length > 5e3)) return reply({ ok: false, error: "Notes must be text, maximum 5,000 characters" }, 400);
        let followUp = row.follow_up_at;
        if (body.followUpAt !== void 0) {
          if (body.followUpAt === "" || body.followUpAt === null) followUp = null;
          else if (typeof body.followUpAt !== "string" || !Number.isFinite(Date.parse(body.followUpAt))) return reply({ ok: false, error: "Invalid follow-up date" }, 400);
          else followUp = new Date(body.followUpAt).toISOString();
        }
        await env.DB.prepare("UPDATE intel_records SET status=?,notes=?,follow_up_at=?,updated_at=? WHERE id=?").bind(body.status ?? row.status, body.notes ?? row.notes, followUp, (/* @__PURE__ */ new Date()).toISOString(), row.id).run();
        return reply({ ok: true });
      }
    }
    if (path === "/intel/refresh" && request.method === "POST") {
      const body = await readBody(request);
      const sources = await getSourceCatalog(env);
      if (body.source && !sources.some((s) => s.id === body.source)) return reply({ ok: false, error: "Unknown source" }, 400);
      const result = await refreshIntel(env, { source: body.source, trigger: "manual" });
      return reply(result, result.status === "busy" ? 409 : 200);
    }
    if (path === "/intel/import" && request.method === "POST") {
      const body = await readBody(request);
      if (!Array.isArray(body.records) || !body.records.length || body.records.length > 100) return reply({ ok: false, error: "Provide 1\u2013100 public records" }, 400);
      const records = body.records.map((r) => ({ ...r, source: `manual:${String(r.source || "public").replace(/^manual:/, "").slice(0, 30)}` }));
      try {
        await Promise.all(records.map((r) => normalizeCandidate(r)));
      } catch (e) {
        return reply({ ok: false, error: e.message }, 400);
      }
      const owner = crypto.randomUUID();
      if (!await acquireIntelLock(env, owner)) return reply({ ok: false, error: "A refresh or import is already running." }, 409);
      try {
        const result = await ingestCandidates(env, records, (/* @__PURE__ */ new Date()).toISOString());
        return reply({ ok: true, ...result });
      } finally {
        await releaseIntelLock(env, owner);
      }
    }
    return reply({ ok: false, error: "Not found" }, 404);
  } catch (e) {
    if (e.status) return reply({ ok: false, error: e.message }, e.status);
    console.error("Intel request failed", e.message);
    return reply({ ok: false, error: "Intel storage or source request failed. Check migrations and source status." }, 503);
  }
}

// worker.js
var esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
var json = (obj, status = 200, origin = "*") => new Response(status === 204 ? null : JSON.stringify(obj), {
  status,
  headers: {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Credentials": "true"
  }
});
function makeJobId() {
  const d = /* @__PURE__ */ new Date();
  const ymd = `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(d.getUTCDate()).padStart(2, "0")}`;
  const bytes = new Uint8Array(3);
  crypto.getRandomValues(bytes);
  const rand = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return `CF-${ymd}-${rand}`;
}
function staffUser(request, env) {
  const email = (request.headers.get("Cf-Access-Authenticated-User-Email") || "").trim().toLowerCase();
  const admins = String(env.ADMIN_EMAILS || "").toLowerCase().split(",").map((v) => v.trim()).filter(Boolean);
  return email && admins.includes(email) ? { email, role: "admin" } : null;
}
async function sha256Hex(value) {
  const bytes = value instanceof ArrayBuffer ? value : new TextEncoder().encode(String(value));
  const digest2 = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest2), (b) => b.toString(16).padStart(2, "0")).join("");
}
async function recordEvent(env, jobId, type, actor, detail = {}) {
  const createdAt = (/* @__PURE__ */ new Date()).toISOString(), detailJson = JSON.stringify(detail);
  const previous = await env.DB.prepare("SELECT checksum FROM job_events WHERE job_id=? ORDER BY created_at DESC LIMIT 1").bind(jobId).first();
  const previousChecksum = previous?.checksum || "GENESIS";
  const checksum = await sha256Hex(JSON.stringify({ jobId, type, actor: actor || "system", detail: detailJson, createdAt, previousChecksum }));
  return env.DB.prepare("INSERT INTO job_events (id, job_id, event_type, actor_email, detail_json, previous_checksum, checksum, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(crypto.randomUUID(), jobId, type, actor || "system", detailJson, previousChecksum, checksum, createdAt).run();
}
async function fileToAttachment(file) {
  const buf = await file.arrayBuffer();
  let binary = "";
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return {
    filename: file.name || "estimate",
    content: btoa(binary)
  };
}
async function sendEmail(env, { to, subject, html, attachments }) {
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: env.FROM_EMAIL,
      to: Array.isArray(to) ? to : [to],
      subject,
      html,
      attachments: attachments && attachments.length ? attachments : void 0
    })
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(`Resend ${res.status}: ${err}`);
  }
  return res.json();
}
function cleanFileName(name) {
  return String(name || "upload").replace(/[^a-zA-Z0-9._-]+/g, "-").slice(0, 120);
}
async function requireJob(env, jobId) {
  return env.DB.prepare("SELECT * FROM jobs WHERE job_id=?").bind(jobId).first();
}
async function saveDraft(env, jobId, data, user) {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  await env.DB.prepare(`INSERT INTO job_drafts (job_id,data_json,revision,updated_by,updated_at)
    VALUES (?,?,1,?,?) ON CONFLICT(job_id) DO UPDATE SET data_json=excluded.data_json,
    revision=job_drafts.revision+1,updated_by=excluded.updated_by,updated_at=excluded.updated_at`).bind(jobId, JSON.stringify(data || {}), user.email, now).run();
  await env.DB.prepare("UPDATE jobs SET updated_at=? WHERE job_id=?").bind(now, jobId).run();
  return now;
}
var worker_default = {
  async fetch(request, env) {
    const origin = env.ALLOWED_ORIGIN || "*";
    const url = new URL(request.url);
    if (url.pathname === "/intel" || url.pathname.startsWith("/intel/")) return handleIntel(request, env);
    if (request.method === "OPTIONS") {
      return json({}, 204, origin);
    }
    if (request.method === "POST" && url.pathname === "/request") {
      try {
        const form = await request.formData();
        const submittedPin = String(form.get("pin") ?? "").trim();
        const configuredPin = String(env.ACCESS_PIN ?? "").trim();
        if (!configuredPin || submittedPin !== configuredPin) {
          return json({ ok: false, error: "Invalid access PIN" }, 403, origin);
        }
        const jobId = makeJobId();
        const rows = [];
        const attachments = [];
        const fields = {};
        const fileMetadata = [];
        for (const [key, value] of form.entries()) {
          if (key === "pin") continue;
          if (value instanceof File && value.size > 0) {
            attachments.push(await fileToAttachment(value));
            fileMetadata.push({ field: key, name: value.name, type: value.type, size: value.size, sha256: await sha256Hex(await value.arrayBuffer()) });
            rows.push([key, `\u{1F4CE} ${value.name} (${Math.round(value.size / 1024)} KB, attached)`]);
          } else {
            fields[key] = String(value);
            rows.push([key, String(value)]);
          }
        }
        const now = (/* @__PURE__ */ new Date()).toISOString();
        await env.DB.prepare(`INSERT INTO jobs
          (job_id,status,priority,shop_name,shop_email,requester,phone,ro_number,vehicle_year,vehicle_make,vehicle_model,vin,service_location,requested_for,assigned_to,payload_json,file_metadata_json,request_checksum,created_at,updated_at)
          VALUES (?,'new','normal',?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,?,?,?)`).bind(jobId, fields.shop || "", fields.email || "", fields.requester || "", fields.phone || "", fields.ro || "", fields.year || "", fields.make || "", fields.model || "", fields.vin || "", fields.location || fields.vloc || "", fields.date || "", JSON.stringify(fields), JSON.stringify(fileMetadata), await sha256Hex(JSON.stringify({ jobId, fields, fileMetadata })), now, now).run();
        await recordEvent(env, jobId, "created", fields.email || "shop", { roNumber: fields.ro || "", files: fileMetadata.length });
        const tableRows = rows.map(
          ([k, v]) => `<tr><td style="padding:6px 12px;border-bottom:1px solid #1f1f1f;color:#00e05a;font-weight:600;vertical-align:top">${esc(k)}</td><td style="padding:6px 12px;border-bottom:1px solid #1f1f1f;color:#eaeaea">${esc(v)}</td></tr>`
        ).join("");
        const html = `
          <div style="font-family:Arial,sans-serif;background:#0a0a0a;padding:24px;color:#eaeaea">
            <h2 style="color:#00e05a;margin:0 0 4px">New CalFlow 360 job request</h2>
            <p style="margin:0 0 16px;color:#9a9a9a">Job ID: <strong style="color:#fff">${jobId}</strong></p>
            <table style="border-collapse:collapse;width:100%;background:#111;border-radius:8px;overflow:hidden">${tableRows}</table>
            <p style="margin-top:16px;color:#666;font-size:12px">Estimate attached where provided. This email is your work order.</p>
          </div>`;
        try {
          await sendEmail(env, { to: env.TO_EMAIL, subject: `New job ${jobId} \u2014 RO ${fields.ro || "N/A"}`, html, attachments });
          await recordEvent(env, jobId, "notification_sent", "system", { recipient: env.TO_EMAIL });
        } catch (emailError) {
          await recordEvent(env, jobId, "notification_failed", "system", { error: emailError.message });
          console.error("Job saved but notification failed", jobId, emailError);
        }
        return json({ ok: true, jobId }, 200, origin);
      } catch (e) {
        return json({ ok: false, error: e.message }, 500, origin);
      }
    }
    if (url.pathname.startsWith("/dashboard/")) {
      const user = staffUser(request, env);
      if (!user) return json({ ok: false, error: "Staff sign-in required" }, 401, origin);
      if (request.method === "GET" && url.pathname === "/dashboard/me") return json({ ok: true, user }, 200, origin);
      if (request.method === "GET" && url.pathname === "/dashboard/metrics") {
        const result = await env.DB.prepare("SELECT status, COUNT(*) count FROM jobs GROUP BY status").all();
        return json({ ok: true, counts: result.results }, 200, origin);
      }
      if (request.method === "GET" && url.pathname === "/dashboard/jobs") {
        const q = (url.searchParams.get("q") || "").trim(), status = (url.searchParams.get("status") || "").trim();
        let sql = "SELECT job_id,status,priority,shop_name,shop_email,requester,phone,ro_number,vehicle_year,vehicle_make,vehicle_model,vin,service_location,requested_for,assigned_to,created_at,updated_at FROM jobs WHERE 1=1";
        const args = [];
        if (status) {
          sql += " AND status=?";
          args.push(status);
        }
        if (q) {
          sql += " AND (job_id LIKE ? OR ro_number LIKE ? OR shop_name LIKE ? OR vin LIKE ? OR assigned_to LIKE ?)";
          for (let i = 0; i < 5; i++) args.push(`%${q}%`);
        }
        sql += " ORDER BY created_at DESC LIMIT 250";
        const result = await env.DB.prepare(sql).bind(...args).all();
        return json({ ok: true, jobs: result.results }, 200, origin);
      }
      const match = url.pathname.match(/^\/dashboard\/jobs\/([^/]+)$/);
      if (match && request.method === "GET") {
        const jobId = decodeURIComponent(match[1]);
        const job = await env.DB.prepare("SELECT * FROM jobs WHERE job_id=?").bind(jobId).first();
        if (!job) return json({ ok: false, error: "Job not found" }, 404, origin);
        const [events, draft, files, invoice] = await Promise.all([
          env.DB.prepare("SELECT * FROM job_events WHERE job_id=? ORDER BY created_at DESC").bind(jobId).all(),
          env.DB.prepare("SELECT * FROM job_drafts WHERE job_id=?").bind(jobId).first(),
          env.DB.prepare("SELECT id,job_id,slot,filename,mime_type,size_bytes,uploaded_by,created_at FROM job_files WHERE job_id=? ORDER BY created_at DESC").bind(jobId).all(),
          env.DB.prepare("SELECT * FROM job_invoices WHERE job_id=?").bind(jobId).first()
        ]);
        return json({ ok: true, job: { ...job, payload: JSON.parse(job.payload_json || "{}") }, draft: draft ? { ...draft, data: JSON.parse(draft.data_json || "{}") } : null, files: files.results, invoice, events: events.results }, 200, origin);
      }
      if (match && request.method === "PATCH") {
        const jobId = decodeURIComponent(match[1]), body = await request.json();
        const before = await env.DB.prepare("SELECT status,assigned_to,priority FROM jobs WHERE job_id=?").bind(jobId).first();
        if (!before) return json({ ok: false, error: "Job not found" }, 404, origin);
        const allowed = ["new", "scheduled", "in_progress", "awaiting_review", "completed", "cancelled"];
        const status = body.status || before.status;
        if (!allowed.includes(status)) return json({ ok: false, error: "Invalid status" }, 400, origin);
        const assigned = body.assignedTo !== void 0 ? String(body.assignedTo) : before.assigned_to;
        const priority = body.priority || before.priority;
        await env.DB.prepare("UPDATE jobs SET status=?,assigned_to=?,priority=?,updated_at=? WHERE job_id=?").bind(status, assigned, priority, (/* @__PURE__ */ new Date()).toISOString(), jobId).run();
        await recordEvent(env, jobId, "job_updated", user.email, { before, after: { status, assigned_to: assigned, priority } });
        return json({ ok: true }, 200, origin);
      }
      const draftMatch = url.pathname.match(/^\/dashboard\/jobs\/([^/]+)\/draft$/);
      if (draftMatch && request.method === "PUT") {
        const jobId = decodeURIComponent(draftMatch[1]);
        if (!await requireJob(env, jobId)) return json({ ok: false, error: "Job not found" }, 404, origin);
        const body = await request.json();
        const updatedAt = await saveDraft(env, jobId, body.data || body, user);
        return json({ ok: true, updatedAt }, 200, origin);
      }
      const filesMatch = url.pathname.match(/^\/dashboard\/jobs\/([^/]+)\/files$/);
      if (filesMatch && request.method === "POST") {
        const jobId = decodeURIComponent(filesMatch[1]);
        if (!await requireJob(env, jobId)) return json({ ok: false, error: "Job not found" }, 404, origin);
        const form = await request.formData(), file = form.get("file"), packetFile = form.get("packetFile"), slot = String(form.get("slot") || "additional").slice(0, 60);
        if (!(file instanceof File) || !file.size) return json({ ok: false, error: "Choose a file" }, 400, origin);
        if (file.size > 25 * 1024 * 1024) return json({ ok: false, error: "Files must be 25 MB or smaller" }, 413, origin);
        if (!String(file.type).startsWith("image/") && file.type !== "application/pdf") return json({ ok: false, error: "Only images and PDFs are supported" }, 415, origin);
        if (String(file.type).startsWith("image/") && (!(packetFile instanceof File) || packetFile.type !== "image/jpeg" || packetFile.size > 5 * 1024 * 1024)) return json({ ok: false, error: "A compressed JPEG packet image is required for each uploaded photo." }, 400, origin);
        const id = crypto.randomUUID(), objectKey = `${jobId}/${id}-${cleanFileName(file.name)}`, bytes = await file.arrayBuffer();
        await env.FILES.put(objectKey, bytes, { httpMetadata: { contentType: file.type || "application/octet-stream" }, customMetadata: { jobId, slot, uploadedBy: user.email } });
        if (packetFile instanceof File) await env.FILES.put(jobId + "/" + id + "-packet.jpg", await packetFile.arrayBuffer(), { httpMetadata: { contentType: "image/jpeg" }, customMetadata: { jobId, slot, uploadedBy: user.email, packetImage: "true" } });
        const now = (/* @__PURE__ */ new Date()).toISOString();
        await env.DB.prepare("INSERT INTO job_files (id,job_id,slot,filename,object_key,mime_type,size_bytes,sha256,uploaded_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(id, jobId, slot, file.name, objectKey, file.type, file.size, await sha256Hex(bytes), user.email, now).run();
        await recordEvent(env, jobId, "file_uploaded", user.email, { id, slot, filename: file.name, size: file.size });
        return json({ ok: true, file: { id, job_id: jobId, slot, filename: file.name, mime_type: file.type, size_bytes: file.size, uploaded_by: user.email, created_at: now } }, 201, origin);
      }
      const fileMatch = url.pathname.match(/^\/dashboard\/jobs\/([^/]+)\/files\/([^/]+)(\/delete)?$/);
      if (fileMatch) {
        const jobId = decodeURIComponent(fileMatch[1]), id = decodeURIComponent(fileMatch[2]), deleteAction = fileMatch[3] === "/delete";
        const row = await env.DB.prepare("SELECT * FROM job_files WHERE id=? AND job_id=?").bind(id, jobId).first();
        if (!row) return json({ ok: false, error: "File not found" }, 404, origin);
        if (!deleteAction && request.method === "GET") {
          const object = await env.FILES.get(row.object_key);
          if (!object) return json({ ok: false, error: "Stored file not found" }, 404, origin);
          const headers = new Headers({ "Content-Type": row.mime_type || "application/octet-stream", "Content-Disposition": `inline; filename="${cleanFileName(row.filename)}"`, "Cache-Control": "private, max-age=300" });
          return new Response(object.body, { headers });
        }
        if (!deleteAction && request.method === "DELETE" || deleteAction && request.method === "POST") {
          await env.FILES.delete(row.object_key);
          await env.FILES.delete(jobId + "/" + id + "-packet.jpg");
          await env.DB.prepare("DELETE FROM job_files WHERE id=? AND job_id=?").bind(id, jobId).run();
          await recordEvent(env, jobId, "file_deleted", user.email, { id, filename: row.filename });
          return json({ ok: true }, 200, origin);
        }
      }
      const completeMatch = url.pathname.match(/^\/dashboard\/jobs\/([^/]+)\/complete$/);
      if (completeMatch && request.method === "POST") {
        const jobId = decodeURIComponent(completeMatch[1]), job = await requireJob(env, jobId);
        if (!job) return json({ ok: false, error: "Job not found" }, 404, origin);
        const body = await request.json(), data = body.data || {};
        if (!["Passed", "Failed", "Unable to complete"].includes(data.result)) return json({ ok: false, error: "Select a completion result." }, 400, origin);
        if (data.createInvoice) {
          const invoice = buildInvoiceItems(data.services, job);
          if (invoice.error) return json({ ok: false, error: invoice.error }, 400, origin);
          if (invoice.subtotalCents <= 0) return json({ ok: false, error: "The selected services have a zero total and cannot create a payable invoice." }, 400, origin);
          data.invoiceItems = invoice.items;
          data.invoiceSubtotalCents = invoice.subtotalCents;
          data.invoiceAmount = invoice.subtotalCents / 100;
        }
        data.status = "completed";
        const now = await saveDraft(env, jobId, data, user);
        await env.DB.prepare("UPDATE jobs SET status='completed',completed_at=?,updated_at=? WHERE job_id=?").bind(now, now, jobId).run();
        if (data.createInvoice) {
          const cents = Number(data.invoiceSubtotalCents || 0);
          await env.DB.prepare(`INSERT INTO job_invoices (job_id,amount_cents,status,created_at,updated_at)
            VALUES (?,?,?, ?,?) ON CONFLICT(job_id) DO UPDATE SET amount_cents=excluded.amount_cents,updated_at=excluded.updated_at`).bind(jobId, cents, env.MERCURY_API_TOKEN && env.MERCURY_ACCOUNT_ID ? "ready_to_send" : "pending_configuration", now, now).run();
        }
        await recordEvent(env, jobId, "completed", user.email, { result: data.result || "", technician: data.technician || "" });
        return json({ ok: true, completedAt: now }, 200, origin);
      }
    }
    if (request.method === "POST" && url.pathname === "/packet") {
      try {
        const user = staffUser(request, env);
        if (!user) return json({ ok: false, error: "Staff sign-in required" }, 401, origin);
        const body = await request.json();
        const { shopEmail, jobId, subject, html, attachments } = body;
        if (!shopEmail || !html) {
          return json({ ok: false, error: "shopEmail and html are required" }, 400, origin);
        }
        await sendEmail(env, {
          to: shopEmail,
          subject: subject || `CalFlow 360 calibration record ${jobId || ""}`.trim(),
          html,
          attachments
        });
        return json({ ok: true }, 200, origin);
      } catch (e) {
        return json({ ok: false, error: e.message }, 500, origin);
      }
    }
    return json({ ok: false, error: "Not found" }, 404, origin);
  },
  async scheduled(controller, env) {
    await refreshIntel(env, { trigger: "scheduled" });
  }
};

// packet.js
var escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
var SERVICE_CATALOG = Object.freeze({
  "Pre-scan": { priceCents: 0, description: "Pre-repair vehicle systems scan." },
  "Post-scan": { priceCents: 0, description: "Post-repair vehicle systems scan." },
  "Post-scan only": { priceCents: 7000, description: "Standalone post-scan service requested by the shop." },
  "Forward camera — Static": { priceCents: 38000, description: "Static forward camera calibration." },
  "Forward camera — Static + Dynamic": { priceCents: 67000, description: "Static and dynamic forward camera calibration." },
  "Surround-view / 360 camera — Static": { priceCents: 55000, description: "Static surround-view camera calibration." },
  "Rearview / backup camera — Static": { priceCents: 29000, description: "Static rearview camera calibration." },
  "Front radar / ACC — Dynamic": { priceCents: 29000, description: "Dynamic front radar and adaptive cruise control calibration." },
  "Front radar / ACC — Static": { priceCents: 40000, description: "Static front radar and adaptive cruise control calibration." },
  "Front radar / ACC — Static + Dynamic": { priceCents: 69000, description: "Static and dynamic front radar and adaptive cruise control calibration." },
  "Rear corner / blind-spot radar — Static": { priceCents: 40000, description: "Static rear corner or blind-spot radar calibration." },
  "Front corner / side radar — Static": { priceCents: 40000, description: "Static front corner or side radar calibration." },
  "Occupant classification sensor initialization / calibration — Static": { priceCents: 10000, description: "Occupant classification sensor initialization and calibration." },
  "Steering angle calibration — Static": { priceCents: 10000, description: "Steering angle sensor calibration." },
  "Park sensor calibration — Static": { priceCents: 29000, description: "Park sensor calibration." },
  "Ultrasonic / park-assist sensors — Static": { priceCents: 29000, description: "Ultrasonic and park-assist sensor calibration." }
});
function invoiceServiceInfo(name, audi) { const item = SERVICE_CATALOG[name]; if (!item) return null; if (name === "Front radar / ACC — Static") return { ...item, priceCents: audi ? 57000 : 40000 }; if (name === "Front radar / ACC — Static + Dynamic") return { ...item, priceCents: audi ? 86000 : 69000 }; return item; }
function normalizeService(v){let s=String(v||"").trim();return ({"Dynamic front radar calibration":"Front radar / ACC — Dynamic","Steering-angle sensor — Static":"Steering angle calibration — Static","Ultrasonic / park-assist sensors — Static":"Park sensor calibration — Static"})[s]||s}
function buildInvoiceItems(services, job, documentedReason = "") { const names = Array.from(new Set((Array.isArray(services) ? services : []).map(normalizeService).filter(Boolean))); if (!names.length) return { error: "Select at least one service before creating an invoice." }; const audi = String(job?.vehicle_make || "").trim().toLowerCase() === "audi"; const reason = String(documentedReason || "").trim().slice(0, 500); const items = []; for (const name of names) { const info = invoiceServiceInfo(name, audi); if (!info) return { error: "No catalog price is configured for the selected service: " + name + ". Update the service catalog before invoicing." }; items.push({ name, description: info.description, reason, quantity: 1, unitPriceCents: info.priceCents, amountCents: info.priceCents }); } const subtotalCents = items.reduce((sum, item) => sum + item.amountCents, 0); return { items, subtotalCents, totalCents: subtotalCents }; }
function invoiceMoney(cents) { return "$" + (cents / 100).toFixed(2); }
function base64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}
async function jobPacket(request, env) {
  const match = new URL(request.url).pathname.match(/^\/dashboard\/jobs\/([^/]+)\/packet$/);
  if (!match) return null;
  if (!await authorizeStaff(request, env)) return new Response("Staff sign-in required", { status: 401 });
  if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
  const jobId = decodeURIComponent(match[1]);
  const job = await env.DB.prepare("SELECT * FROM jobs WHERE job_id=?").bind(jobId).first();
  if (!job) return new Response("Job not found", { status: 404 });
  const draft = await env.DB.prepare("SELECT data_json FROM job_drafts WHERE job_id=?").bind(jobId).first();
  const data = JSON.parse(draft?.data_json || "{}");
  const files = await env.DB.prepare("SELECT * FROM job_files WHERE job_id=? ORDER BY slot,created_at").bind(jobId).all();
  let embeddedImageBytes = 0;
  let requestData = {}; try { requestData = JSON.parse(job.payload_json || "{}"); } catch {}
  const documentedReason = [requestData.reason, requestData.description, requestData.context].find(value => typeof value === "string" && value.trim()) || "";
  const invoice = buildInvoiceItems(data.services, job, documentedReason);
  if (invoice.error) return new Response(invoice.error, { status: 400 });
  const amount = invoice.totalCents / 100;
  if (amount <= 0 || !data.result) return new Response("Save a result and select catalog-priced services before generating the invoice.", { status: 400 });
  async function* evidenceSections() {
    for (const file of files.results) {
      let evidence = "";
      const originalObject = await env.FILES.get(file.object_key);
      if (!originalObject) throw Error("An evidence file could not be loaded. Retry before sending this packet.");
      const type = ["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(file.mime_type) ? file.mime_type : "application/octet-stream";
      const packetObject = type.startsWith("image/") ? await env.FILES.get(jobId + "/" + file.id + "-packet.jpg") : null;
      const object = packetObject || originalObject;
      const contentType = packetObject ? "image/jpeg" : type;
      const bytes = new Uint8Array(await object.arrayBuffer());
      if (contentType.startsWith("image/")) { embeddedImageBytes += bytes.byteLength; if (embeddedImageBytes > 30 * 1024 * 1024) throw Error("Packet images exceed the 30 MB embedded limit. Re-upload the photos to create compressed packet copies."); }
      const uri = "data:" + contentType + ";base64," + base64(bytes);
      const fileUrl = new URL("/dashboard/jobs/" + encodeURIComponent(jobId) + "/files/" + encodeURIComponent(file.id), request.url).href;
      evidence += '<section class="evidence"><h2>' + escapeHtml(file.slot) + "</h2><p>" + escapeHtml(file.filename) + "</p>";
      if (type.startsWith("image/")) evidence += '<img src="' + uri + '" alt="' + escapeHtml(file.slot) + '">';
      evidence += '<p class="screen"><a href="' + fileUrl + '" target="_blank" rel="noopener">Open original ' + escapeHtml(file.filename) + "</a></p>";
      if (type === "application/pdf") evidence += '<object class="screen" data="' + fileUrl + '" type="application/pdf" width="100%" height="800"><p>Open the original scan using the link above.</p></object><p class="print">Original scan available through the secure job file link.</p>'; 
      evidence += "</section>";
      yield evidence;
    }
  }
  const services = Array.isArray(data.services) ? data.services : [];
  const serviceTable = '<table class="invoice-lines"><thead><tr><th>Service</th><th>Description / documented reason</th><th>Qty</th><th>Unit price</th><th>Line total</th></tr></thead><tbody>' + invoice.items.map(item => '<tr><td>' + escapeHtml(item.name) + '</td><td>' + escapeHtml(item.reason ? item.description + " Reason documented on repair order: " + item.reason : item.description) + '</td><td>' + escapeHtml(item.quantity) + '</td><td>' + invoiceMoney(item.unitPriceCents) + '</td><td>' + invoiceMoney(item.amountCents) + '</td></tr>').join('') + '</tbody><tfoot><tr><th colspan="4">Subtotal</th><th>' + invoiceMoney(invoice.subtotalCents) + '</th></tr></tfoot></table>';
  const rows = [["Invoice", jobId], ["RO", job.ro_number], ["Bill to", job.shop_name], ["Shop phone", job.phone], ["Vehicle", [job.vehicle_year, job.vehicle_make, job.vehicle_model].filter(Boolean).join(" ")], ["VIN", job.vin], ["Mileage", data.mileage], ["Technician", data.assignedTo], ["Result", data.result], ["Completion date", data.completedDate || data.completionDate || data.date || job.completed_at?.slice(0, 10)]];
  const html = '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>CalFlow 360 invoice ' + escapeHtml(jobId) + "</title><style>body{font:15px Arial,sans-serif;color:#18211d;max-width:900px;margin:32px auto;padding:24px}header{border-bottom:6px solid #00e05a}h1{font-size:32px}td,th{padding:9px;border-bottom:1px solid #ddd;text-align:left}table{width:100%;border-collapse:collapse}img{max-width:100%;max-height:900px}section{margin-top:28px}.total{font-size:24px;font-weight:bold}.print{display:none}@media print{.screen{display:none}.print{display:block}.evidence{break-before:page}body{margin:0}}</style><header><h1>CalFlow 360</h1><p>ADAS Calibration \u2022 Diagnostics \u2022 Programming</p><p>DriveFlow Holdings LLC<br>830-237-8746 \xB7 service@driveflowos.com</p></header><h2>Invoice and completion record</h2><table>" + rows.map(([label, value]) => "<tr><th>" + label + "</th><td>" + escapeHtml(value || "\u2014") + "</td></tr>").join("") + "</table><h2>Itemized services</h2>" + serviceTable + "<p>" + escapeHtml(data.invoiceDescription) + '</p><p class="total">Total due $' + amount.toFixed(2) + '</p><p>Payment arrangements through CalFlow 360. This record does not confirm payment.</p><h2>Technician notes</h2><p style="white-space:pre-wrap">' + escapeHtml(data.notes || data.technicianNotes || "") + "</p><h2>Evidence and scan records</h2><p>" + files.results.length + " original files included. Scan PDFs can be opened or downloaded below.</p>";
  async function* parts() {
    yield html;
    if (new URL(request.url).searchParams.get("invoiceOnly") !== "1") yield* evidenceSections();
    yield "</html>";
  }
  const iterator = parts(), encoder = new TextEncoder();
  const stream = new ReadableStream({ async pull(controller) {
    try {
      const next = await iterator.next();
      if (next.done) controller.close();
      else controller.enqueue(encoder.encode(next.value));
    } catch (error) {
      controller.error(error);
    }
  }, cancel() {
    return iterator.return();
  } });
  return new Response(stream, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, no-store", "Content-Disposition": 'attachment; filename="CalFlow-' + jobId + '.html"', "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; img-src data:; object-src https://calibrate.driveflowos.com; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'" } });
}

// browser-entry.js
var assets = { "/intel.html": { "body": `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>CalFlow Intel | Opportunity workspace</title>
  <link rel="icon" href="/intel-favicon.svg">
  <link rel="stylesheet" href="/intel.css">
  <script src="/intel-ui.js" defer><\/script>
</head>
<body>
  <a class="skip-link" href="#main">Skip to opportunities</a>
  <header class="topbar">
    <a class="brand" href="/intel/workshop"><img src="/intel-icon.png" alt=""><span>CALFLOW <b>360</b><small>OPERATIONS</small></span></a>
    <nav aria-label="Workspaces"><a href="/intel/workshop">Job workspace</a><a class="current" href="/intel.html" aria-current="page">Intel <span class="nav-dot"></span></a></nav>
    <span class="staff-mark">Staff workspace</span>
  </header>
  <main id="main" class="shell">
    <section class="page-heading" aria-labelledby="page-title">
      <div><p class="eyebrow">CALFLOW INTELLIGENCE</p><h1 id="page-title">Your next opportunity.</h1><p class="lede">Public business signals and procurement, with the evidence behind every score.</p></div>
      <div class="heading-actions"><button class="button secondary" id="open-import">Import public records</button><button class="button primary" id="refresh-all"><span aria-hidden="true">\u21BB</span> Refresh sources</button></div>
    </section>
    <div class="scope-bar"><span><i class="live-dot"></i> San Antonio \xB7 50-mile business radius</span><span>Texas &amp; federal procurement</span><span>Review only \xB7 no automatic outreach</span></div>
    <div id="notice" class="notice" role="status" aria-live="polite" hidden></div>
    <section class="metrics" aria-label="Intel totals" id="metrics"><div class="metric"><span>Total records</span><b>\u2014</b></div><div class="metric"><span>Businesses</span><b>\u2014</b></div><div class="metric"><span>Procurement notices</span><b>\u2014</b></div><div class="metric"><span>Award intelligence</span><b>\u2014</b></div><div class="metric emphasis"><span>High priority</span><b>\u2014</b><small>Score of 60 or more</small></div></section>
    <section class="workspace" aria-label="Opportunity review">
      <div class="records-panel">
        <div class="panel-heading"><div><p class="eyebrow">REVIEW QUEUE</p><h2>Opportunities</h2></div><span id="result-count" class="muted" aria-live="polite">Loading\u2026</span></div>
        <div class="tabs" role="group" aria-label="Record type"><button type="button" class="tab active" data-kind="" aria-pressed="true">All records</button><button type="button" class="tab" data-kind="business" aria-pressed="false">Businesses</button><button type="button" class="tab" data-kind="opportunity" aria-pressed="false">Procurement</button><button type="button" class="tab" data-kind="award" aria-pressed="false">Award intelligence</button></div>
        <form class="filters" id="filters"><label class="search-field"><span class="sr-only">Search records</span><span aria-hidden="true">\u2315</span><input id="query" type="search" placeholder="Search businesses, contracts, locations" maxlength="200"></label><label><span class="sr-only">Review status</span><select id="status-filter"><option value="">All statuses</option><option value="new">New</option><option value="reviewing">Reviewing</option><option value="qualified">Qualified</option><option value="dismissed">Dismissed</option></select></label><label><span class="sr-only">Minimum score</span><select id="score-filter"><option value="0">Any score</option><option value="40">Score 40+</option><option value="60">Score 60+</option></select></label><button type="submit" class="sr-only">Search</button></form>
        <div class="list-columns" aria-hidden="true"><span>BUSINESS / OPPORTUNITY</span><span>FIT SCORE</span></div>
        <div id="record-list" class="record-list" aria-live="polite"><div class="empty-state"><span class="empty-symbol">\u25CC</span><h3>Loading your review queue</h3><p>Connecting to CalFlow Intel\u2026</p></div></div>
        <div class="pagination"><span class="muted" id="page-label">Page 1</span><div><button class="button compact secondary" id="previous" disabled>Previous</button><button class="button compact secondary" id="next" disabled>Next</button></div></div>
      </div>
      <aside id="detail" class="detail-panel" aria-label="Record details"><div class="empty-detail"><div class="detail-orbit" aria-hidden="true">\u25CE</div><p class="eyebrow">EVIDENCE FIRST</p><h2>See what makes it relevant.</h2><p>Select a record to inspect public signals, understand its score, and plan your next review.</p><div class="principle"><b>A score is a starting point.</b><span>Business fit and historical awards suggest potential. They do not confirm a need or an open subcontract.</span></div></div></aside>
    </section>
    <section class="sources-section" aria-labelledby="sources-title"><div class="section-heading"><div><p class="eyebrow">COLLECTION STATUS</p><h2 id="sources-title">Sources &amp; refresh history</h2></div><button class="button secondary compact" id="reload-status">Reload status</button></div><p class="section-note">Public-source access can change. Missing credentials, incomplete scans and manual sources stay visible here.</p><div id="sources" class="source-grid"><p class="muted">Loading source status\u2026</p></div><details class="run-details"><summary>Recent refreshes <span id="run-count"></span></summary><div id="runs" class="runs-list"></div></details></section>
    <footer class="footer"><span>CALFLOW INTEL <b>MVP</b></span><span>Public records only. Verify source details before acting.</span><a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">Business map data \xA9 OpenStreetMap contributors \xB7 ODbL</a></footer>
  </main>
  <dialog id="import-dialog" aria-labelledby="import-title"><form id="import-form"><div class="dialog-heading"><div><p class="eyebrow">MANUAL SOURCE REVIEW</p><h2 id="import-title">Import public records</h2></div><button type="button" id="close-import" class="icon-button" aria-label="Close import">\xD7</button></div><p class="muted">Use this for publicly accessible records from portals that need manual review. Every record must include its public source URL and supporting evidence. Importing saves records for review; it sends nothing.</p><label class="field-label" for="import-file">Choose a JSON file</label><input id="import-file" type="file" accept="application/json,.json"><label class="field-label" for="import-json">Or paste a JSON array of records</label><textarea id="import-json" rows="12" spellcheck="false" placeholder='[{"kind":"business","source":"manual","sourceId":"your-public-record-id","name":"Business name","category":"collision","sourceUrl":"https://public-source.example/record","evidence":[{"type":"category","text":"Publicly listed collision repair services","url":"https://public-source.example/record"}]}]' required></textarea><p class="small muted">Accepted kinds: business, opportunity, award. Include city/state and an observedAt date when known. Only public business contact information belongs here. Example text is a format guide and is never loaded as a lead.</p><div id="import-message" role="status" class="small"></div><div class="dialog-actions"><button type="button" class="button secondary" id="cancel-import">Cancel</button><button type="submit" class="button primary" id="submit-import">Import for review</button></div></form></dialog>
</body>
</html>
`, "type": "text/html; charset=utf-8" }, "/intel/workshop": { "body": `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CalFlow 360 | Job Workspace</title><link rel="icon" href="/intel-favicon.svg"><style>
:root{--bg:#080a09;--card:#111512;--line:#29302a;--g:#00e05a;--text:#f5f7f5;--muted:#94a097}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px system-ui}button,input,select,textarea{font:inherit}.top{height:64px;border-bottom:1px solid var(--line);display:flex;align-items:center;padding:0 20px;gap:10px}.top img{width:34px}.top small{margin-left:auto;color:var(--muted)}.layout{display:grid;grid-template-columns:350px 1fr;min-height:calc(100vh - 64px)}aside{padding:14px;border-right:1px solid var(--line)}.filters{display:grid;grid-template-columns:1fr 110px;gap:7px}.ctl{width:100%;background:#0d100e;border:1px solid var(--line);border-radius:8px;color:var(--text);padding:9px}.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:7px;margin:10px 0}.metric,.job,.card{background:var(--card);border:1px solid var(--line);border-radius:10px}.metric{padding:8px}.metric b{display:block;color:var(--g);font-size:19px}.metric span,.muted{color:var(--muted);font-size:11px}.jobs{display:grid;gap:7px}.job{padding:10px;color:var(--text);text-align:left;cursor:pointer}.job.active{border-color:var(--g)}.row{display:flex;justify-content:space-between;gap:8px}main{padding:20px;min-width:0}.empty{text-align:center;color:var(--muted);margin:18vh auto}.work{max-width:1080px;margin:auto}.hidden{display:none}.head{display:flex;align-items:center;gap:10px;margin-bottom:14px}.head h1{margin:0}.actions{margin-left:auto;display:flex;align-items:center;gap:8px}button{background:var(--g);color:#021006;border:0;border-radius:8px;padding:9px 13px;font-weight:750;cursor:pointer}.secondary{background:#252c26;color:white}.card{padding:15px;margin-bottom:13px}.card h2{font-size:15px;margin:0 0 12px}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.field label{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;margin-bottom:4px}.wide{grid-column:1/-1}.read{padding:9px;background:#0c0f0d;border-radius:7px;min-height:36px}.service-help{margin:-4px 0 10px}.service-groups{display:grid;gap:10px}.service-group{background:#0c0f0d;border:1px solid #202620;border-radius:8px;padding:10px}.service-group h3{font-size:12px;margin:0 0 8px;color:#c7d0c9}.checks{display:flex;gap:7px;flex-wrap:wrap}.check{border:1px solid var(--line);border-radius:999px;padding:7px 10px}.check input{accent-color:var(--g)}.method{display:inline-block;margin-left:5px;padding:2px 6px;border-radius:999px;font-size:9px;font-weight:800;letter-spacing:.04em;text-transform:uppercase}.method.static{background:#143522;color:#8fffb8}.method.dynamic{background:#173149;color:#98d5ff}.method.both{background:#3a2d14;color:#ffd788}.method.diagnostic{background:#2a2930;color:#d3d0db}textarea{min-height:85px}.evidence-help{margin:-4px 0 10px}.slots{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.slot{background:#0b0e0c;border:1px dashed #4a6251;border-radius:8px;min-height:94px;padding:10px;text-align:center;display:flex;flex-direction:column;justify-content:center;cursor:pointer;transition:.15s ease}.slot:hover,.slot:focus,.slot.drag{outline:0;background:#0a2815;border-color:var(--g);box-shadow:0 0 0 1px #00e05a33}.slot .upload-mark{color:var(--g);font-size:20px;line-height:1;margin-bottom:5px}.files{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:10px}.file{display:flex;align-items:center;gap:7px;background:#0b0e0c;padding:7px;border-radius:8px;min-width:0}.file img{width:52px;height:43px;object-fit:cover}.file a{color:white;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}.file button{background:#321818;color:#ffc1c1;padding:6px 9px;white-space:nowrap}.file button.armed{background:#8f2020;color:#fff}.file button:disabled{cursor:wait;opacity:.7}.close{border-color:#19753b;background:linear-gradient(130deg,#111713,#0b2513)}.notice{background:#0b2815;color:#adffc9;padding:9px;border-radius:8px;margin:10px 0}@media(max-width:850px){.layout{grid-template-columns:1fr}aside{border:0;border-bottom:1px solid var(--line)}.jobs{max-height:250px;overflow:auto}.grid{grid-template-columns:repeat(2,1fr)}.slots{grid-template-columns:repeat(2,1fr)}.files{grid-template-columns:1fr}}@media(max-width:520px){.grid{grid-template-columns:1fr}.wide{grid-column:auto}.filters{grid-template-columns:1fr}.head{flex-wrap:wrap}.actions{margin:0;width:100%}}
</style></head><body><header class="top"><img src="/intel-icon.png" alt=""><b>CalFlow 360 Job Workspace</b><a href="https://api.driveflowos.com/intel.html" style="display:inline-flex;align-items:center;min-height:36px;color:#00e05a;font-size:14px;font-weight:700;text-decoration:none;border:1px solid #2e4837;border-radius:7px;padding:7px 12px;margin-left:8px;white-space:nowrap" aria-label="Open CalFlow Intel">Intel</a><small id="who">Secure operations</small></header><div class="layout"><aside><div class="filters"><input id="search" class="ctl" placeholder="Search job, RO, VIN, shop"><select id="filter" class="ctl"><option value="">All</option><option value="new">New</option><option value="scheduled">Scheduled</option><option value="in_progress">Active</option><option value="awaiting_review">Review</option><option value="completed">Completed</option></select></div><div id="metrics" class="metrics"></div><div id="jobs" class="jobs"></div></aside><main><div id="empty" class="empty"><h2>Select a work order</h2><p>Ticket details, technician work, evidence, scans and closeout are now together.</p></div><form id="work" class="work hidden"></form></main></div><script>
const API=location.origin,L={new:'New',scheduled:'Scheduled',in_progress:'In progress',awaiting_review:'Review',completed:'Completed',cancelled:'Cancelled'};let selected='',files=[],timer,saving=false,slot='Additional';const e=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));async function api(p,o={}){let r=await fetch(API+p,{credentials:'include',...o,headers:{...(o.body instanceof FormData?{}:{'Content-Type':'application/json'}),...(o.headers||{})}}),b=await r.json().catch(()=>({}));if(!r.ok)throw Error(b.error||'Request failed');return b}
async function boot(){try{let [me,m]=await Promise.all([api('/dashboard/me'),api('/dashboard/metrics')]);who.textContent=me.user.email;drawMetrics(m.counts);await load();let id=new URLSearchParams(location.search).get('job');if(id)openJob(id)}catch(x){empty.innerHTML='<h2>Unable to open</h2><p>'+e(x.message)+'</p>'}}function drawMetrics(a){let m=Object.fromEntries(a.map(x=>[x.status,x.count]));metrics.innerHTML=[['new','New'],['in_progress','Active'],['completed','Closed']].map(x=>\`<div class="metric"><b>\${m[x[0]]||0}</b><span>\${x[1]}</span></div>\`).join('')}
async function load(){let b=await api('/dashboard/jobs?q='+encodeURIComponent(search.value)+'&status='+encodeURIComponent(filter.value));jobs.innerHTML=b.jobs.map(j=>\`<button type="button" class="job \${j.job_id===selected?'active':''}" data-id="\${e(j.job_id)}"><div class="row"><b>\${e(j.job_id)}</b><span class="muted">\${e(L[j.status]||j.status)}</span></div><div>\${e(j.shop_name||'Unknown shop')}</div><span class="muted">RO \${e(j.ro_number||'\u2014')} \xB7 \${e([j.vehicle_year,j.vehicle_make,j.vehicle_model].filter(Boolean).join(' '))}</span></button>\`).join('');jobs.querySelectorAll('.job').forEach(x=>x.onclick=()=>openJob(x.dataset.id))}
async function openJob(id){selected=id;history.replaceState({},'',location.pathname+'?job='+encodeURIComponent(id));let b=await api('/dashboard/jobs/'+encodeURIComponent(id));files=b.files||[];render(b);load()}
function render(b){empty.classList.add('hidden');work.classList.remove('hidden');let j=b.job,p=j.payload||{},d={assignedTo:j.assigned_to,status:j.status,priority:j.priority,...(b.draft?.data||{})},v=[j.vehicle_year,j.vehicle_make,j.vehicle_model].filter(Boolean).join(' '),svc=[['Diagnostics','Pre-scan','Diagnostic'],['Diagnostics','Post-scan','Diagnostic'],['Diagnostics','Post-scan only','Diagnostic'],['Camera systems','Forward camera','Static'],['Camera systems','Forward camera','Dynamic'],['Camera systems','Forward camera','Static + Dynamic'],['Camera systems','Surround-view / 360 camera','Static'],['Camera systems','Rearview / backup camera','Static'],['Camera systems','Side / mirror / LaneWatch camera','Static'],['Camera systems','Night vision / infrared camera','Static'],['Camera systems','Driver-monitoring camera','Static'],['Radar and lidar','Front radar / ACC','Static'],['Radar and lidar','Front radar / ACC','Dynamic'],['Radar and lidar','Front radar / ACC','Static + Dynamic'],['Radar and lidar','Rear corner / blind-spot radar','Static'],['Radar and lidar','Rear corner / blind-spot radar','Dynamic'],['Radar and lidar','Front corner / side radar','Static'],['Radar and lidar','Front corner / side radar','Dynamic'],['Radar and lidar','Lidar / laser sensor','Static'],['Radar and lidar','Lidar / laser sensor','Dynamic'],['Other calibrations','Park sensor calibration','Static'],['Other calibrations','Occupant classification sensor initialization / calibration','Static'],['Other calibrations','Steering angle calibration','Static'],['Other calibrations','Yaw / acceleration sensor','Static'],['Other calibrations','Head-up display','Static'],['Other calibrations','Adaptive headlamp / aiming','Static'],['Other calibrations','Other calibration','Static'],['Other calibrations','Other calibration','Dynamic']],groups=[...new Set(svc.map(s=>s[0]))],serviceValue=s=>s[2]==='Diagnostic'?s[1]:s[1]+' \u2014 '+s[2],slots=['Vehicle / four corners','VIN plate','Tire placard','Target setup','Pre-scan','Post-scan','Completion screen','OEM procedure','Additional'];work.innerHTML=\`<div class="head"><div><h1>\${e(j.job_id)}</h1><span class="muted">RO \${e(j.ro_number||'\u2014')}</span></div><div class="actions"><span id="state" class="muted">Saved</span><button type="button" class="secondary" id="save">Save now</button></div></div><section class="card"><h2>Work order</h2><div class="grid">\${[['Shop',j.shop_name],['Requester',j.requester],['Phone',j.phone],['Email',j.shop_email],['Vehicle',v],['VIN',j.vin],['RO',j.ro_number],['Location',j.service_location],['Requested for',j.requested_for]].map(x=>\`<div class="field"><label>\${x[0]}</label><div class="read">\${e(x[1]||'\u2014')}</div></div>\`).join('')}<div class="field wide"><label>Request</label><div class="read">\${e(p.reason||p.description||p.context||p.services||'\u2014')}</div></div></div></section><section class="card"><h2>Technician work</h2><div class="grid"><div class="field"><label>Technician</label><input class="ctl autos" name="assignedTo" value="\${e(d.assignedTo||'')}"></div><div class="field"><label>Status</label><select class="ctl autos" name="status">\${Object.entries(L).map(([k,v])=>\`<option value="\${k}" \${d.status===k?'selected':''}>\${v}</option>\`).join('')}</select></div><div class="field"><label>Priority</label><select class="ctl autos" name="priority"><option>normal</option><option \${d.priority==='urgent'?'selected':''}>urgent</option></select></div><div class="field wide"><label>Services performed</label><p class="muted service-help">Choose the exact method required by the OEM procedure. Select \u201CStatic + Dynamic\u201D only when both methods are required.</p><div class="service-groups">\${groups.map(g=>\`<div class="service-group"><h3>\${e(g)}</h3><div class="checks">\${svc.filter(s=>s[0]===g).map(s=>{let val=serviceValue(s),cls=s[2]==='Static + Dynamic'?'both':s[2].toLowerCase();return \`<label class="check"><input class="autos" type="checkbox" name="services" value="\${e(val)}" \${((d.services||[]).includes(val)||(val==='Steering angle calibration — Static'&&(d.services||[]).includes('Steering-angle sensor — Static'))||(val==='Park sensor calibration — Static'&&(d.services||[]).includes('Ultrasonic / park-assist sensors — Static')))?'checked':''}> \${e(s[1])}<span class="method \${cls}">\${e(s[2])}</span></label>\`}).join('')}</div></div>\`).join('')}</div></div><div class="field"><label>Result</label><select class="ctl autos" name="result"><option value="">Select</option>\${['Passed','Failed','Unable to complete'].map(x=>\`<option \${d.result===x?'selected':''}>\${x}</option>\`).join('')}</select></div><div class="field"><label>Mileage</label><input class="ctl autos" name="mileage" value="\${e(d.mileage||'')}"></div><div class="field"><label>Completion date</label><input type="date" class="ctl autos" name="completionDate" value="\${e(d.completionDate||new Date().toISOString().slice(0,10))}"></div><div class="field wide"><label>Technician notes</label><textarea class="ctl autos" name="notes">\${e(d.notes||'')}</textarea></div></div></section><section class="card"><h2>Evidence, scans and documents</h2><p class="muted evidence-help">Drop or paste each file into the matching tile. Click a tile to choose images or PDFs; uploads save immediately to this ticket.</p><input id="pick" type="file" hidden multiple accept="image/*,application/pdf"><div class="slots">\${slots.map(s=>\`<div class="slot" tabindex="0" role="button" aria-label="Upload \${e(s)}" data-slot="\${e(s)}"><span class="upload-mark">\uFF0B</span><b>\${e(s)}</b><span class="muted">Drop, paste, or click</span></div>\`).join('')}</div><div id="fileList" class="files"></div></section><section class="card close"><h2>Closeout & CalFlow invoice</h2><div class="grid"><div class="field wide"><label>Invoice description</label><input class="ctl autos" name="invoiceDescription" value="\${e(d.invoiceDescription||(d.services||[]).join(', '))}"></div><div class="field"><label>Amount</label><input class="ctl autos" type="number" step=".01" name="invoiceAmount" value="\${e(d.invoiceAmount||'')}"></div><div class="field"><label>Payment methods</label><div class="read">ACH + card</div></div></div><label class="check"><input class="autos" type="checkbox" name="createInvoice" \${d.createInvoice?'checked':''}> Record invoice at close</label><div class="notice">Review the final amount, then download the CalFlow invoice and evidence packet. Payment status is managed separately.</div><button type="button" id="packet">Download invoice and evidence</button><button type="button" id="close">Save & close ticket</button></section>\`;wire();drawFiles()}
function data(){let f=new FormData(work),o={};for(let [k,v] of f)k==='services'?(o.services??=[]).push(v):o[k]=v;work.querySelectorAll('input[type=checkbox]:not([name=services])').forEach(x=>o[x.name]=x.checked);return o}function dirty(){state.textContent='Unsaved';clearTimeout(timer);timer=setTimeout(saveDraft,800)}async function saveDraft(){if(saving)return;saving=true;state.textContent='Saving\u2026';try{let d=data();await Promise.all([api('/dashboard/jobs/'+encodeURIComponent(selected)+'/draft',{method:'PUT',body:JSON.stringify({data:d})}),api('/dashboard/jobs/'+encodeURIComponent(selected),{method:'PATCH',body:JSON.stringify({status:d.status,assignedTo:d.assignedTo,priority:d.priority})})]);state.textContent='Saved'}catch(x){state.textContent='Save failed: '+x.message}finally{saving=false}}
function wire(){work.querySelector('#packet').onclick=async()=>{
const button=work.querySelector('#packet');button.disabled=true;
try {const draft=data();
if(!draft.result||!Number.isFinite(Number(draft.invoiceAmount))||Number(draft.invoiceAmount)<=0)throw Error('Enter the result and final invoice amount first.');
await api('/dashboard/jobs/'+encodeURIComponent(selected)+'/draft',{method:'PUT',body:JSON.stringify({data:draft})});
const response=await fetch(API+'/dashboard/jobs/'+encodeURIComponent(selected)+'/packet',{credentials:'include'});
if(!response.ok)throw Error(await response.text());
const blob=await response.blob(),url=URL.createObjectURL(blob),link=document.createElement('a');
link.href=url;link.download='CalFlow-'+selected+'.html';link.click();setTimeout(()=>URL.revokeObjectURL(url),60000);
state.textContent='Packet downloaded with invoice, photos and original scan PDFs.';
}catch(error){state.textContent=error.message;}finally{button.disabled=false;}};work.querySelectorAll('.autos').forEach(x=>{x.oninput=dirty;x.onchange=dirty});setupPricing();save.onclick=saveDraft;pick.onchange=()=>upload(pick.files,slot);work.querySelectorAll('.slot').forEach(s=>{let choose=()=>{slot=s.dataset.slot;pick.click()},activate=()=>{slot=s.dataset.slot};s.onclick=choose;s.onfocus=activate;s.onmouseenter=activate;s.onkeydown=x=>{if(x.key==='Enter'||x.key===' '){x.preventDefault();choose()}};['dragenter','dragover'].forEach(n=>s.addEventListener(n,x=>{x.preventDefault();activate();s.classList.add('drag')}));['dragleave','dragend'].forEach(n=>s.addEventListener(n,()=>s.classList.remove('drag')));s.ondrop=x=>{x.preventDefault();s.classList.remove('drag');activate();upload(x.dataTransfer.files,slot)};s.onpaste=x=>pasteFiles(x,s.dataset.slot)});work.onpaste=x=>pasteFiles(x,slot);work.querySelector('#close').onclick=complete}
function isAudiVehicle(){let field=[...work.querySelectorAll('.field')].find(x=>x.querySelector('label')?.textContent.trim()==='Vehicle');return /\\baudi\\b/i.test(field?.querySelector('.read')?.textContent||'')}
function serviceRate(v){if(v==='Pre-scan'||v==='Post-scan')return 0;if(v==='Post-scan only')return 70;if(v==='Front radar / ACC — Dynamic')return 290;if(v==='Forward camera — Static')return 380;if(v==='Forward camera — Static + Dynamic')return 670;if(v==='Surround-view / 360 camera — Static')return 550;if(v==='Rearview / backup camera — Static')return 290;if(v==='Front radar / ACC — Static')return isAudiVehicle()?570:400;if(v==='Front radar / ACC — Static + Dynamic')return isAudiVehicle()?860:690;if(v==='Rear corner / blind-spot radar — Static'||v==='Front corner / side radar — Static')return 400;if(v==='Occupant classification sensor initialization / calibration — Static'||v==='Steering angle calibration — Static')return 100;if(v==='Park sensor calibration — Static'||v==='Ultrasonic / park-assist sensors — Static')return 290;return null}
function setupPricing(){let services=[...work.querySelectorAll('input[name=services]')],amount=work.elements.invoiceAmount,field=amount.closest('.field');field.querySelector('label').textContent='Calculated total';amount.readOnly=true;services.forEach(x=>{let rate=serviceRate(x.value),tag=document.createElement('span');x.dataset.price=rate==null?'':rate;x.dataset.manual=rate==null?'true':'false';tag.textContent=rate==null?' Missing catalog rate':rate?' $'+rate.toFixed(2):' Included';tag.style.cssText=\`margin-left:5px;color:\${rate==null?'#ffd788':'#dce3de'};font-size:10px;font-weight:750\`;x.closest('.check').appendChild(tag);x.addEventListener('change',()=>{if(x.checked&&x.value.includes(' \u2014 ')){let system=x.value.split(' \u2014 ')[0];services.forEach(y=>{if(y!==x&&y.value.startsWith(system+' \u2014 '))y.checked=false})}calculateInvoiceTotal()})});let summary=document.createElement('span');summary.id='priceSummary';summary.className='muted';summary.style.cssText='display:block;margin-top:5px;color:#9effbe';field.appendChild(summary);amount.addEventListener('input',updatePriceSummary);if(amount.value==='')calculateInvoiceTotal();else updatePriceSummary()}
function calculateInvoiceTotal(){let total=[...work.querySelectorAll('input[name=services]:checked')].reduce((sum,x)=>sum+Number(x.dataset.price||0),0);work.elements.invoiceAmount.value=total.toFixed(2);updatePriceSummary()}
function updatePriceSummary(){let checked=[...work.querySelectorAll('input[name=services]:checked')],count=checked.filter(x=>Number(x.dataset.price)>0).length,manual=checked.filter(x=>x.dataset.manual==='true').length,summary=document.getElementById('priceSummary');if(!summary)return;summary.style.color=manual?'#ffd788':'#9effbe';summary.textContent=manual?manual+' selected service'+(manual===1?' needs':'s need')+' a catalog rate before invoicing':count?'Auto-calculated from '+count+' calibration'+(count===1?'':'s'):'Select a priced calibration to calculate the total'}
function pasteFiles(x,s){let a=[...x.clipboardData.items].filter(i=>i.kind==='file').map(i=>i.getAsFile()).filter(Boolean);if(a.length){x.preventDefault();x.stopPropagation();upload(a,s)}}
async function makePacketImage(file){if(!file.type.startsWith('image/'))return null;let bitmap;try{bitmap=await createImageBitmap(file);let scale=Math.min(1,1800/Math.max(bitmap.width,bitmap.height)),canvas=document.createElement('canvas');canvas.width=Math.max(1,Math.round(bitmap.width*scale));canvas.height=Math.max(1,Math.round(bitmap.height*scale));let context=canvas.getContext('2d',{alpha:false});context.fillStyle='#fff';context.fillRect(0,0,canvas.width,canvas.height);context.drawImage(bitmap,0,0,canvas.width,canvas.height);let blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',0.76));if(!blob||blob.size>5*1024*1024)throw new Error('The compressed image is too large.');let dot=file.name.lastIndexOf('.'),base=dot>0?file.name.slice(0,dot):file.name;return new File([blob],base+'-packet.jpg',{type:'image/jpeg'})}catch(error){throw new Error('Could not prepare a compressed packet image. Try JPG or PNG and upload again.')}finally{if(bitmap)bitmap.close()}}
async function upload(list,s){for(let f of [...list]){state.textContent='Uploading '+f.name;let fd=new FormData;fd.append('file',f);fd.append('slot',s);try{let packetImage=await makePacketImage(f);if(f.type.startsWith('image/')&&!packetImage)throw new Error('A compressed packet image is required.');if(packetImage)fd.append('packetFile',packetImage,packetImage.name);let b=await api('/dashboard/jobs/'+encodeURIComponent(selected)+'/files',{method:'POST',body:fd});files.unshift(b.file);drawFiles();state.textContent='Upload saved'}catch(x){state.textContent=x.message}}pick.value=''}
function resetRemoveButton(button){clearTimeout(button._armTimer);button.dataset.armed='';button.textContent='Remove';button.classList.remove('armed')}function armRemove(button){if(button.dataset.armed==='true'){removeFile(button.dataset.del,button);return}fileList.querySelectorAll('[data-del]').forEach(x=>{if(x!==button)resetRemoveButton(x)});button.dataset.armed='true';button.textContent='Confirm';button.classList.add('armed');state.textContent='Click Confirm to remove '+button.dataset.name;button._armTimer=setTimeout(()=>{resetRemoveButton(button);if(state.textContent.startsWith('Click Confirm'))state.textContent=''},5000)}function drawFiles(){fileList.innerHTML=files.length?files.map(f=>{let u=API+'/dashboard/jobs/'+encodeURIComponent(selected)+'/files/'+encodeURIComponent(f.id);return \`<div class="file">\${String(f.mime_type).startsWith('image/')?\`<img src="\${u}" alt="">\`:'PDF'}<a target="_blank" href="\${u}"><b>\${e(f.slot)}</b><br><span class="muted">\${e(f.filename)}</span></a><button type="button" data-del="\${e(f.id)}" data-name="\${e(f.filename)}" aria-label="Remove \${e(f.filename)}">Remove</button></div>\`}).join(''):'<span class="muted">No saved files yet.</span>';fileList.querySelectorAll('[data-del]').forEach(x=>x.onclick=()=>armRemove(x))}async function removeFile(id,button){clearTimeout(button._armTimer);button.disabled=true;button.textContent='Removing\u2026';state.textContent='Removing file\u2026';try{let fd=new FormData;fd.append('action','delete');await api('/dashboard/jobs/'+encodeURIComponent(selected)+'/files/'+encodeURIComponent(id)+'/delete',{method:'POST',body:fd});files=files.filter(x=>x.id!==id);drawFiles();state.textContent='File removed'}catch(x){button.disabled=false;resetRemoveButton(button);state.textContent='Remove failed: '+x.message}}
async function complete(){clearTimeout(timer);if(saving){state.textContent='Save in progress. Click close when Saved appears.';return;}let d=data();if(!d.result)return alert('Select a result first.');if(d.createInvoice&&(!Number.isFinite(Number(d.invoiceAmount))||Number(d.invoiceAmount)<=0))return alert('Enter the invoice amount.');if(!confirm('Close '+selected+'?'))return;work.querySelector('#close').disabled=true;try{d.status='completed';await api('/dashboard/jobs/'+encodeURIComponent(selected)+'/complete',{method:'POST',body:JSON.stringify({data:d})});let m=await api('/dashboard/metrics');drawMetrics(m.counts);await openJob(selected)}catch(x){alert(x.message)}finally{work.querySelector('#close').disabled=false}}search.oninput=()=>{clearTimeout(search.t);search.t=setTimeout(load,250)};filter.onchange=load;boot();
<\/script></body></html>
`, "type": "text/html; charset=utf-8" }, "/intel.css": { "body": ':root{--bg:#080d0b;--panel:#101814;--panel-deep:#0b120e;--line:#26352c;--green:#42ee87;--text:#e9f2ec;--muted:#95aa9d;--amber:#f4c17b;--red:#ffaaa4;--radius:15px;color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 85% 0,#122b1b66,transparent 35%),var(--bg);color:var(--text);font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}button,input,select,textarea{font:inherit}button,a,input,select,textarea{outline-offset:4px}a{color:var(--green);text-underline-offset:3px}button{cursor:pointer}button:disabled{cursor:not-allowed;opacity:.45}button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--green)}.topbar{min-height:78px;padding:12px 3.5%;display:flex;align-items:center;gap:52px;border-bottom:1px solid var(--line);background:#0a110de6}.brand{display:flex;gap:11px;align-items:center;text-decoration:none;color:var(--text);font-size:16px;font-weight:800;letter-spacing:.07em;line-height:1.1}.brand img{width:39px;height:39px}.brand b{color:var(--green)}.brand small{display:block;font-size:9px;letter-spacing:.24em;color:var(--muted);font-weight:500;margin-top:7px}.topbar nav{display:flex;align-items:center;gap:30px}.topbar nav a{font-size:13px;text-decoration:none;color:var(--muted);padding:12px 0}.topbar nav .current{color:var(--text)}.nav-dot,.live-dot{display:inline-block;border-radius:50%;width:6px;height:6px;background:var(--green);vertical-align:middle;margin-left:8px}.staff-mark{margin-left:auto;font-size:11px;letter-spacing:.06em;color:var(--muted);border:1px solid var(--line);border-radius:99px;padding:6px 11px}.shell{max-width:1560px;padding:42px 3.5% 0;margin:auto}.page-heading{display:flex;justify-content:space-between;align-items:center;gap:20px}.eyebrow{font-size:10px;letter-spacing:.16em;color:var(--green);font-weight:750;margin:0 0 9px}.page-heading h1{font-size:clamp(30px,3vw,43px);line-height:1.12;letter-spacing:-.045em;margin:0;font-weight:600}.lede{color:var(--muted);margin:13px 0 0;max-width:610px}.heading-actions{display:flex;gap:9px;flex-shrink:0}.button{border:1px solid transparent;border-radius:8px;padding:10px 15px;font-weight:650;font-size:12px;transition:background .15s,transform .15s}.button:hover:not(:disabled){transform:translateY(-1px)}.primary{background:var(--green);color:#072212}.primary:hover:not(:disabled){background:#6bf3a0}.secondary{color:var(--text);background:#16231b;border-color:#304336}.secondary:hover:not(:disabled){background:#21372a}.compact{padding:7px 11px;font-size:11px}.scope-bar{display:flex;gap:22px;flex-wrap:wrap;color:var(--muted);font-size:11px;margin:25px 0 20px;padding-top:15px;border-top:1px solid #1b2b22}.scope-bar span+span:before{content:"/";margin-right:20px;color:#3e5547}.live-dot{margin:0 7px 0 0;box-shadow:0 0 10px #42ee8755}.metrics{display:grid;grid-template-columns:repeat(5,1fr);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden;background:var(--panel);margin-bottom:26px}.metric{padding:20px 23px;position:relative}.metric+.metric{border-left:1px solid var(--line)}.metric>span{color:var(--muted);font-size:11px}.metric b{display:block;font-size:31px;letter-spacing:-.05em;line-height:1.25;margin-top:8px;font-weight:600}.metric small{font-size:9px;color:var(--muted);display:block;margin-top:2px}.metric.emphasis{background:#15352244}.metric.emphasis b{color:var(--green)}.workspace{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(330px,1fr);gap:18px;align-items:start}.records-panel,.detail-panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}.panel-heading{padding:24px 23px 15px;display:flex;align-items:center;justify-content:space-between;gap:10px}h2{margin:0;font-size:20px;font-weight:600;letter-spacing:-.025em}.panel-heading .eyebrow{margin-bottom:5px}.muted{color:var(--muted)}.panel-heading>.muted{font-size:11px}.tabs{display:flex;gap:16px;padding:0 23px;border-bottom:1px solid var(--line);overflow-x:auto}.tab{color:var(--muted);background:none;border:0;border-bottom:2px solid transparent;padding:12px 0;font-size:11px;white-space:nowrap}.tab.active{color:var(--green);border-bottom-color:var(--green)}.filters{display:flex;gap:8px;padding:17px 23px}.search-field{display:flex;align-items:center;gap:9px;flex:1;background:var(--panel-deep);border:1px solid var(--line);border-radius:7px;padding:0 10px;min-width:100px}.search-field>span:not(.sr-only){font-size:22px;color:var(--muted)}.search-field input{border:0;background:none;min-width:0;width:100%;padding:9px 0;font-size:11px;color:var(--text)}input::placeholder,textarea::placeholder{color:#6f8879}select,input,textarea{color:var(--text)}select{border:1px solid var(--line);border-radius:7px;background:var(--panel-deep);padding:9px 7px;font-size:11px;max-width:145px}.list-columns{display:flex;justify-content:space-between;padding:11px 23px;background:#0b130f;color:#688371;font-size:9px;letter-spacing:.12em;border-block:1px solid #1d2d23}.record-list{min-height:340px;max-height:740px;overflow:auto}.record{display:flex;align-items:flex-start;gap:13px;width:100%;text-align:left;color:var(--text);border:0;border-bottom:1px solid #203127;background:none;padding:18px 23px;transition:background .15s}.record:hover{background:#19271e}.record.selected{background:#17322170;box-shadow:inset 3px 0 var(--green)}.record-icon{display:grid;place-items:center;flex-shrink:0;background:#1c2c22;border:1px solid #2a4232;border-radius:10px;width:36px;height:38px;color:#9be7b7;font-size:15px}.record-copy{min-width:0;flex:1}.record-name{display:block;font-size:13px;line-height:1.45;margin:0 0 5px;font-weight:650;overflow-wrap:anywhere}.record-subtitle{color:var(--muted);font-size:10px}.record-summary{font-size:11px;color:#b1c1b6;margin:7px 0;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}.tag-row{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}.tag{display:inline-flex;align-items:center;background:#1c2a21;color:#a9c1b2;font-size:9px;line-height:1.4;border:1px solid #2b4032;border-radius:5px;padding:3px 6px;max-width:100%;overflow-wrap:anywhere}.tag.amber{background:#352b1a;color:var(--amber);border-color:#5c482b}.tag.green{color:#91eaae;background:#153721;border-color:#2d563b}.tag.blue{color:#b4d2f2;background:#1b2c3b;border-color:#30475b}.score{flex-shrink:0;display:grid;place-items:center;font-size:18px;font-weight:650;width:42px;height:42px;border:1px solid #45604c;border-radius:10px;background:#203429;color:#b3d0bb}.score.high{background:#193d27;border-color:#397c50;color:var(--green)}.pagination{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:13px 23px;font-size:11px;border-top:1px solid var(--line)}.pagination>div{display:flex;gap:7px}.detail-panel{min-height:560px;position:sticky;top:18px}.empty-detail{padding:60px 36px;text-align:center}.detail-orbit{width:82px;height:82px;display:grid;place-items:center;border:1px solid #355e42;border-radius:50%;font-size:42px;color:var(--green);margin:0 auto 28px;box-shadow:0 0 0 12px #1a352322,0 0 0 24px #1a352311}.empty-detail h2{font-size:24px;line-height:1.25;margin-bottom:13px}.empty-detail>p:not(.eyebrow){color:var(--muted);font-size:12px;line-height:1.8}.principle{display:flex;flex-direction:column;gap:6px;padding:18px;border:1px solid #2b3e31;border-radius:9px;text-align:left;margin-top:35px;font-size:11px}.principle b{color:#b2c7b8;font-weight:550}.principle span{color:var(--muted);line-height:1.7}.empty-state{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:45px 28px;min-height:335px}.empty-state h3{font-size:17px;font-weight:550;margin:14px 0 5px}.empty-state p{font-size:12px;color:var(--muted);max-width:340px;margin:0;line-height:1.7}.empty-symbol{font-size:32px;color:#5c826a}.detail-head{padding:24px;border-bottom:1px solid var(--line);position:relative}.detail-head h2{font-size:23px;line-height:1.3;padding-right:28px;margin:10px 0;overflow-wrap:anywhere}.detail-head .eyebrow{margin:0}.icon-button{display:grid;place-items:center;width:30px;height:30px;border:1px solid var(--line);border-radius:7px;background:#16231b;color:var(--muted);font-size:22px}.detail-close{position:absolute;right:18px;top:18px}.detail-meta{font-size:11px;color:var(--muted)}.detail-section{padding:21px 24px;border-bottom:1px solid var(--line)}.detail-section:last-child{border-bottom:0}.detail-section h3{font-size:12px;font-weight:650;margin:0 0 13px}.detail-section p{font-size:12px;line-height:1.7;color:#b2c4b9;overflow-wrap:anywhere;margin:8px 0}.detail-score{display:flex;align-items:center;gap:14px}.detail-score .score{width:54px;height:54px;font-size:25px}.detail-score strong{font-size:13px;display:block}.detail-score small{font-size:10px;color:var(--muted)}.score-reasons{padding:0;list-style:none;margin:16px 0 0}.score-reasons li{display:flex;gap:12px;justify-content:space-between;padding:7px 0;border-bottom:1px solid #203027;font-size:11px;color:#b3c5ba}.score-reasons li:last-child{border:0}.score-reasons b{font-weight:500;color:var(--green);white-space:nowrap}.inference{padding:11px 12px;background:#372d1944;border:1px solid #5b492d;border-radius:7px;font-size:11px;color:var(--amber);line-height:1.6;margin-top:14px}.detail-links{display:flex;gap:9px;flex-wrap:wrap;margin-top:15px;font-size:11px}.detail-links a{text-decoration:none;border:1px solid #365440;border-radius:6px;padding:6px 9px;background:#14251b}.facts{display:grid;grid-template-columns:105px 1fr;gap:8px 10px;font-size:11px;margin:0}.facts dt{color:var(--muted)}.facts dd{margin:0;overflow-wrap:anywhere}.evidence-item{position:relative;padding:0 0 15px 17px;border-left:1px solid #345a40}.evidence-item:last-child{padding-bottom:0}.evidence-item:before{content:"";position:absolute;width:5px;height:5px;border-radius:50%;left:-3px;top:6px;background:var(--green)}.evidence-item p{margin:4px 0 7px;font-size:11px}.evidence-type{font-size:9px;text-transform:uppercase;letter-spacing:.09em;color:#88ad95}.evidence-foot{display:flex;gap:12px;align-items:center;font-size:10px;color:var(--muted);flex-wrap:wrap}.field-label{display:block;font-size:10px;color:var(--muted);margin:13px 0 6px}.review-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.review-grid select,.review-grid input{width:100%;max-width:none;background:var(--panel-deep);border:1px solid var(--line);border-radius:7px;font-size:12px;padding:9px}textarea{display:block;width:100%;resize:vertical;border:1px solid var(--line);border-radius:7px;background:var(--panel-deep);padding:10px;line-height:1.6;font-size:12px}.review-actions{display:flex;align-items:center;gap:12px;margin-top:13px}.review-actions [role=status]{font-size:11px;color:var(--green)}.sources-section{margin-top:35px}.section-heading{display:flex;justify-content:space-between;align-items:center;gap:12px}.section-heading .eyebrow{margin-bottom:6px}.section-note{font-size:11px;color:var(--muted);margin:10px 0 17px}.source-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.source-card{border:1px solid var(--line);background:var(--panel);border-radius:11px;padding:17px}.source-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}.source-heading h3{font-size:13px;font-weight:600;margin:0}.source-card p{font-size:11px;line-height:1.7;color:var(--muted);margin:11px 0;overflow-wrap:anywhere}.source-footer{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:13px;font-size:10px;color:var(--muted)}.source-footer a{font-size:10px}.source-meta{font-size:10px;color:#789581}.run-details{border:1px solid var(--line);border-radius:10px;margin-top:14px;background:#0c140f}.run-details summary{padding:15px 18px;cursor:pointer;font-size:12px;color:#b5c7bb}.run-details summary span{color:var(--muted);font-size:10px;margin-left:5px}.runs-list{padding:0 18px}.run{display:grid;grid-template-columns:1.3fr 1fr 1fr 1fr;gap:12px;padding:13px 0;border-top:1px solid var(--line);font-size:10px;color:var(--muted);align-items:center}.run strong{font-weight:550;color:var(--text)}.run .run-error{grid-column:1/-1;color:var(--amber);overflow-wrap:anywhere}.footer{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;border-top:1px solid var(--line);padding:22px 0;margin-top:32px;color:#688472;font-size:10px}.footer b{font-size:8px;font-weight:500;border:1px solid #304636;padding:2px 4px;margin-left:5px;border-radius:3px}.footer a{color:#86a993}.notice{border:1px solid #386648;background:#163723;color:#b6f5ca;border-radius:9px;padding:12px 16px;margin:0 0 17px;font-size:12px;line-height:1.7;overflow-wrap:anywhere}.notice.error{border-color:#765046;background:#37251c;color:#f1c9b1}.notice a{margin-left:12px;color:inherit}.small{font-size:11px}.notice[hidden]{display:none}dialog{background:var(--panel);color:var(--text);border:1px solid #3e5a47;border-radius:17px;max-width:680px;width:calc(100% - 32px);padding:28px;max-height:90vh;overflow:auto}dialog::backdrop{background:#010803bb;backdrop-filter:blur(5px)}.dialog-heading{display:flex;justify-content:space-between;gap:18px;align-items:start}.dialog-heading h2{font-size:24px}.dialog-heading .eyebrow{margin-bottom:5px}dialog p{font-size:12px;line-height:1.8}#import-json{font:11px/1.7 ui-monospace,SFMono-Regular,Consolas,monospace;margin-bottom:10px}#import-file{font-size:12px;max-width:100%}.dialog-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:20px}#import-message{color:var(--amber);overflow-wrap:anywhere}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}.skip-link{position:absolute;top:-100px;left:15px;background:var(--green);color:#071b0f;padding:10px;z-index:2}.skip-link:focus{top:10px}@media(min-width:1500px){.record-list{max-height:800px}.shell{padding-top:50px}}@media(max-width:1150px){.heading-actions{flex-direction:column}.workspace{grid-template-columns:minmax(0,1.25fr) minmax(320px,1fr)}.filters{flex-wrap:wrap}.search-field{flex-basis:100%}.filters>label:not(.search-field){flex:1}.filters select{width:100%;max-width:none}.tabs{gap:13px}.source-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{padding:18px}.record{padding-inline:18px;gap:9px}}@media(max-width:850px){.topbar{gap:24px}.topbar nav{gap:20px}.staff-mark{display:none}.shell{padding-top:28px}.page-heading{align-items:flex-start}.heading-actions{max-width:170px}.page-heading h1{font-size:34px}.scope-bar{gap:9px 18px}.scope-bar span+span:before{display:none}.workspace{grid-template-columns:1fr}.detail-panel{position:static;min-height:0}.empty-detail{padding:30px}.empty-detail .detail-orbit{display:none}.empty-detail .principle{margin-top:20px}.metrics{grid-template-columns:repeat(5,1fr)}.metric{padding:15px 12px}.metric b{font-size:27px}.metric>span{font-size:10px}.metric small{font-size:8px}.record-list{max-height:600px}.filters{flex-wrap:nowrap}.search-field{flex-basis:auto}.filters>label:not(.search-field){flex:initial}.detail-section,.detail-head{padding:22px}.source-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:540px){.topbar{padding:14px 5%;min-height:70px;gap:18px;justify-content:space-between}.brand{font-size:13px;gap:7px}.brand img{width:30px;height:30px}.brand small{font-size:8px}.topbar nav{gap:15px}.topbar nav a{font-size:11px}.shell{padding:25px 5% 0}.page-heading{display:block}.page-heading h1{font-size:31px}.lede{font-size:12px;line-height:1.75}.heading-actions{flex-direction:row;margin-top:20px;max-width:none}.heading-actions .button{padding:9px 11px;font-size:11px}.scope-bar{font-size:10px;margin:20px 0 17px}.metrics{grid-template-columns:repeat(3,1fr)}.metric:nth-child(4){border-left:0;border-top:1px solid var(--line);grid-column:span 2}.metric:nth-child(5){border-top:1px solid var(--line)}.metric{padding:13px 15px}.metric b{font-size:27px}.metric small{font-size:8px}.metric:nth-child(4) b{display:inline-block;margin-right:10px}.panel-heading{padding:19px 16px 13px}.tabs{padding:0 16px;gap:15px}.filters{flex-wrap:wrap;padding:14px 16px}.search-field{flex-basis:100%}.filters>label:not(.search-field){flex:1}.record{padding:16px;gap:10px}.record-icon{width:30px;height:32px;font-size:13px}.record-name{display:block;font-size:12px}.record-subtitle{font-size:9px}.record-summary{font-size:10px}.score{width:36px;height:38px;font-size:16px}.list-columns{padding:9px 16px}.pagination{padding:12px 16px}.source-grid{grid-template-columns:1fr}.section-heading h2{font-size:18px}.section-heading .button{font-size:10px;padding:7px 8px}.source-card{padding:16px}.run{grid-template-columns:1fr 1fr}.footer{align-items:flex-start;flex-direction:column;gap:10px}.detail-head h2{font-size:21px}.detail-section,.detail-head{padding:20px}.facts{grid-template-columns:86px 1fr}.review-grid{grid-template-columns:1fr}.review-grid .field-label{margin-top:5px}dialog{padding:22px}.dialog-heading h2{font-size:21px}}\n', "type": "text/css; charset=utf-8" }, "/intel-ui.js": { "body": `(() => {
  'use strict';

  const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  const API = local ? '' : 'https://api.driveflowos.com';
  const $ = id => document.getElementById(id);
  const escape = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
  const safeUrl = value => {
    try { const url = new URL(value); return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.href : ''; } catch { return ''; }
  };
  const link = (url, label, className = '') => safeUrl(url) ? \`<a class="\${escape(className)}" href="\${escape(safeUrl(url))}" target="_blank" rel="noopener noreferrer">\${escape(label)} \u2197</a>\` : '';
  const labels = { business: 'Business prospect', opportunity: 'Procurement notice', award: 'Historical award', new: 'New', reviewing: 'Reviewing', qualified: 'Qualified', dismissed: 'Dismissed' };
  const sourceLabels = { osm: 'OpenStreetMap', usaspending: 'USAspending', sam: 'SAM.gov', 'texas-esbd': 'Texas ESBD', bexar: 'Bexar County', 'san-antonio': 'San Antonio', manual: 'Manual public-source review' };
  const state = { kind: '', page: 1, pageSize: 25, total: 0, records: [], selected: '', listRequest: 0, detailRequest: 0, refreshing: false, summary: null, pollCount: 0, pollTimer: null };
  const number = value => new Intl.NumberFormat().format(Number(value) || 0);
  const date = (value, time = false) => {
    if (!value) return 'Not available';
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? 'Not available' : parsed.toLocaleString(undefined, time ? { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' } : { month: 'short', day: 'numeric', year: 'numeric', timeZone: /^\\d{4}-\\d{2}-\\d{2}$/.test(value) ? 'UTC' : undefined });
  };
  const score = value => Math.min(100, Math.max(0, Number(value) || 0));
  const scoreBadge = value => \`<span class="score \${score(value) >= 60 ? 'high' : ''}" aria-label="Fit score \${score(value)} out of 100">\${score(value)}</span>\`;
  const parseArray = value => { if (Array.isArray(value)) return value; try { const parsed = JSON.parse(value || '[]'); return Array.isArray(parsed) ? parsed : []; } catch { return []; } };

  async function api(path, options = {}) {
    let response;
    try { response = await fetch(API + path, { credentials: 'include', ...options, headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...options.headers } }); }
    catch { const error = Error('Unable to connect to CalFlow Intel. Check your connection and staff sign-in, then retry.'); error.status = 0; throw error; }
    const body = await response.json().catch(() => null);
    if (!response.ok || !body) {
      const error = Error(response.status === 401 || response.status === 403 || !body ? 'Staff sign-in is required. Open staff sign-in, then return here and reload status.' : body?.error || body?.reason || \`Request could not complete (\${response.status}).\`);
      error.status = !body ? 401 : response.status;
      throw error;
    }
    return body;
  }

  function notice(message, isError = false, signIn = false) {
    const element = $('notice');
    element.className = \`notice\${isError ? ' error' : ''}\`;
    element.textContent = message;
    if (signIn) {
      const anchor = document.createElement('a');
      anchor.href = API + '/intel/summary';
      anchor.target = '_blank';
      anchor.rel = 'noopener noreferrer';
      anchor.textContent = 'Open staff sign-in \u2197';
      element.append(anchor);
    }
    element.hidden = false;
  }
  const report = error => notice(error.message, true, [0, 401, 403].includes(error.status));

  function renderMetrics(counts = {}) {
    $('metrics').innerHTML = [
      ['Total records', counts.total], ['Businesses', counts.business], ['Procurement notices', counts.opportunity], ['Award intelligence', counts.award], ['High priority', counts.highPriority],
    ].map(([label, value], index) => \`<div class="metric \${index === 4 ? 'emphasis' : ''}"><span>\${label}</span><b>\${number(value)}</b>\${index === 4 ? '<small>Score of 60 or more</small>' : ''}</div>\`).join('');
  }

  function sourceStatus(source) {
    const status = source.status || source.mode || 'ready';
    return { text: ({ ok: 'Refreshed', ready: 'Ready to scan', partial: 'Partial scan', error: 'Needs attention', disabled: 'Disabled', key_required: 'API key required', manual: 'Manual review', running: 'Refreshing' })[status] || status.replaceAll('_', ' '), className: ['partial', 'error', 'key_required'].includes(status) ? 'amber' : status === 'ok' ? 'green' : '' };
  }

  function renderSources(sources = []) {
    if (!sources.length) { $('sources').innerHTML = '<p class="muted small">No source information returned. Reload status to try again.</p>'; return; }
    $('sources').innerHTML = sources.map(source => {
      const badge = sourceStatus(source);
      const automated = source.mode === 'automated' && !['disabled', 'key_required', 'manual'].includes(source.status);
      const explanation = source.last_error || source.description || source.note || source.message || (source.mode === 'manual' ? 'Public portal available for manual review. Import verified public records using the import action above.' : source.mode === 'key_required' || source.status === 'key_required' ? 'Configure a SAM.gov public API key before automated opportunity collection.' : source.status === 'disabled' ? 'This source is disabled in the collection settings.' : 'Bounded public-source collection. Failed or partial refreshes are recorded for review.');
      return \`<article class="source-card"><div class="source-heading"><h3>\${escape(source.name || sourceLabels[source.id] || source.id)}</h3><span class="tag \${badge.className}">\${escape(badge.text)}</span></div><p>\${escape(explanation)}</p><div class="source-meta">Last success: \${escape(date(source.last_success_at, true))}\${source.last_count != null ? \` \xB7 \${number(source.last_count)} records\` : ''}</div>\${source.last_partial ? '<p class="small">The latest scan was incomplete. Results are not exhaustive.</p>' : ''}<div class="source-footer">\${link(source.url, 'Open source')} \${automated ? \`<button class="button secondary compact source-refresh" data-source="\${escape(source.id)}"\${state.refreshing ? ' disabled' : ''}>Refresh</button>\` : '<span>Review source manually</span>'}</div></article>\`;
    }).join('');
    $('sources').querySelectorAll('.source-refresh').forEach(button => button.addEventListener('click', () => refresh(button.dataset.source)));
  }

  function renderRuns(runs = []) {
    $('run-count').textContent = runs.length ? \`(\${runs.length})\` : '';
    $('runs').innerHTML = runs.length ? runs.map(run => {
      const details = typeof run.details_json === 'string' ? (() => { try { return JSON.parse(run.details_json); } catch { return null; } })() : run.details_json;
      const warnings = Array.isArray(details) ? details.filter(x => x.status === 'error' || x.partial).map(x => \`\${sourceLabels[x.source] || x.source}: \${x.message || x.status}\`).join(' \xB7 ') : '';
      const error = run.error || warnings;
      return \`<div class="run"><div><strong>\${escape(sourceLabels[run.source] || run.source || 'All enabled sources')}</strong><br>\${escape(date(run.started_at, true))}</div><div><span class="tag \${['error', 'partial', 'failed'].includes(run.status) ? 'amber' : run.status === 'ok' || run.status === 'completed' || run.status === 'success' ? 'green' : ''}">\${escape(String(run.status || 'unknown').replaceAll('_', ' '))}</span></div><div>\${number(run.fetched)} fetched<br>\${number(run.inserted)} new \xB7 \${number(run.updated)} updated</div><div>\${number(run.rejected)} rejected<br>\${escape(run.trigger || 'manual')}</div>\${error ? \`<div class="run-error">\${escape(error)}</div>\` : ''}</div>\`;
    }).join('') : '<p class="muted small">No refreshes yet. Run a refresh to collect the first public records.</p>';
  }

  async function loadSummary() {
    const summary = await api('/intel/summary');
    state.summary = summary;
    renderMetrics(summary.counts);
    renderSources(summary.sources);
    renderRuns(summary.runs);
    return summary;
  }

  function renderRecords() {
    $('result-count').textContent = \`\${number(state.total)} \${state.total === 1 ? 'record' : 'records'}\`;
    $('page-label').textContent = \`Page \${state.page} of \${Math.max(1, Math.ceil(state.total / state.pageSize))}\`;
    $('previous').disabled = state.page <= 1;
    $('next').disabled = state.page * state.pageSize >= state.total;
    if (!state.records.length) {
      const filtered = !!(state.kind || $('query').value.trim() || $('status-filter').value || Number($('score-filter').value));
      $('record-list').innerHTML = \`<div class="empty-state"><span class="empty-symbol">\u2315</span><h3>\${filtered ? 'No matching records' : 'Start with public evidence'}</h3><p>\${filtered ? 'Try a different search or loosen the status and score filters.' : 'Refresh the available sources to discover businesses and procurement records. Every result will retain its public source.'}</p></div>\`;
      return;
    }
    $('record-list').innerHTML = state.records.map(record => {
      const location = [record.city, record.state].filter(Boolean).join(', ');
      const reasons = parseArray(record.score_reasons || record.score_reasons_json);
      const summary = record.description || reasons.map(x => x.explanation || x.label || x.text || '').filter(Boolean).join(' \xB7 ');
      const isExpired = record.deadline && Date.parse(record.deadline) < Date.now();
      const followup = record.follow_up_at ? \`<span class="tag \${record.follow_up_at.slice(0, 10) <= new Date().toLocaleDateString('en-CA') ? 'amber' : ''}">Follow up \${escape(date(record.follow_up_at.slice(0, 10)))}</span>\` : '';
      return \`<button type="button" class="record \${state.selected === record.id ? 'selected' : ''}" data-id="\${escape(record.id)}" aria-pressed="\${state.selected === record.id}"><span class="record-icon" aria-hidden="true">\${record.kind === 'business' ? '\u25A6' : record.kind === 'award' ? '\u25C7' : '\u25A4'}</span><span class="record-copy"><strong class="record-name">\${escape(record.name)}</strong><span class="record-subtitle">\${escape(location || record.agency || 'Location not established')} \xB7 \${escape(record.category || labels[record.kind] || record.kind)}</span>\${summary ? \`<span class="record-summary">\${escape(summary)}</span>\` : ''}<span class="tag-row"><span class="tag \${record.kind === 'award' ? 'blue' : ''}">\${escape(labels[record.kind] || record.kind)}</span><span class="tag \${record.status === 'qualified' ? 'green' : ''}">\${escape(labels[record.status] || record.status || 'New')}</span>\${isExpired ? '<span class="tag amber">Deadline passed</span>' : record.deadline ? \`<span class="tag">Due \${escape(date(record.deadline))}</span>\` : ''}\${followup}</span></span>\${scoreBadge(record.score)}</button>\`;
    }).join('');
    $('record-list').querySelectorAll('.record').forEach(button => button.addEventListener('click', () => openRecord(button.dataset.id)));
  }

  async function loadRecords() {
    const requestId = ++state.listRequest;
    const query = new URLSearchParams({ q: $('query').value.trim(), kind: state.kind, status: $('status-filter').value, minScore: $('score-filter').value, page: String(state.page) });
    $('result-count').textContent = 'Loading\u2026';
    const body = await api('/intel/records?' + query);
    if (requestId !== state.listRequest) return;
    state.records = body.records || [];
    state.total = body.total || 0;
    state.pageSize = body.pageSize || 25;
    state.page = body.page || state.page;
    renderRecords();
  }

  function blankDetail() {
    state.selected = '';
    state.detailRequest++;
    $('detail').innerHTML = '<div class="empty-detail"><div class="detail-orbit" aria-hidden="true">\u25CE</div><p class="eyebrow">EVIDENCE FIRST</p><h2>See what makes it relevant.</h2><p>Select a record to inspect public signals, understand its score, and plan your next review.</p><div class="principle"><b>A score is a starting point.</b><span>Business fit and historical awards suggest potential. They do not confirm a need or an open subcontract.</span></div></div>';
    renderRecords();
  }

  function demandExplanation(record) {
    if (record.kind === 'award') return 'Historical award evidence. This is a potential partner to research; an active subcontracting need has not been confirmed.';
    if (record.kind === 'opportunity') return 'A public procurement notice can establish a solicitation, but does not establish CalFlow eligibility or a specific calibration requirement. Verify the current notice and deadline.';
    return 'Inferred service fit from public business information. Demand, outsourcing intent and decision-maker interest have not been confirmed.';
  }

  function renderDetail(record, evidence) {
    const reasons = parseArray(record.score_reasons || record.score_reasons_json);
    const facts = [
      ['Location', [record.address, record.city, record.state].filter(Boolean).join(', ')], ['Public phone', record.phone], ['Public email', record.email], ['Agency', record.agency], ['NAICS', record.naics], ['Posted', record.posted_at ? date(record.posted_at) : ''], ['Deadline', record.deadline ? date(record.deadline, true) : ''], ['Award amount', record.amount != null ? new Intl.NumberFormat(undefined, { style: 'currency', currency: 'USD', maximumFractionDigits: 0 }).format(record.amount) : ''], ['Last observed', date(record.last_seen_at)],
    ].filter(([, value]) => value);
    const followup = record.follow_up_at && !Number.isNaN(Date.parse(record.follow_up_at)) ? record.follow_up_at.slice(0, 10) : '';
    $('detail').innerHTML = \`<div class="detail-head"><button type="button" class="icon-button detail-close" id="close-detail" aria-label="Close record details">\xD7</button><p class="eyebrow">\${escape(labels[record.kind] || record.kind)}</p><h2>\${escape(record.name)}</h2><div class="detail-meta">\${escape([record.category, record.city, record.state].filter(Boolean).join(' \xB7 ') || 'Public record')}</div><div class="detail-links">\${link(record.source_url, 'Original source')}\${link(record.website, 'Business website')}</div></div>
      <section class="detail-section"><div class="detail-score">\${scoreBadge(record.score)}<div><strong>Evidence-based fit score</strong><small>\${escape(String(record.confidence || 'Unknown').replaceAll('_', ' '))} confidence \xB7 review required</small></div></div>\${reasons.length ? \`<ul class="score-reasons">\${reasons.map(reason => \`<li><span>\${escape(reason.explanation || reason.label || reason.text || reason.code || reason)}</span>\${typeof reason.points === 'number' ? \`<b>\${reason.points > 0 ? '+' : ''}\${reason.points}</b>\` : ''}</li>\`).join('')}</ul>\` : '<p>No score explanation is available for this record.</p>'}<div class="inference">\${escape(demandExplanation(record))}</div></section>
      <section class="detail-section"><h3>Record overview</h3>\${record.description ? \`<p>\${escape(record.description)}</p>\` : ''}<dl class="facts">\${facts.map(([name, value]) => \`<dt>\${escape(name)}</dt><dd>\${escape(value)}</dd>\`).join('')}</dl></section>
      <section class="detail-section"><h3>Public evidence <span class="muted">(\${evidence.length})</span></h3>\${evidence.length ? evidence.map(item => \`<article class="evidence-item"><span class="evidence-type">\${escape(String(item.type || 'Public record').replaceAll('_', ' '))} \xB7 \${escape(sourceLabels[item.source] || item.source || 'Public source')}</span><p>\${escape(item.text)}</p><div class="evidence-foot">\${link(item.url, 'View evidence')}<span>Observed \${escape(date(item.observed_at || item.observedAt))}</span></div></article>\`).join('') : '<p>Supporting evidence has not been attached. Review the source before qualification.</p>'}</section>
      <section class="detail-section"><h3>Your review</h3><form id="review-form"><div class="review-grid"><label><span class="field-label">Status</span><select id="review-status">\${['new', 'reviewing', 'qualified', 'dismissed'].map(status => \`<option value="\${status}"\${record.status === status ? ' selected' : ''}>\${labels[status]}</option>\`).join('')}</select></label><label><span class="field-label">Follow-up date</span><input id="review-followup" type="date" value="\${escape(followup)}"></label></div><label class="field-label" for="review-notes">Internal notes</label><textarea id="review-notes" rows="4" maxlength="4000" placeholder="What should be checked before the next step?">\${escape(record.notes)}</textarea><div class="review-actions"><button class="button primary" type="submit" id="save-review">Save review</button><span id="review-message" role="status"></span></div><p class="small muted">A follow-up date is a reminder in this workspace. Nothing is sent automatically.</p></form></section>\`;
    $('close-detail').addEventListener('click', blankDetail);
    $('review-form').addEventListener('submit', async event => {
      event.preventDefault();
      const button = $('save-review');
      const message = $('review-message');
      button.disabled = true;
      message.textContent = 'Saving\u2026';
      const updates = { status: $('review-status').value, notes: $('review-notes').value, followUpAt: $('review-followup').value || null };
      try {
        await api('/intel/records/' + encodeURIComponent(record.id), { method: 'PATCH', body: JSON.stringify(updates) });
        message.textContent = 'Review saved';
        await Promise.all([loadRecords(), loadSummary()]);
      } catch (error) { message.textContent = 'Could not save'; report(error); }
      finally { button.disabled = false; }
    });
  }

  async function openRecord(id) {
    const requestId = ++state.detailRequest;
    state.selected = id;
    renderRecords();
    $('detail').innerHTML = '<div class="empty-state"><span class="empty-symbol">\u25CC</span><h3>Loading evidence</h3><p>Opening the public record and saved review.</p></div>';
    if (matchMedia('(max-width: 850px)').matches) $('detail').scrollIntoView({ behavior: 'smooth', block: 'start' });
    try {
      const body = await api('/intel/records/' + encodeURIComponent(id));
      if (requestId !== state.detailRequest) return;
      renderDetail(body.record, body.evidence || []);
    } catch (error) {
      if (requestId !== state.detailRequest) return;
      $('detail').innerHTML = \`<div class="empty-state"><span class="empty-symbol">!</span><h3>Unable to open this record</h3><p>\${escape(error.message)}</p></div>\`;
      report(error);
    }
  }

  async function updateAll() {
    await Promise.all([loadSummary(), loadRecords()]);
  }

  async function pollRefresh() {
    clearTimeout(state.pollTimer);
    try {
      const summary = await loadSummary();
      await loadRecords();
      if (summary.runs?.some(run => run.status === 'running') && state.pollCount++ < 12) state.pollTimer = setTimeout(pollRefresh, 5000);
    } catch (error) { report(error); }
  }

  async function refresh(source) {
    if (state.refreshing) return;
    state.refreshing = true;
    $('refresh-all').disabled = true;
    $('refresh-all').textContent = 'Refreshing\u2026';
    if (state.summary) renderSources(state.summary.sources);
    notice(\`Refreshing \${sourceLabels[source] || (source ? source : 'available public sources')}. Source limits and access requirements still apply.\`);
    try {
      const body = await api('/intel/refresh', { method: 'POST', body: JSON.stringify(source ? { source } : {}) });
      const results = body.results || [];
      const inserted = results.reduce((sum, result) => sum + (Number(result.inserted) || 0), 0);
      const updated = results.reduce((sum, result) => sum + (Number(result.updated) || 0), 0);
      const warnings = results.filter(result => result.partial || ['error', 'partial', 'key_required'].includes(result.status));
      notice(body.reason || (body.status === 'running' || body.status === 'queued' ? 'Refresh started. Source status will update as the collection completes.' : \`Refresh finished: \${number(inserted)} new records, \${number(updated)} updated.\${warnings.length ? ' Some sources need attention; review source status below.' : ''}\`), warnings.length > 0);
      state.pollCount = 0;
      await updateAll();
      if (body.status === 'running' || body.status === 'queued' || state.summary?.runs?.some(run => run.status === 'running')) state.pollTimer = setTimeout(pollRefresh, 5000);
    } catch (error) { report(error); }
    finally { state.refreshing = false; $('refresh-all').disabled = false; $('refresh-all').innerHTML = '<span aria-hidden="true">\u21BB</span> Refresh sources'; if (state.summary) renderSources(state.summary.sources); }
  }

  function resetFilters() { state.page = 1; loadRecords().catch(report); }
  $('filters').addEventListener('submit', event => { event.preventDefault(); resetFilters(); });
  let searchTimer;
  $('query').addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(resetFilters, 280); });
  $('status-filter').addEventListener('change', resetFilters);
  $('score-filter').addEventListener('change', resetFilters);
  document.querySelectorAll('.tab').forEach(button => button.addEventListener('click', () => { state.kind = button.dataset.kind; document.querySelectorAll('.tab').forEach(tab => { tab.classList.toggle('active', tab === button); tab.setAttribute('aria-pressed', String(tab === button)); }); resetFilters(); }));
  $('previous').addEventListener('click', () => { if (state.page > 1) { state.page--; loadRecords().catch(report); } });
  $('next').addEventListener('click', () => { if (state.page * state.pageSize < state.total) { state.page++; loadRecords().catch(report); } });
  $('refresh-all').addEventListener('click', () => refresh());
  $('reload-status').addEventListener('click', async () => { const button = $('reload-status'); button.disabled = true; try { await updateAll(); $('notice').hidden = true; } catch (error) { report(error); } finally { button.disabled = false; } });
  $('open-import').addEventListener('click', () => { $('import-message').textContent = ''; $('import-dialog').showModal(); });
  $('close-import').addEventListener('click', () => $('import-dialog').close());
  $('cancel-import').addEventListener('click', () => $('import-dialog').close());
  $('import-file').addEventListener('change', async () => { const file = $('import-file').files[0]; if (!file) return; if (file.size > 250000) { $('import-message').textContent = 'Choose a JSON file smaller than 250 KB.'; return; } try { $('import-json').value = await file.text(); $('import-message').textContent = 'File loaded. Review its contents, then import.'; } catch { $('import-message').textContent = 'Unable to read that file.'; } });
  $('import-form').addEventListener('submit', async event => {
    event.preventDefault();
    const button = $('submit-import');
    try {
      if (new TextEncoder().encode($('import-json').value).length > 250000) throw Error('Keep each import below 250 KB.');
      let parsed;
      try { parsed = JSON.parse($('import-json').value); } catch { throw Error('The JSON could not be read. Check brackets, commas and quoted field names.'); }
      const records = Array.isArray(parsed) ? parsed : parsed.records;
      if (!Array.isArray(records) || !records.length || records.length > 100) throw Error('Provide between 1 and 100 records as a JSON array.');
      if (records.some(record => !record || !safeUrl(record.sourceUrl) || !Array.isArray(record.evidence) || !record.evidence.length)) throw Error('Every record needs a public sourceUrl and at least one evidence item.');
      button.disabled = true;
      $('import-message').textContent = 'Importing public records\u2026';
      const result = await api('/intel/import', { method: 'POST', body: JSON.stringify({ records }) });
      const imported = result.result || result;
      const rejected = Number(imported.rejected) || 0;
      $('import-message').textContent = \`\${number(imported.inserted)} new records, \${number(imported.updated)} updated, \${number(rejected)} rejected.\${rejected ? ' Check each record\u2019s required fields and source evidence.' : ''}\`;
      notice('Public-record import finished. Review the evidence and fit score before qualification.', rejected > 0);
      await updateAll();
    } catch (error) { $('import-message').textContent = error.message; }
    finally { button.disabled = false; }
  });

  updateAll().catch(error => {
    report(error);
    $('result-count').textContent = 'Unavailable';
    $('record-list').innerHTML = \`<div class="empty-state"><span class="empty-symbol">!</span><h3>Intel is not connected yet</h3><p>\${escape(error.message)}</p></div>\`;
    $('sources').innerHTML = '<p class="muted small">Source status is unavailable until the Intel API is connected.</p>';
  });
})();
`, "type": "text/javascript; charset=utf-8" }, "/intel-favicon.svg": { "body": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">\n  <rect width="64" height="64" rx="14" fill="#0c0c0d"/>\n  <path d="M31 15H21c-6 0-10 4-10 10v14c0 6 4 10 10 10h10v-8H22c-2 0-3-1-3-3V26c0-2 1-3 3-3h9z" fill="#fff"/>\n  <path d="M35 15h19v8H43v6h10v8H43v12h-8z" fill="#00e05a"/>\n  <path d="M50 44h7v5h-7z" fill="#00e05a"/>\n</svg>\n', "type": "image/svg+xml" }, "/intel-icon.png": { "body": "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAAACG0lEQVR42u3d0W3CMBRA0RfEp80krMK0rMIkhAGYAIQSHOc5535XVRWdvrhNjKdSakhLO7kEAkgACSABJAEkgASQAJIAEkACSABJAAkgASSAJIAEkAASQAJIAkgACSABJAEkgASQAJIAEkACSABJAAkgASSABJAEkAASQAJIAkgbdU7908/zs903r/Xy/Qtej1uia1Wud4DaitGAgIgBiBiLaHq0f0D0AEQPQPQoFyB6AKIHIHqUCxA9ANGjHoDoAYge9QBED0ASQMoIyP0LIAkgASSABJAVtEwgxZE3FsZvOwDjqLv+ABqfjgmEjjVQthU0PRbRAsjNSyaQjgXI+AFIAEkACSABJIAEkASQAFJ4nUMLaveh961fVTOBBJAAEkACSAJIAAkgASQBJIAEkACSABJAAkgASQAJIAEkgASQBJAAUthYqDjMJ9WbQAJIAAmgcO4YQNLogAwhgARQ9DyfwBAygf5gCCOAMAqPMoZdVjsZyCJaowDy2wyQBJAAEkACyDpaJpDCPxK1/qCWNW9kn5z6rky3MIYAYki9F9EMAcSQev8ZzxBADAHUO4YAYggghpT9WRhDADEUHqbuy5BdOwDxBBBP+tBUSnUV5I1EASSABJAEkAASQAJIAkgACSABJAEkgASQAJIAEkACSAAJIAkgASSABJAEkAASQAJIAkgACSABJAEkgASQABJAEkACSAAJIAkgbdEb+ChmG7LKsTgAAAAASUVORK5CYII=", "type": "image/png", "base64": true } };
var browser_entry_default = {
  async fetch(request, env, ctx) {
    const p = new URL(request.url).pathname;
    const packet = await jobPacket(request, env);
    if (packet) return packet;
    if ((p === "/intel" || p === "/intel/") && request.method === "GET") return Response.redirect(new URL("/intel.html", request.url), 302);
    const asset = assets[p];
    if (asset && ["GET", "HEAD"].includes(request.method)) {
      if (!await authorizeStaff(request, env)) return new Response("Staff sign-in required", { status: 401, headers: { "Cache-Control": "no-store" } });
      const body = asset.base64 ? Uint8Array.from(atob(asset.body), (c) => c.charCodeAt(0)) : asset.body;
      return new Response(request.method === "HEAD" ? null : body, { headers: { "Content-Type": asset.type, "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin" } });
    }
    return worker_default.fetch(request, env, ctx);
  },
  scheduled: worker_default.scheduled
};
export {
  browser_entry_default as default
};