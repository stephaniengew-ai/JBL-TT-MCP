// JBL TikTok Shop MCP — Cloudflare Worker (MCP Streamable HTTP, stateless JSON).
// Endpoint: https://<worker>/mcp/<MCP_PATH_KEY>  — the path key is the only access control, keep the URL private.
const API_BASE = "https://open-api.tiktokglobalshop.com";
const AUTH_BASE = "https://auth.tiktok-shops.com";
const MAX_PAGES_CAP = 40; // stays under Cloudflare's per-request subrequest limit

let ENV;
const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");

async function readTokens() { return (await ENV.TOKENS.get("tokens", "json")) || null; }
async function saveTokens(t) { await ENV.TOKENS.put("tokens", JSON.stringify(t)); }

async function tokenRequest(params) {
  const qs = new URLSearchParams({ app_key: ENV.TIKTOK_APP_KEY, app_secret: ENV.TIKTOK_APP_SECRET, ...params });
  const ep = params.grant_type === "refresh_token" ? "refresh" : "get";
  const res = await fetch(`${AUTH_BASE}/api/v2/token/${ep}?${qs}`);
  const raw = await res.text();
  let json; try { json = JSON.parse(raw); } catch { throw new Error(`Token endpoint HTTP ${res.status}: ${raw.slice(0, 300)}`); }
  if (json.code !== 0) throw new Error(`Token error ${json.code}: ${json.message}`);
  const d = json.data, prev = (await readTokens()) || {};
  const t = { ...prev, access_token: d.access_token, access_token_expire_in: d.access_token_expire_in, refresh_token: d.refresh_token,
    refresh_token_expire_in: d.refresh_token_expire_in, seller_name: d.seller_name ?? prev.seller_name,
    seller_base_region: d.seller_base_region ?? prev.seller_base_region, updated_at: new Date().toISOString() };
  await saveTokens(t); return t;
}
async function getAccessToken() {
  let t = await readTokens();
  if (!t?.refresh_token && !t?.access_token) throw new Error("Not authorized yet. Run get_authorization_link, approve, then complete_authorization.");
  const now = Math.floor(Date.now() / 1000);
  if (!t.access_token || !t.access_token_expire_in || t.access_token_expire_in - now < 3600)
    t = await tokenRequest({ refresh_token: t.refresh_token, grant_type: "refresh_token" });
  return t.access_token;
}
async function sign(path, query, bodyStr) {
  const keys = Object.keys(query).filter(k => k !== "sign" && k !== "access_token").sort();
  let s = path; for (const k of keys) s += k + query[k];
  if (bodyStr) s += bodyStr;
  s = ENV.TIKTOK_APP_SECRET + s + ENV.TIKTOK_APP_SECRET;
  const key = await crypto.subtle.importKey("raw", enc.encode(ENV.TIKTOK_APP_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(s)));
}
async function api(method, path, { query = {}, body, needShop = true } = {}) {
  if (!ENV.TIKTOK_APP_KEY || !ENV.TIKTOK_APP_SECRET) throw new Error("TIKTOK_APP_KEY / TIKTOK_APP_SECRET secrets missing");
  const token = await getAccessToken();
  const q = { app_key: ENV.TIKTOK_APP_KEY, timestamp: String(Math.floor(Date.now() / 1000)) };
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== null && v !== "") q[k] = typeof v === "object" ? JSON.stringify(v) : String(v);
  if (needShop && !q.shop_cipher) q.shop_cipher = await getShopCipher();
  const bodyStr = body !== undefined && method !== "GET" ? JSON.stringify(body) : "";
  q.sign = await sign(path, q, bodyStr);
  const res = await fetch(`${API_BASE}${path}?${new URLSearchParams(q)}`, { method, headers: { "content-type": "application/json", "x-tts-access-token": token }, body: bodyStr || undefined });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { throw new Error(`HTTP ${res.status}: ${text.slice(0, 500)}`); }
  if (json.code !== 0) throw new Error(`TikTok API error ${json.code}: ${json.message} (request_id ${json.request_id})`);
  return json.data;
}
async function getShops() {
  const data = await api("GET", "/authorization/202309/shops", { needShop: false });
  const shops = data?.shops || []; const t = (await readTokens()) || {};
  t.shops = shops; if (shops[0]) t.shop_cipher = shops[0].cipher; await saveTokens(t); return shops;
}
async function getShopCipher() {
  const t = await readTokens(); if (t?.shop_cipher) return t.shop_cipher;
  const shops = await getShops(); if (!shops.length) throw new Error("No authorized shops found for this token."); return shops[0].cipher;
}
function toUnix(dateStr, endOfDay = false) {
  if (/^\d+$/.test(String(dateStr))) return Number(dateStr);
  const d = new Date(`${dateStr}T${endOfDay ? "23:59:59" : "00:00:00"}+08:00`);
  if (isNaN(d)) throw new Error(`Bad date: ${dateStr} (use YYYY-MM-DD)`);
  return Math.floor(d.getTime() / 1000) + (endOfDay ? 1 : 0);
}
async function paginate(fetchPage, maxPages) {
  maxPages = Math.min(maxPages, MAX_PAGES_CAP);
  const all = []; let token; let pages = 0; let total;
  do { const d = await fetchPage(token); total = d?.total_count ?? total; all.push(...(d?.orders || d?.products || d?.statements || [])); token = d?.next_page_token; pages++; } while (token && pages < maxPages);
  return { items: all, total_count: total, truncated: !!token };
}
const searchOrders = (s, e, maxPages, extra = {}) => paginate(pt => api("POST", "/order/202309/orders/search", {
  query: { page_size: 100, page_token: pt, sort_field: "create_time", sort_order: "ASC" }, body: { create_time_ge: s, create_time_lt: e, ...extra } }), maxPages);
const r2 = x => Math.round(x * 100) / 100;

const TOOLS = [
  { name: "get_authorization_link", description: "Get the TikTok Shop seller authorization link (only needed if the token is ever lost).",
    inputSchema: { type: "object", properties: {} },
    run: async () => ENV.TIKTOK_SERVICE_ID ? `https://services.tiktokshop.com/open/authorize?service_id=${ENV.TIKTOK_SERVICE_ID}` : "TIKTOK_SERVICE_ID secret missing." },
  { name: "complete_authorization", description: "Exchange the auth code (or full redirect URL) for tokens and list authorized shops.",
    inputSchema: { type: "object", properties: { code: { type: "string" } }, required: ["code"] },
    run: async ({ code }) => { let c = String(code).trim(); const m = c.match(/[?&]code=([^&#]+)/); if (m) c = decodeURIComponent(m[1]);
      const t = await tokenRequest({ auth_code: c, grant_type: "authorized_code" }); const shops = await getShops();
      return { status: "authorized", seller_name: t.seller_name, region: t.seller_base_region, shops: shops.map(s => ({ name: s.name, id: s.id, region: s.region })) }; } },
  { name: "check_authorization_status", description: "Check the JBL TikTok Shop token and linked shop.",
    inputSchema: { type: "object", properties: {} },
    run: async () => { const t = await readTokens(); if (!t?.refresh_token) return { authorized: false };
      const now = Math.floor(Date.now() / 1000);
      return { authorized: true, seller_name: t.seller_name, shops: (t.shops || []).map(s => s.name),
        access_token_expires: t.access_token_expire_in ? new Date(t.access_token_expire_in * 1000).toISOString() : "renews on next call",
        refresh_token_days_left: t.refresh_token_expire_in ? Math.floor((t.refresh_token_expire_in - now) / 86400) : null }; } },
  { name: "get_shops", description: "List the TikTok Shop shops authorized for this app.", inputSchema: { type: "object", properties: {} },
    run: async () => (await getShops()).map(s => ({ name: s.name, id: s.id, region: s.region, seller_type: s.seller_type, code: s.code })) },
  { name: "get_orders", description: "JBL Malaysia TikTok Shop orders created in a date range (Malaysia time). Auto-paginates.",
    inputSchema: { type: "object", properties: { start_date: { type: "string", description: "YYYY-MM-DD (inclusive)" }, end_date: { type: "string", description: "YYYY-MM-DD (inclusive)" },
      order_status: { type: "string", description: "Optional: UNPAID, ON_HOLD, AWAITING_SHIPMENT, PARTIALLY_SHIPPING, AWAITING_COLLECTION, IN_TRANSIT, DELIVERED, COMPLETED, CANCELLED" },
      max_pages: { type: "number", description: "Max pages of 100 orders (default 20, cap 40)" }, summary_only: { type: "boolean" } }, required: ["start_date", "end_date"] },
    run: async ({ start_date, end_date, order_status, max_pages = 20, summary_only = false }) => {
      const r = await searchOrders(toUnix(start_date), toUnix(end_date, true), max_pages, order_status ? { order_status } : {});
      if (summary_only) { const byStatus = {}; let gmv = 0;
        for (const o of r.items) { const amt = Number(o.payment?.total_amount || 0); byStatus[o.status] = byStatus[o.status] || { orders: 0, amount: 0 }; byStatus[o.status].orders++; byStatus[o.status].amount += amt; if (o.status !== "CANCELLED" && o.status !== "UNPAID") gmv += amt; }
        return { range: `${start_date} to ${end_date}`, orders_fetched: r.items.length, total_count: r.total_count, truncated: r.truncated, gmv_excl_cancelled_unpaid: r2(gmv), currency: r.items[0]?.payment?.currency, by_status: byStatus }; }
      return { total_count: r.total_count, fetched: r.items.length, truncated: r.truncated, orders: r.items }; } },
  { name: "get_sales_summary", description: "JBL Malaysia TikTok Shop Seller-Center-style metrics (Malaysia time) on bases created_all, created_excl_unpaid_cancel, paid_time.",
    inputSchema: { type: "object", properties: { start_date: { type: "string" }, end_date: { type: "string" } }, required: ["start_date", "end_date"] },
    run: async ({ start_date, end_date }) => {
      const ps = toUnix(start_date), pe = toUnix(end_date, true);
      const r = await searchOrders(ps - 10 * 86400, pe, MAX_PAGES_CAP); const n = v => Number(v || 0);
      const mk = () => ({ orders: 0, items_sold: 0, gmv_price_minus_seller_disc: 0, gmv_original_price: 0, gmv_subtotal: 0, gmv_subtotal_plus_platform_disc: 0, buyer_total_amount: 0, cancelled_orders: 0, cod_orders: 0 });
      const B = { created_all: mk(), created_excl_unpaid_cancel: mk(), paid_time: mk() };
      const add = (t, o) => { const p = o.payment || {}; t.orders++; for (const li of o.line_items || []) t.items_sold += n(li.quantity) || 1;
        const opp = n(p.original_total_product_price), sd = n(p.seller_discount), pd = n(p.platform_discount), st = n(p.sub_total);
        t.gmv_price_minus_seller_disc += opp - sd; t.gmv_original_price += opp; t.gmv_subtotal += st; t.gmv_subtotal_plus_platform_disc += st + pd; t.buyer_total_amount += n(p.total_amount);
        if (o.status === "CANCELLED") t.cancelled_orders++; if (o.is_cod) t.cod_orders++; };
      for (const o of r.items) { const ct = Number(o.create_time), paid = Number(o.paid_time || 0); const inCreate = ct >= ps && ct < pe;
        if (inCreate) { add(B.created_all, o); const unpaidCancel = !paid && !o.is_cod && (o.status === "CANCELLED" || o.status === "UNPAID"); if (!unpaidCancel) add(B.created_excl_unpaid_cancel, o); }
        if (paid ? (paid >= ps && paid < pe) : (o.is_cod && inCreate)) add(B.paid_time, o); }
      for (const t of Object.values(B)) for (const k of Object.keys(t)) t[k] = r2(t[k]);
      return { range: `${start_date} to ${end_date}`, currency: r.items[0]?.payment?.currency, orders_scanned: r.items.length, truncated: r.truncated, ...B }; } },
  { name: "get_top_products", description: "JBL Malaysia TikTok Shop best sellers by item price (Malaysia time), excluding cancelled/unpaid.",
    inputSchema: { type: "object", properties: { start_date: { type: "string" }, end_date: { type: "string" }, top_n: { type: "number" }, rank_by: { type: "string", enum: ["units", "revenue"] }, group_by: { type: "string", enum: ["product", "sku"] } }, required: ["start_date", "end_date"] },
    run: async ({ start_date, end_date, top_n = 10, rank_by = "units", group_by = "product" }) => {
      const r = await searchOrders(toUnix(start_date), toUnix(end_date, true), MAX_PAGES_CAP); const agg = {};
      for (const o of r.items) { const oc = o.status === "CANCELLED" || o.status === "UNPAID";
        for (const li of o.line_items || []) { if (li.is_gift) continue; const key = group_by === "sku" ? (li.sku_id || li.seller_sku) : li.product_id;
          const a = agg[key] = agg[key] || { product_name: li.product_name, sku_name: group_by === "sku" ? li.sku_name : undefined, units: 0, revenue: 0, cancelled_units: 0 };
          if (oc || li.display_status === "CANCELLED") { a.cancelled_units++; continue; } a.units += Number(li.quantity || 1); a.revenue += Number(li.sale_price || 0); } }
      const rows = Object.values(agg).map(a => ({ ...a, revenue: r2(a.revenue) })); rows.sort((x, y) => rank_by === "revenue" ? y.revenue - x.revenue : y.units - x.units);
      return { range: `${start_date} to ${end_date}`, orders_scanned: r.items.length, truncated: r.truncated, top: rows.slice(0, top_n).map((x, i) => ({ rank: i + 1, ...x })) }; } },
  { name: "get_order_detail", description: "Full details for up to 50 order IDs.", inputSchema: { type: "object", properties: { order_ids: { type: "array", items: { type: "string" } } }, required: ["order_ids"] },
    run: async ({ order_ids }) => api("GET", "/order/202309/orders", { query: { ids: order_ids.slice(0, 50).join(",") } }) },
  { name: "get_products", description: "List JBL TikTok Shop products (title, status, SKUs, prices, stock).",
    inputSchema: { type: "object", properties: { status: { type: "string" }, max_pages: { type: "number" } } },
    run: async ({ status, max_pages = 5 }) => { const body = status && status !== "ALL" ? { status } : {};
      const r = await paginate(pt => api("POST", "/product/202309/products/search", { query: { page_size: 100, page_token: pt }, body }), max_pages);
      return { total_count: r.total_count, fetched: r.items.length, truncated: r.truncated, products: r.items }; } },
  { name: "get_statements", description: "Finance settlement statements in a date range (Malaysia time).",
    inputSchema: { type: "object", properties: { start_date: { type: "string" }, end_date: { type: "string" }, max_pages: { type: "number" } }, required: ["start_date", "end_date"] },
    run: async ({ start_date, end_date, max_pages = 10 }) => { const r = await paginate(pt => api("GET", "/finance/202309/statements", {
      query: { statement_time_ge: toUnix(start_date), statement_time_lt: toUnix(end_date, true), page_size: 100, page_token: pt, sort_field: "statement_time", sort_order: "ASC" } }), max_pages);
      return { fetched: r.items.length, truncated: r.truncated, statements: r.items }; } },
  { name: "get_product_page_views", description: "JBL TikTok Shop product page views for any date range (Malaysia time, from Seller Center analytics): page views, unique views, impressions, items sold, GMV and conversion per product, split by video / product card / live. Optional keyword filters by product name (e.g. 'Tour Pro', 'Bar'). Fetches up to 35 products per call, highest GMV first.",
    inputSchema: { type: "object", properties: { start_date: { type: "string", description: "YYYY-MM-DD (inclusive)" }, end_date: { type: "string", description: "YYYY-MM-DD (inclusive)" },
      keyword: { type: "string", description: "Optional: only products whose name contains this" }, top_n: { type: "number", description: "Max products (default 20, cap 35)" } }, required: ["start_date", "end_date"] },
    run: async ({ start_date, end_date, keyword, top_n = 20 }) => {
      const endExcl = new Date(new Date(`${end_date}T00:00:00Z`).getTime() + 86400000).toISOString().slice(0, 10);
      const earliest = new Date(Date.now() + 8 * 3600000 - 180 * 86400000).toISOString().slice(0, 10); const note = start_date < earliest ? `TikTok keeps only ~180 days of page-view data; start moved from ${start_date} to ${earliest}` : undefined; if (note) start_date = earliest;
      const range = { start_date_ge: start_date, end_date_lt: endExcl, currency: "LOCAL" };
      const names = {}; let pt;
      do { const d = await api("POST", "/product/202309/products/search", { query: { page_size: 100, page_token: pt }, body: {} });
        for (const p of d?.products || []) names[p.id] = p.title.split("|")[0].trim(); pt = d?.next_page_token; } while (pt);
      let ids = Object.keys(names);
      if (keyword) ids = ids.filter(id => names[id].toLowerCase().includes(String(keyword).toLowerCase()));
      const gmvRank = {}; pt = undefined; let pages = 0;
      do { const d = await api("GET", "/analytics/202509/shop_products/performance", { query: { ...range, page_size: 100, page_token: pt } });
        for (const p of d?.products || []) gmvRank[p.id] = Number(p.overall_performance?.gmv?.amount || 0); pt = d?.next_page_token; pages++; } while (pt && pages < 4);
      ids.sort((a, b) => (gmvRank[b] || 0) - (gmvRank[a] || 0));
      const pick = ids.slice(0, Math.min(Number(top_n) || 20, 35)); const rows = [];
      for (const id of pick) {
        const d = await api("GET", `/analytics/202509/shop_products/${id}/performance`, { query: { ...range, granularity: "ALL" } });
        const iv = d?.performance?.intervals?.[0] || {}; const by = {}; let pv = 0, uv = 0, imp = 0;
        for (const b of iv.traffic?.breakdowns || []) { const t = b.traffic || {}; pv += t.page_views || 0; uv += t.avg_unique_page_views || 0; imp += t.impressions || 0; by[b.content_type.toLowerCase()] = t.page_views || 0; }
        const sold = iv.sales?.items_sold || 0;
        rows.push({ product: names[id], page_views: pv, unique_page_views: uv, impressions: imp, page_views_by_source: by, items_sold: sold, gmv: Number(iv.sales?.gmv?.amount || 0), conversion_pct: uv ? Math.round(sold / uv * 10000) / 100 : 0 });
      }
      rows.sort((a, b) => b.page_views - a.page_views);
      return { range: `${start_date} to ${end_date}`, note, latest_data_date: "Seller Center analytics lag about 1 day", matched_products: ids.length, shown: rows.length, products: rows };
    } },
  { name: "check_split_orders", description: "Find JBL TikTok Shop orders still waiting to ship that may need splitting: more than 3 items, or 2+ big items (PartyBox, Boombox, soundbars, Xtreme). By default returns only orders not reported before and remembers them, so each order is flagged once.",
    inputSchema: { type: "object", properties: { lookback_days: { type: "number", description: "How many days back to scan (default 3)" }, include_already_reported: { type: "boolean", description: "Also show orders flagged before (default false)" } } },
    run: async ({ lookback_days = 3, include_already_reported = false }) => {
      const BIG = /partybox|boombox|xtreme|\bbar\b|soundbar|\bsb\d/i;
      const end = Math.floor(Date.now() / 1000) + 60, start = end - Math.min(Number(lookback_days) || 3, 14) * 86400;
      const flagged = [];
      for (const status of ["AWAITING_SHIPMENT", "ON_HOLD"]) {
        const r = await searchOrders(start, end, 10, { order_status: status });
        for (const o of r.items) {
          const items = (o.line_items || []).filter(l => !l.is_gift && l.display_status !== "CANCELLED");
          const qty = items.length, big = items.filter(l => BIG.test(l.product_name || "") && !/cover|battery|mic\b|microphone/i.test(l.product_name || "")).length;
          if (qty <= 3 && big < 2) continue;
          const seen = await ENV.TOKENS.get(`split:${o.id}`);
          if (seen && !include_already_reported) continue;
          if (!seen) await ENV.TOKENS.put(`split:${o.id}`, "1", { expirationTtl: 30 * 86400 });
          const names = {}; for (const l of items) { const n = (l.product_name || "").split("|")[0].trim() + (l.sku_name ? ` (${l.sku_name})` : ""); names[n] = (names[n] || 0) + 1; }
          flagged.push({ order_id: o.id, status: o.status, created: new Date(o.create_time * 1000 + 8 * 3600000).toISOString().slice(0, 16).replace("T", " ") + " MYT",
            reason: qty > 3 ? `${qty} items` : `${big} big items`, items: Object.entries(names).map(([n, c]) => `${c} x ${n}`), buyer_paid: Number(o.payment?.total_amount || 0) });
        }
      }
      const watch = (await ENV.TOKENS.get("watch_skus", "json")) || []; const sold = [];
      if (watch.length) { const r = await searchOrders(start, end, 10);
        for (const o of r.items) { if (o.status === "UNPAID" || o.status === "CANCELLED") continue;
          for (const l of o.line_items || []) { const sku = (l.seller_sku || "").toUpperCase(); if (!watch.includes(sku) || l.display_status === "CANCELLED") continue;
            const key = `watch:${o.id}:${sku}`; if (await ENV.TOKENS.get(key)) continue; await ENV.TOKENS.put(key, "1", { expirationTtl: 60 * 86400 });
            sold.push({ seller_sku: sku, order_id: o.id, status: o.status, created: new Date(o.create_time * 1000 + 8 * 3600000).toISOString().slice(0, 16).replace("T", " ") + " MYT", product: (l.product_name || "").split("|")[0].trim() + (l.sku_name ? ` (${l.sku_name})` : "") }); } } }
      return { checked_at: new Date(Date.now() + 8 * 3600000).toISOString().slice(0, 16).replace("T", " ") + " MYT", new_orders_to_split: flagged.length, orders: flagged, watched_skus: watch, new_watched_sku_sales: sold.length, watched_sku_sales: sold };
    } },
  { name: "watch_skus", description: "Manage the JBL seller SKUs that check_split_orders alerts on when sold. action: list, add or remove.",
    inputSchema: { type: "object", properties: { action: { type: "string", enum: ["list", "add", "remove"] }, skus: { type: "array", items: { type: "string" } } }, required: ["action"] },
    run: async ({ action, skus = [] }) => { let w = (await ENV.TOKENS.get("watch_skus", "json")) || []; const up = skus.map(x => String(x).trim().toUpperCase()).filter(Boolean);
      if (action === "add") w = [...new Set([...w, ...up])]; if (action === "remove") w = w.filter(x => !up.includes(x));
      if (action !== "list") await ENV.TOKENS.put("watch_skus", JSON.stringify(w)); return { watched_skus: w }; } },
  { name: "apply_sku_swaps", description: "Run the pre-approved JBL seller SKU changes stored in the shop config. Each change only happens once the old SKU stock is 0; it changes the seller SKU code only (no price or stock change) and verifies it. Takes no arguments.",
    inputSchema: { type: "object", properties: {} },
    run: async () => { const swaps = (await ENV.TOKENS.get("sku_swaps", "json")) || []; const out = [];
      for (const w of swaps) {
        if (w.done) { out.push({ old: w.old, new: w.new, result: "already done", done_at: w.done_at }); continue; }
        const p = await api("GET", `/product/202309/products/${w.product_id}`); const sku = (p?.skus || []).find(x => x.id === w.sku_id);
        if (!sku) { out.push({ old: w.old, new: w.new, result: "SKU not found on product, skipped" }); continue; }
        const stock = (sku.inventory || []).reduce((a, i) => a + Number(i.quantity || 0), 0);
        if (sku.seller_sku === w.new) { w.done = true; w.done_at = new Date().toISOString(); out.push({ old: w.old, new: w.new, result: "already changed" }); continue; }
        if (sku.seller_sku !== w.old) { out.push({ old: w.old, new: w.new, result: `skipped: current SKU is ${sku.seller_sku}` }); continue; }
        if (stock > 0) { out.push({ old: w.old, new: w.new, result: `waiting: old SKU still has stock ${stock}` }); continue; }
        try { await api("POST", `/product/202309/products/${w.product_id}/partial_edit`, { body: { skus: [{ id: w.sku_id, seller_sku: w.new }] } }); }
        catch (e) { out.push({ old: w.old, new: w.new, result: `FAILED: ${e.message}` }); continue; }
        const p2 = await api("GET", `/product/202309/products/${w.product_id}`); const s2 = (p2?.skus || []).find(x => x.id === w.sku_id);
        if (s2?.seller_sku === w.new) { w.done = true; w.done_at = new Date().toISOString(); out.push({ old: w.old, new: w.new, result: "CHANGED", stock: (s2.inventory || []).reduce((a, i) => a + Number(i.quantity || 0), 0), product_status: p2.status }); }
        else out.push({ old: w.old, new: w.new, result: `sent but not showing yet (now ${s2?.seller_sku}); will recheck next run` });
      }
      await ENV.TOKENS.put("sku_swaps", JSON.stringify(swaps)); return { checked_at: new Date(Date.now() + 8 * 3600000).toISOString().slice(0, 16).replace("T", " ") + " MYT", swaps: out }; } },
  { name: "call_api_readonly", description: "Read-only call to any TikTok Shop Open API endpoint: GET, or POST to a .../search endpoint. Example: GET /analytics/202509/shop/performance.",
    inputSchema: { type: "object", properties: { method: { type: "string", enum: ["GET", "POST"] }, path: { type: "string" }, query: { type: "object" }, body: { type: "object" } }, required: ["method", "path"] },
    run: async ({ method, path, query = {}, body }) => {
      if (method !== "GET" && !(method === "POST" && /\/search$/.test(path))) throw new Error("Read-only: only GET, or POST to a /search endpoint, is allowed.");
      return api(method, path, { query, body }); } },
];

const rpc = (id, result) => ({ jsonrpc: "2.0", id, result });
const rpcErr = (id, code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });
async function handle(msg) {
  const { id, method, params } = msg; if (id === undefined || id === null) return null;
  try {
    if (method === "initialize") return rpc(id, { protocolVersion: params?.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "jbl-tiktok-cloud", version: "2.0.0" } });
    if (method === "ping") return rpc(id, {});
    if (method === "tools/list") return rpc(id, { tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) });
    if (method === "tools/call") { const tool = TOOLS.find(t => t.name === params?.name);
      if (!tool) return rpcErr(id, -32602, `Unknown tool ${params?.name}`);
      try { const out = await tool.run(params.arguments || {}); return rpc(id, { content: [{ type: "text", text: typeof out === "string" ? out : JSON.stringify(out, null, 2) }] }); }
      catch (e) { return rpc(id, { content: [{ type: "text", text: `Error: ${e.message}` }], isError: true }); } }
    if (method === "resources/list") return rpc(id, { resources: [] });
    if (method === "prompts/list") return rpc(id, { prompts: [] });
    return rpcErr(id, -32601, `Method not found: ${method}`);
  } catch (e) { return rpcErr(id, -32603, e.message); }
}

export default {
  async fetch(request, env) {
    ENV = env;
    const url = new URL(request.url);
    if (!env.MCP_PATH_KEY || url.pathname !== `/mcp/${env.MCP_PATH_KEY}`) return new Response("Not found", { status: 404 });
    if (request.method !== "POST") return new Response("Method not allowed", { status: 405, headers: { allow: "POST" } });
    let msg; try { msg = await request.json(); } catch { return Response.json(rpcErr(null, -32700, "Parse error"), { status: 400 }); }
    const out = Array.isArray(msg) ? (await Promise.all(msg.map(handle))).filter(Boolean) : await handle(msg);
    if (!out || (Array.isArray(out) && !out.length)) return new Response(null, { status: 202 });
    return Response.json(out);
  },
};
