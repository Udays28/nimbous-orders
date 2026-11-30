// Order status portal for the sales team.
// The NimbusPost API key/secret stay on this server; the browser only sees trimmed order data.
// Run: node server.js   (needs NIMBUSPOST_API_KEY, NIMBUSPOST_API_SECRET, TEAM_PASSCODE in .env)
import http from "node:http";
import os from "node:os";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { NimbusPost, NimbusPostError } from "./nimbuspost.js";

const PORT = Number(process.env.PORT) || 3000;
const PASSCODE = process.env.TEAM_PASSCODE;
if (!PASSCODE) throw new Error("Set TEAM_PASSCODE in .env");
const SESSION_SECRET = crypto.createHash("sha256").update("np:" + PASSCODE + (process.env.SESSION_SECRET || process.env.NIMBUSPOST_API_SECRET)).digest("hex");
const SESSION_DAYS = 30;

const np = new NimbusPost();
const PAGE = readFileSync(new URL("./public/index.html", import.meta.url));

// ---------- auth (signed cookie, no database) ----------
const sign = (v) => crypto.createHmac("sha256", SESSION_SECRET).update(v).digest("base64url");
function makeSession() {
  const exp = String(Date.now() + SESSION_DAYS * 864e5);
  return `${exp}.${sign(exp)}`;
}
function isAuthed(req) {
  const m = (req.headers.cookie || "").match(/(?:^|;\s*)np_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = m[1].split(".");
  if (!exp || !sig) return false;
  const good = sign(exp);
  return sig.length === good.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good)) && Number(exp) > Date.now();
}
// Login limits: 5 wrong passcodes per visitor, and 50 across everyone, per 15 minutes.
// The overall limit doesn't depend on the visitor's address, so faking addresses can't get around it.
// People already signed in are never affected.
const LOGIN_WINDOW = 15 * 60e3, MAX_PER_IP = 5, MAX_TOTAL = 50;
const failedLogins = new Map(); // ip -> {count, until}
let totalFailures = { count: 0, until: 0 };
function clientIp(req) {
  // On Render, Cloudflare sets cf-connecting-ip itself. x-forwarded-for can be sent by the visitor, so it isn't used.
  return (process.env.RENDER && req.headers["cf-connecting-ip"]) || req.socket.remoteAddress;
}
function loginBlocked(ip) {
  const now = Date.now(), f = failedLogins.get(ip);
  return (totalFailures.until > now && totalFailures.count >= MAX_TOTAL) || (!!f && f.until > now && f.count >= MAX_PER_IP);
}
function noteFailure(ip) {
  const now = Date.now();
  if (totalFailures.until <= now) {
    totalFailures = { count: 0, until: now + LOGIN_WINDOW };
    for (const [k, v] of failedLogins) if (v.until <= now) failedLogins.delete(k);
  }
  totalFailures.count++;
  const f = failedLogins.get(ip);
  failedLogins.set(ip, { count: f && f.until > now ? f.count + 1 : 1, until: now + LOGIN_WINDOW });
}

// ---------- order shaping: only what sales needs ----------
const maskPhone = (p) => { const s = String(p || ""); return s.length >= 4 ? "••••••" + s.slice(-4) : ""; };
function shape(o) {
  const s = o.shipment || {};
  const a = o.shipping_address || {};
  return {
    id: o.order_id,
    number: o.order_number,
    channel: o.channel_name,
    status: o.order_status,
    statusLabel: o.order_status_label || o.order_status,
    tab: o.status_tab,
    reason: o.latest_npr_reason || "",
    orderDate: o.order_date || o.created_at,
    updatedAt: o.updated_at,
    payment: o.payment_mode,
    total: o.total_amount,
    cod: o.order_collectable_amount,
    customer: { name: a.name, city: a.city, state: a.state, pincode: a.pincode, phone: maskPhone(a.phone) },
    items: (o.items || []).map((i) => ({ name: i.name, qty: i.qty, price: i.price })),
    shipment: s.awb ? {
      awb: s.awb,
      courier: s.courier_name,
      mode: s.courier_mode,
      edd: s.edd,
      rtoAwb: s.rto_awb || "",
      pickup: s.pickup ? { date: s.pickup.pickup_date, time: s.pickup.pickup_time } : null,
      events: {
        booked: s.created_at, picked: s.picked_at, shipped: s.shipped_at, ofd: s.ofd_at,
        delivered: s.delivered_at, rtoInitiated: s.rto_initiated_at, rtoDelivered: s.rto_delivered_at,
        cancelled: s.cancelled_at || o.cancelled_at,
      },
    } : null,
    trackingUrl: o.trackingShortUrl || o.trackingUrl || "",
  };
}

// What the browser gets: never the full phone numbers or internal search keys.
const pub = ({ phones, nameWords, keys, ...r }) => r;

// NimbusPost search is exact + case-sensitive, so try the likely spellings.
function variants(q) {
  const t = q.trim();
  const noSpace = t.replace(/\s+/g, "");
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
  const set = new Set([t, noSpace, cap(noSpace), noSpace.toUpperCase(), noSpace.toLowerCase()]);
  if (/^\d+$/.test(noSpace)) set.add("#" + noSpace);
  if (noSpace.startsWith("#")) set.add(noSpace.slice(1));
  return [...set].filter(Boolean).slice(0, 8);
}
// ---------- order store ----------
// Every order, kept in memory so we can count statuses, find problem orders, and search by
// phone/name (NimbusPost can't). Full reload every 10 min, newest 100 every 2 min.
// Order details shown to the team are always re-fetched live.
const phone10 = (p) => { const d = String(p || "").replace(/\D/g, ""); return d.length >= 10 ? d.slice(-10) : ""; };
const norm = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
const words = (s) => String(s || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const store = { byId: new Map(), byPhone: new Map(), byKey: new Map(), ready: false, building: false, builtAt: 0 };

function record(o) {
  const r = shape(o);
  r.phones = [...new Set([o.shipping_address?.phone, o.shipping_address?.phone_alt, o.billing_address?.phone].map(phone10).filter(Boolean))];
  r.nameWords = words(o.shipping_address?.name);
  r.keys = [o.order_number, o.external_order_number, o.channel_order_id, o.shipment?.awb].map(norm).filter(Boolean);
  return r;
}
function put(st, o) {
  const r = record(o);
  const old = st.byId.get(r.id);
  if (old) for (const k of old.keys) st.byKey.get(k)?.delete(old.id);
  st.byId.set(r.id, r);
  for (const p of r.phones) { if (!st.byPhone.has(p)) st.byPhone.set(p, new Set()); st.byPhone.get(p).add(r.id); }
  for (const k of r.keys) { if (!st.byKey.has(k)) st.byKey.set(k, new Set()); st.byKey.get(k).add(r.id); }
}
async function buildStore() {
  if (store.building) return;
  store.building = true;
  const t = Date.now();
  try {
    const next = { byId: new Map(), byPhone: new Map(), byKey: new Map() };
    for (let page = 1; page <= 200; page++) {
      const list = await np.getOrders({ page, limit: 500 });
      list.forEach((o) => put(store.ready ? next : store, o)); // first build fills the live store as it goes
      if (!store.ready) list.forEach((o) => put(next, o));
      if (list.length < 500) break;
    }
    Object.assign(store, next, { ready: true, builtAt: Date.now() });
    console.log(`Order store: ${store.byId.size} orders in ${((Date.now() - t) / 1000).toFixed(0)}s`);
  } catch (e) {
    console.error("Order store build failed:", e.message);
  } finally { store.building = false; }
}
async function refreshNewest() {
  if (!store.ready) return;
  try { (await np.getOrders({ page: 1, limit: 100 })).forEach((o) => put(store, o)); store.builtAt = Math.max(store.builtAt, Date.now()); }
  catch (e) { console.error("Order store refresh failed:", e.message); }
}
buildStore();
setInterval(refreshNewest, 2 * 60e3).unref();
setInterval(buildStore, 10 * 60e3).unref();

const byDateDesc = (a, b) => String(b.orderDate).localeCompare(String(a.orderDate));
const ids2recs = (ids) => [...(ids || [])].map((id) => store.byId.get(id)).filter(Boolean);

// Fetch the live version of orders we found in the store.
async function fresh(recs) {
  const out = await Promise.all(recs.map((r) =>
    np.getOrders({ search: r.number, limit: 20 }).then((l) => l.find((o) => o.order_id === r.id)).catch(() => null)));
  return out.map((o, i) => (o ? shape(o) : recs[i]));
}

// ---------- status groups ----------
const GROUPS = [
  { key: "created", label: "New", statuses: ["created"] },
  { key: "pickup_pending", label: "Pickup pending", statuses: ["pickup_pending", "pickup_failed"] },
  { key: "pickup_scheduled", label: "Pickup scheduled", statuses: ["pickup_scheduled"] },
  { key: "in_transit", label: "In transit", statuses: ["in_transit", "pickup_completed"] },
  { key: "out_for_delivery", label: "Out for delivery", statuses: ["out_for_delivery"] },
  { key: "ndr", label: "Undelivered", statuses: ["ndr"] },
  { key: "delivered", label: "Delivered", statuses: ["delivered"] },
  { key: "rto", label: "RTO", statuses: [] }, // any rto_*
  { key: "cancelled", label: "Cancelled", statuses: ["cancelled"] },
];
const groupOf = (status) => String(status).startsWith("rto") ? "rto" : (GROUPS.find((g) => g.statuses.includes(status))?.key || "other");
function counts() {
  const c = Object.fromEntries(GROUPS.map((g) => [g.key, 0]));
  for (const r of store.byId.values()) { const g = groupOf(r.status); if (g in c) c[g]++; }
  return GROUPS.map((g) => ({ key: g.key, label: g.label, count: c[g.key] }));
}

// ---------- needs attention ----------
const HOUR = 3600e3;
const days = (ms) => { const d = Math.max(1, Math.floor(ms / (24 * HOUR))); return `${d} day${d > 1 ? "s" : ""}`; };
function attentionReason(r, now = Date.now()) {
  const s = r.status;
  const since = (d) => d ? (now - new Date(d).getTime()) / HOUR : 0;
  const edd = r.shipment?.edd ? new Date(r.shipment.edd).getTime() : 0;
  if (s === "ndr") return { type: "ndr", level: 1, text: r.reason ? `Delivery failed: ${r.reason}` : "Delivery attempt failed" };
  if (s === "pickup_failed") return { type: "pickup_failed", level: 1, text: "Courier pickup failed" };
  if (s === "rto_in_transit" || s === "rto_out_for_delivery" || s === "rto_initiated") return { type: "rto", level: 2, text: "Being returned to warehouse (RTO)" };
  if (["in_transit", "pickup_completed", "out_for_delivery"].includes(s) && edd && edd < now - 24 * HOUR)
    return { type: "late", level: 2, text: `Late: expected ${days(now - edd)} ago` };
  if (s === "pickup_pending" && since(r.shipment?.events.booked || r.updatedAt) > 48) return { type: "pickup_wait", level: 3, text: `Waiting for pickup ${days(since(r.shipment?.events.booked || r.updatedAt) * HOUR)}` };
  if (s === "pickup_scheduled" && r.shipment?.pickup?.date && new Date(r.shipment.pickup.date + "T23:59:00+05:30").getTime() < now) return { type: "pickup_wait", level: 3, text: "Pickup date passed, not picked up" };
  if (s === "created" && since(r.orderDate) > 72) return { type: "not_shipped", level: 3, text: `Not shipped for ${days(since(r.orderDate) * HOUR)}` };
  return null;
}
const ATTENTION_TYPES = [
  { key: "ndr", label: "Failed delivery" }, { key: "pickup_failed", label: "Pickup failed" },
  { key: "late", label: "Late" }, { key: "rto", label: "Returning" },
  { key: "pickup_wait", label: "Pickup delayed" }, { key: "not_shipped", label: "Not shipped" },
];
function attention() {
  const out = [];
  const cutoff = Date.now() - 60 * 24 * HOUR; // ignore very old stuck orders
  for (const r of store.byId.values()) {
    if (new Date(r.orderDate).getTime() < cutoff) continue;
    const why = attentionReason(r);
    if (why) out.push({ ...r, attention: why });
  }
  return out.sort((a, b) => a.attention.level - b.attention.level || byDateDesc(a, b));
}

// ---------- customer summary (phone search) ----------
function customerSummary(recs) {
  if (!recs.length) return null;
  const n = (k) => recs.filter((r) => groupOf(r.status) === k).length;
  const delivered = n("delivered"), cancelled = n("cancelled"), rto = n("rto"), ndr = n("ndr");
  const value = recs.filter((r) => !["cancelled"].includes(r.status)).reduce((t, r) => t + (Number(r.total) || 0), 0);
  const dates = recs.map((r) => r.orderDate).filter(Boolean).sort();
  const shipped = delivered + rto;
  let risk = null;
  if (rto >= 2 || (shipped >= 2 && rto / shipped >= 0.3)) risk = { level: "high", text: `High risk: ${rto} returned order${rto > 1 ? "s" : ""}` };
  else if (rto === 1 || ndr > 0) risk = { level: "medium", text: rto ? "1 returned order before" : "Has a failed delivery" };
  return {
    name: recs.find((r) => r.customer.name)?.customer.name || "",
    city: recs.find((r) => r.customer.city)?.customer.city || "",
    orders: recs.length, delivered, cancelled, rto, inProgress: recs.length - delivered - cancelled - rto,
    value, firstOrder: dates[0], lastOrder: dates[dates.length - 1], risk,
  };
}

// ---------- search ----------
// NimbusPost search is exact + case-sensitive, so try likely spellings, then our store.
async function searchApi(q) {
  const results = await Promise.all(variants(q).map((v) => np.getOrders({ search: v, limit: 20 }).catch(() => [])));
  const byId = new Map();
  for (const list of results) for (const o of list) byId.set(o.order_id, shape(o));
  return [...byId.values()];
}
function searchName(q) {
  const qw = words(q);
  if (!qw.length || !/[a-z]/i.test(q) || q.replace(/\s/g, "").length < 3) return [];
  const out = [];
  for (const r of store.byId.values()) if (qw.every((w) => r.nameWords.some((nw) => nw.startsWith(w)))) out.push(r);
  return out.sort(byDateDesc);
}
const looksLikePhone = (q) => { const d = q.replace(/[\s\-+()]/g, ""); return /^\d{10,12}$/.test(d) && (d.length === 10 || d.startsWith("91") || d.startsWith("0")); };

// -> { orders (shaped, newest first), customer?, nameMatches? }
async function lookup(q) {
  q = String(q).trim().slice(0, 60);
  if (looksLikePhone(q)) {
    // An 11–12 digit AWB can look like a phone number, so try both.
    const recs = ids2recs(store.byPhone.get(phone10(q))).sort(byDateDesc).slice(0, 50);
    const [live, byNumber] = await Promise.all([fresh(recs), searchApi(q)]);
    const all = new Map([...byNumber, ...live].map((o) => [o.id, o]));
    const orders = [...all.values()].sort(byDateDesc);
    return { orders, customer: customerSummary(live) };
  }
  let exact = await searchApi(q);
  if (!exact.length) exact = await fresh(ids2recs(store.byKey.get(norm(q))));
  const names = searchName(q).filter((r) => !exact.some((e) => e.id === r.id)).slice(0, 50);
  return { orders: [...exact, ...names], nameMatches: names.length };
}

// ---------- tiny cache so a busy team doesn't hammer the API ----------
const cache = new Map();
async function cached(key, ttlMs, fn) {
  const c = cache.get(key);
  if (c && c.exp > Date.now()) return c.val;
  const val = await fn();
  cache.set(key, { val, exp: Date.now() + ttlMs });
  if (cache.size > 500) cache.delete(cache.keys().next().value);
  return val;
}

// ---------- http ----------
function send(res, status, body, headers = {}) {
  const isJson = typeof body !== "string" && !Buffer.isBuffer(body);
  res.writeHead(status, {
    "Content-Type": isJson ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...headers,
  });
  res.end(isJson ? JSON.stringify(body) : body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let d = "";
    req.on("data", (c) => { d += c; if (d.length > 1e4) req.destroy(); });
    req.on("end", () => { try { resolve(JSON.parse(d || "{}")); } catch { resolve({}); } });
  });
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, "http://x"); } catch { return send(res, 400, "Bad request"); } // a malformed URL must not crash the server
  const ip = clientIp(req);
  const secure = req.headers["x-forwarded-proto"] === "https";
  try {
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) return send(res, 200, PAGE);
    if (req.method === "GET" && url.pathname === "/healthz") return send(res, 200, { ok: true, store: { ready: store.ready, orders: store.byId.size } });

    if (req.method === "POST" && url.pathname === "/api/login") {
      const passcode = (await readBody(req))?.passcode;
      // Checked after the body arrives, so many simultaneous requests can't slip past the limit.
      if (loginBlocked(ip)) return send(res, 429, { error: "Too many attempts. Try again in 15 minutes." });
      const a = Buffer.from(String(passcode || "")), b = Buffer.from(PASSCODE);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) { noteFailure(ip); return send(res, 401, { error: "Wrong passcode" }); }
      failedLogins.delete(ip);
      return send(res, 200, { ok: true }, {
        "Set-Cookie": `np_session=${makeSession()}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure ? "; Secure" : ""}`,
      });
    }
    if (req.method === "POST" && url.pathname === "/api/logout") {
      return send(res, 200, { ok: true }, { "Set-Cookie": "np_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" });
    }

    if (url.pathname.startsWith("/api/")) {
      if (!isAuthed(req)) return send(res, 401, { error: "login" });

      if (url.pathname === "/api/search") {
        const q = (url.searchParams.get("q") || "").slice(0, 60);
        if (!q.trim()) return send(res, 400, { error: "Enter an order number, AWB, phone or name" });
        const r = await cached("q:" + q.trim().toLowerCase(), 30e3, () => lookup(q));
        return send(res, 200, { ...r, orders: r.orders.map(pub), loading: !store.ready });
      }
      if (url.pathname === "/api/order") {
        const rec = store.byId.get(url.searchParams.get("id") || "");
        const number = rec?.number || url.searchParams.get("number") || "";
        if (!number) return send(res, 404, { error: "Order not found" });
        const list = await np.getOrders({ search: number, limit: 20 });
        const o = list.find((x) => x.order_id === url.searchParams.get("id")) || list[0];
        if (!o) return send(res, 404, { error: "Order not found" });
        put(store, o);
        return send(res, 200, { order: pub(shape(o)) });
      }
      if (url.pathname === "/api/summary") {
        return send(res, 200, { ready: store.ready, updatedAt: store.builtAt, total: store.byId.size, groups: counts(), attention: store.ready ? attention().length : 0 });
      }
      if (url.pathname === "/api/attention") {
        if (!store.ready) return send(res, 200, { orders: [], loading: true });
        const page = Math.max(1, Number(url.searchParams.get("page")) || 1);
        const every = attention();
        const types = ATTENTION_TYPES.map((t) => ({ ...t, count: every.filter((r) => r.attention.type === t.key).length }));
        const type = url.searchParams.get("type") || "";
        const all = type ? every.filter((r) => r.attention.type === type) : every;
        return send(res, 200, { orders: all.slice((page - 1) * 30, page * 30).map(pub), total: every.length, types, hasMore: page * 30 < all.length });
      }
      if (url.pathname === "/api/recent") {
        const status = url.searchParams.get("status") || "";
        const page = Math.max(1, Math.min(500, Number(url.searchParams.get("page")) || 1));
        if (store.ready) {
          const all = [...store.byId.values()].filter((r) => !status || groupOf(r.status) === status).sort(byDateDesc);
          return send(res, 200, { orders: all.slice((page - 1) * 20, page * 20).map(pub), hasMore: page * 20 < all.length });
        }
        const orders = await cached(`r:${status}:${page}`, 60e3, () =>
          np.getOrders({ page, limit: 20, ...(status ? { status } : {}) }));
        return send(res, 200, { orders: orders.map((o) => pub(shape(o))), hasMore: orders.length === 20 });
      }
      return send(res, 404, { error: "Not found" });
    }
    send(res, 404, "Not found");
  } catch (e) {
    console.error(new Date().toISOString(), req.method, url.pathname, e.status || "", e.message);
    const msg = e instanceof NimbusPostError ? "NimbusPost is not responding right now. Try again in a minute." : "Something went wrong.";
    send(res, 502, { error: msg });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  const lan = Object.values(os.networkInterfaces()).flat().find((i) => i?.family === "IPv4" && !i.internal)?.address;
  console.log(`Order portal running:\n  This computer: http://localhost:${PORT}${lan ? `\n  Phones on same Wi-Fi: http://${lan}:${PORT}` : ""}`);
});
