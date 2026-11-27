// Minimal NimbusPost v2 API client (Node 18+, no dependencies).
// Auth: x-api-key / x-api-secret headers, read from .env.
import { readFileSync, existsSync } from "node:fs";

const BASE_URL = "https://api-v2.nimbuspost.com/v2";

function loadEnv(path = new URL("./.env", import.meta.url)) {
  if (!existsSync(path)) return;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const m = line.match(/^\s*([\w.]+)\s*=\s*(.*)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2];
  }
}
loadEnv();

export class NimbusPostError extends Error {
  constructor(status, body) {
    super(body?.error?.detail || body?.message || `HTTP ${status}`);
    this.status = status;
    this.body = body;
  }
}

export class NimbusPost {
  constructor({
    apiKey = process.env.NIMBUSPOST_API_KEY,
    apiSecret = process.env.NIMBUSPOST_API_SECRET,
    baseUrl = BASE_URL,
  } = {}) {
    if (!apiKey || !apiSecret) throw new Error("Set NIMBUSPOST_API_KEY and NIMBUSPOST_API_SECRET in .env");
    this.apiKey = apiKey;
    this.apiSecret = apiSecret;
    this.baseUrl = baseUrl;
  }

  // Generic call: use this for any endpoint not wrapped below.
  async request(method, path, { query, body } = {}) {
    const url = new URL(this.baseUrl + path);
    for (const [k, v] of Object.entries(query || {})) if (v != null) url.searchParams.set(k, v);
    const res = await fetch(url, {
      method,
      headers: {
        "x-api-key": this.apiKey,
        "x-api-secret": this.apiSecret,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { message: text }; }
    if (!res.ok || data.success === false) throw new NimbusPostError(res.status, data);
    return data.data;
  }

  // Verified endpoints
  getCouriers() { return this.request("GET", "/couriers"); }
  getWarehouses() { return this.request("GET", "/warehouses"); }
  getOrders(query = {}) { return this.request("GET", "/orders", { query }); }
}
