import { getStore } from "@netlify/blobs";
import { randomBytes, scryptSync, createHash, timingSafeEqual } from "node:crypto";
export const config = { path: "/api/*" };
const CHUNK = 3 * 1024 * 1024, MAX = 100 * 1024 * 1024;
const sha = s => createHash("sha256").update(s).digest("hex");
const json = (o, status = 200) => Response.json(o, { status });
const fail = (m, s = 400) => json({ error: m }, s);
export default async (req, context) => {
  const db = getStore({ name: "hydra", consistency: "strong" });
  const get = k => db.get(k, { type: "json" });
  const keys = async p => (await db.list({ prefix: p })).blobs.map(b => b.key);
  const [, , op, id, n] = new URL(req.url).pathname.split("/");
  const post = req.method === "POST";
  const token = req.headers.get("x-token");
  const user = token ? (await get("tok/" + sha(token)))?.u : null;
  if (id && !/^[a-f0-9]{16}$/.test(id)) return fail("Bad id");
  if (post && (op === "register" || op === "login")) {
    const { u = "", p = "" } = await req.json();
    if (!/^[A-Za-z0-9_.-]{3,16}$/.test(u)) return fail("Name: 3-16 letters, digits, _ . -");
    if (p.length < 6 || p.length > 100) return fail("Password: at least 6 characters");
    const key = "user/" + u.toLowerCase();
    if (op === "register") {
      const salt = randomBytes(16).toString("hex");
      const r = await db.setJSON(key, { u, salt, h: scryptSync(p, salt, 32).toString("hex") }, { onlyIfNew: true });
      if (r && r.modified === false) return fail("Name already taken");
    }
    const a = await get(key);
    if (!a || !timingSafeEqual(Buffer.from(a.h, "hex"), scryptSync(p, a.salt, 32))) return fail("Wrong name or password", 401);
    const t = randomBytes(32).toString("hex");
    await db.setJSON("tok/" + sha(t), { u: a.u });
    return json({ token: t, user: a.u });
  }
  if (op === "apps") {
    const out = [];
    for (const k of await keys("app/")) {
      const a = await get(k); if (!a) continue;
      a.downloads = (await keys(`dl/${a.id}/`)).length;
      const r = await Promise.all((await keys(`rev/${a.id}/`)).map(get));
      a.reviews = r.length; a.stars = r.length ? r.reduce((s, x) => s + x.stars, 0) / r.length : 0;
      out.push(a);
    }
    return json(out.sort((a, b) => b.time - a.time));
  }
  const app = id ? await get("app/" + id) : null;
  if (op === "file") {
    if (!app || !/^\d{1,2}$/.test(n)) return fail("Not found", 404);
    const data = await db.get(`file/${id}/${n}`, { type: "arrayBuffer" });
    return data ? new Response(data) : fail("Not found", 404);
  }
  if (op === "download" && post && app) { await db.set(`dl/${id}/${sha(context.ip || "?")}`, "1"); return json({}); }
  if (op === "reviews") return json(await Promise.all((await keys(`rev/${id}/`)).map(get)));
  if (!user) return fail("Log in first", 401);
  if (op === "review" && post && app) {
    const { stars, text = "" } = await req.json();
    if (![1, 2, 3, 4, 5].includes(stars)) return fail("Pick 1-5 stars");
    await db.setJSON(`rev/${id}/${user.toLowerCase()}`, { user, stars, text: String(text).slice(0, 300) });
    return json({});
  }
  if (op === "start" && post) {
    const { name = "", desc = "", ver = "", size } = await req.json();
    if (!name.trim() || name.length > 16) return fail("App name: 1-16 characters");
    if (!Number.isInteger(size) || size < 1024 || size > MAX) return fail("APK must be 1 KB to 100 MB");
    const day = new Date().toISOString().slice(0, 10);
    let slot = false;
    for (let i = 0; i < 10 && !slot; i++) {
      const r = await db.set(`quota/${user.toLowerCase()}/${day}/${i}`, "1", { onlyIfNew: true });
      slot = !r || r.modified !== false;
    }
    if (!slot) return fail("Daily limit: 10 apps", 429);
    const newId = randomBytes(8).toString("hex");
    await db.setJSON("pending/" + newId, { id: newId, name: name.trim(), desc: String(desc).slice(0, 2000), ver: String(ver).slice(0, 30), size, dev: user });
    return json({ id: newId });
  }
  const pend = id ? await get("pending/" + id) : null;
  if (op === "chunk" && post) {
    if (pend?.dev !== user || !/^\d{1,2}$/.test(n) || +n >= Math.ceil(pend.size / CHUNK)) return fail("Bad upload", 403);
    const data = await req.arrayBuffer();
    if (data.byteLength > CHUNK) return fail("Chunk too big");
    await db.set(`file/${id}/${+n}`, data);
    return json({});
  }
  if (op === "finish" && post) {
    if (pend?.dev !== user) return fail("Bad upload", 403);
    let total = 0;
    for (let i = 0; i < Math.ceil(pend.size / CHUNK); i++) {
      const d = await db.get(`file/${id}/${i}`, { type: "arrayBuffer" });
      if (!d || (i === 0 && Buffer.from(d).toString("latin1", 0, 2) !== "PK")) return fail("Broken upload");
      total += d.byteLength;
    }
    if (total !== pend.size) return fail("Size mismatch");
    await db.setJSON("app/" + id, { ...pend, chunks: Math.ceil(total / CHUNK), time: Date.now() });
    await db.delete("pending/" + id);
    return json({});
  }
  if (op === "delete" && post && app) {
    if (app.dev !== user && user !== process.env.ADMIN_USER) return fail("Not yours", 403);
    for (const p of [`file/${id}/`, `rev/${id}/`, `dl/${id}/`]) for (const k of await keys(p)) await db.delete(k);
    await db.delete("app/" + id);
    return json({});
  }
  return fail("Not found", 404);
};
