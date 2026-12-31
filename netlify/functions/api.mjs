import { getStore } from "@netlify/blobs";
import { createSHA256 } from "hash-wasm";
import { randomBytes, scryptSync, createHash, timingSafeEqual } from "node:crypto";
export const config = { path: "/api/*" };
const CHUNK = 3 * 1024 * 1024, MAX = 300 * 1024 * 1024;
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
  let user = token ? (await get("tok/" + sha(token)))?.u : null;
  if (user && (await get("ban/" + user.toLowerCase()) || !(await get("user/" + user.toLowerCase())))) user = null;
  const admin = !!user && user === process.env.ADMIN_USER;
  const wipe = async p => { const all = await keys(p); for (let i = 0; i < all.length; i += 20) await Promise.all(all.slice(i, i + 20).map(k => db.delete(k))); };
  const files = async f => { await wipe(`file/${f}/`); await wipe(`img/${f}/`); };
  const remove = async a => { await files(a.fid || a.id); await db.delete("pick/" + a.id); await db.delete("coll/" + a.id); for (const p of ["rev", "dl", "rep"]) await wipe(`${p}/${a.id}/`); await db.delete("app/" + a.id); };
  if (op === "avatar" && !post) {
    const d = /^[A-Za-z0-9_.-]{3,16}$/.test(id) && await db.get("av/" + id.toLowerCase(), { type: "arrayBuffer" });
    return d ? new Response(d) : fail("Not found", 404);
  }
  if (op === "bio" && !post) return json({ text: (await get("bio/" + String(id).toLowerCase()))?.text || "" });
  if (id && !/^[a-f0-9]{16}$/.test(id)) return fail("Bad id");
  if (post && (op === "register" || op === "login")) {
    const { u = "", p = "" } = await req.json();
    if (!/^[A-Za-z0-9_.-]{3,16}$/.test(u)) return fail("Name: 3-16 letters, digits, _ . -");
    if (p.length < 6 || p.length > 100) return fail("Password: at least 6 characters");
    const key = "user/" + u.toLowerCase();
    if (op === "register" && await get(key)) return fail("Name already taken");
    const fk = "fails/" + u.toLowerCase(), f = await get(fk), recent = f && Date.now() - f.t < 900000 ? f : { n: 0, t: Date.now() };
    if (op === "login" && recent.n >= 5) return fail("Too many attempts, wait 15 minutes", 429);
    if (op === "register") {
      const salt = randomBytes(16).toString("hex");
      const r = await db.setJSON(key, { u, salt, h: scryptSync(p, salt, 32).toString("hex") }, { onlyIfNew: true });
      if (r && r.modified === false) return fail("Name already taken");
    }
    const a = await get(key);
    if (await get("ban/" + u.toLowerCase())) return fail("Account banned", 403);
    if (!a || !timingSafeEqual(Buffer.from(a.h, "hex"), scryptSync(p, a.salt, 32))) { await db.setJSON(fk, { n: recent.n + 1, t: recent.t }); return fail("Wrong name or password", 401); }
    await db.delete(fk);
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
      if (admin) a.reports = (await keys(`rep/${a.id}/`)).length;
      a.verified = a.dev === process.env.ADMIN_USER;
      a.pick = !!(await get("pick/" + a.id));
      a.week = (await keys(`wk/${Math.floor(Date.now() / 6048e5)}/${a.id}/`)).length;
      a.followers = (await keys(`follow/${a.dev.toLowerCase()}/`)).length;
      a.col = (await get("coll/" + a.id))?.t || "";
      a.reviews = r.length; a.stars = r.length ? r.reduce((s, x) => s + x.stars, 0) / r.length : 0;
      out.push(a);
    }
    return json(out.sort((a, b) => b.time - a.time));
  }
  const app = id ? await get("app/" + id) : null;
  if (op === "file") {
    if (!app || !/^\d{1,2}$/.test(n)) return fail("Not found", 404);
    const data = await db.get(`file/${app.fid || id}/${n}`, { type: "arrayBuffer" });
    return data ? new Response(data) : fail("Not found", 404);
  }
  if (op === "img") {
    if (!post) { const d = app && /^[0-4]$/.test(n) && await db.get(`img/${app.fid || id}/${n}`, { type: "arrayBuffer" }); return d ? new Response(d) : fail("Not found", 404); }
  }
  if (op === "download" && post && app) { const ip = sha(context.ip || "?"); await db.set(`dl/${id}/${ip}`, "1"); await db.set(`wk/${Math.floor(Date.now() / 6048e5)}/${id}/${ip}`, "1"); return json({}); }
  if (op === "reviews") return json(await Promise.all((await keys(`rev/${id}/`)).map(get)));
  if (!user) return fail("Log in first", 401);
  if (op === "avatar" && post) {
    const d = await req.arrayBuffer();
    if (d.byteLength > 204800) return fail("Picture too big");
    await db.set("av/" + user.toLowerCase(), d);
    return json({});
  }
  if ((op === "edit" || op === "editimg" || op === "reply") && post) {
    if (app?.dev !== user) return fail("Not yours", 403);
    if (op === "editimg") {
      const d = await req.arrayBuffer();
      if (!/^[1-4]$/.test(n) || d.byteLength > 1048576) return fail("Bad image");
      await db.set(`img/${app.fid || id}/${n}`, d);
    } else if (op === "edit") {
      const { name = "", desc = "", cat = "Other", shots } = await req.json();
      if (!name.trim() || name.length > 16) return fail("App name: 1-16 characters");
      await db.setJSON("app/" + id, { ...app, name: name.trim(), desc: String(desc).slice(0, 2000), cat: String(cat).slice(0, 12), shots: [1, 2, 3, 4].includes(shots) ? shots : app.shots, v: Date.now() });
    } else {
      const { u = "", text = "" } = await req.json();
      const k = `rev/${id}/${String(u).toLowerCase()}`, r = await get(k);
      if (!r) return fail("No such review");
      await db.setJSON(k, { ...r, reply: String(text).slice(0, 300) });
    }
    return json({});
  }
  if (op === "bio" && post) { const { text = "" } = await req.json(); await db.setJSON("bio/" + user.toLowerCase(), { text: String(text).slice(0, 200) }); return json({}); }
  if (op === "admin" && admin) return json({ banned: (await keys("ban/")).map(k => k.slice(4)) });
  if (op === "unban" && post && admin) { const { u = "" } = await req.json(); await db.delete("ban/" + String(u).toLowerCase()); return json({}); }
  if (op === "pick" && post && admin && app) { if (await get("pick/" + id)) await db.delete("pick/" + id); else await db.setJSON("pick/" + id, 1); return json({}); }
  if (op === "follow" && post) {
    const { u = "", on } = await req.json();
    if (!/^[A-Za-z0-9_.-]{3,16}$/.test(u)) return fail("Bad name");
    const k = `follow/${u.toLowerCase()}/${user.toLowerCase()}`;
    if (on) await db.set(k, "1"); else await db.delete(k);
    return json({});
  }
  if (op === "comment" && post && app) {
    const { u = "", text = "" } = await req.json();
    const k = `rev/${id}/${String(u).toLowerCase()}`, r = await get(k);
    if (!r || !String(text).trim()) return fail("Empty comment");
    await db.setJSON(k, { ...r, comments: [...(r.comments || []), { user, text: String(text).slice(0, 200) }].slice(-20) });
    return json({});
  }
  if (op === "collect" && post && admin && app) {
    const { t = "" } = await req.json();
    if (t) await db.setJSON("coll/" + id, { t: String(t).slice(0, 30) }); else await db.delete("coll/" + id);
    return json({});
  }
  if (op === "me") return json({ admin });
  if (op === "report" && post && app) { await db.setJSON(`rep/${id}/${user.toLowerCase()}`, 1); return json({}); }
  if (op === "ban" && post && admin) {
    const { u = "" } = await req.json();
    if (u === user || !/^[A-Za-z0-9_.-]{3,16}$/.test(u)) return fail("Bad name");
    await db.setJSON("ban/" + u.toLowerCase(), 1);
    for (const k of await keys("app/")) { const a = await get(k); if (a?.dev === u) await remove(a); }
    return json({});
  }
  if ((op === "password" || op === "delaccount") && post) {
    const { old = "", p = "" } = await req.json();
    const key = "user/" + user.toLowerCase(), acc = await get(key);
    if (scryptSync(old, acc.salt, 32).toString("hex") !== acc.h) return fail("Wrong password", 403);
    if (op === "password") {
      if (p.length < 6 || p.length > 100) return fail("Password: at least 6 characters");
      await db.setJSON(key, { ...acc, h: scryptSync(p, acc.salt, 32).toString("hex") });
    } else {
      if (admin) return fail("The admin account cannot be deleted");
      for (const k of await keys("app/")) { const a = await get(k); if (a?.dev === user) await remove(a); }
      await db.delete(key);
      await db.delete("av/" + user.toLowerCase());
    }
    return json({});
  }
  if (op === "review" && post && app) {
    const { stars, text = "" } = await req.json();
    if (![1, 2, 3, 4, 5].includes(stars)) return fail("Pick 1-5 stars");
    await db.setJSON(`rev/${id}/${user.toLowerCase()}`, { user, stars, text: String(text).slice(0, 300) });
    return json({});
  }
  if (op === "start" && post) {
    const { name = "", desc = "", ver = "", size, notes = "", pkg = "", code = 0, cat = "Other" } = await req.json();
    if (!name.trim() || name.length > 16) return fail("App name: 1-16 characters");
    if (!Number.isInteger(size) || size < 1024 || size > MAX) return fail("APK must be 1 KB to 300 MB");
    const day = new Date().toISOString().slice(0, 10);
    let slot = false;
    for (let i = 0; i < 10 && !slot; i++) {
      const r = await db.set(`quota/${user.toLowerCase()}/${day}/${i}`, "1", { onlyIfNew: true });
      slot = !r || r.modified !== false;
    }
    if (!slot) return fail("Daily limit: 10 apps", 429);
    const newId = randomBytes(8).toString("hex");
    let appId = newId;
    for (const k of await keys("app/")) { const a = await get(k); if (a?.dev === user && pkg && a.pkg === pkg) appId = a.id; }
    await db.setJSON("pending/" + newId, { id: appId, fid: newId, notes: String(notes).slice(0, 500), pkg: String(pkg).slice(0, 200), code: +code || 0, cat: String(cat).slice(0, 12), name: name.trim(), desc: String(desc).slice(0, 2000), ver: String(ver).slice(0, 30), size, dev: user });
    return json({ id: newId });
  }
  const pend = id ? await get("pending/" + id) : null;
  if (op === "chunk" && post) {
    if (pend?.dev !== user || !/^\d{1,2}$/.test(n) || +n >= Math.ceil(pend.size / CHUNK)) return fail("Bad upload", 403);
    const data = await req.arrayBuffer();
    if (data.byteLength > CHUNK) return fail("Chunk too big");
    const st = (await get("state/" + id)) || { next: 0, total: 0 };
    if (+n < st.next) return json({});
    if (+n !== st.next) return fail("Wrong chunk order");
    const h = await createSHA256(); if (st.h) h.load(Buffer.from(st.h, "base64")); else h.init();
    const bytes = new Uint8Array(data);
    if (+n === 0 && (bytes[0] !== 80 || bytes[1] !== 75)) return fail("Not an APK");
    h.update(bytes);
    await db.set(`file/${id}/${+n}`, data);
    await db.setJSON("state/" + id, { next: st.next + 1, total: st.total + data.byteLength, h: Buffer.from(h.save()).toString("base64") });
    return json({});
  }
  if (op === "img" && post) {
    const data = await req.arrayBuffer();
    if (pend?.dev !== user || !/^[0-4]$/.test(n) || data.byteLength > 1048576) return fail("Bad image", 403);
    await db.set(`img/${id}/${n}`, data);
    return json({});
  }
  if (op === "finish" && post) {
    if (pend?.dev !== user) return fail("Bad upload", 403);
    const st = await get("state/" + id);
    if (!st) return fail("Broken upload");
    const total = st.total, hash = await createSHA256(); hash.load(Buffer.from(st.h, "base64"));
    if (total !== pend.size) return fail("Size mismatch");
    const before = await get("app/" + pend.id);
    if (before) await files(before.fid || before.id);
    const shots = (await keys(`img/${id}/`)).filter(k => !k.endsWith("/0")).length;
    const history = [{ ver: pend.ver, notes: pend.notes, time: Date.now() }, ...(before?.history || [])].slice(0, 10);
    await db.setJSON("app/" + pend.id, { ...pend, history, sha: hash.digest("hex"), shots, chunks: Math.ceil(total / CHUNK), time: Date.now() });
    await db.delete("pending/" + id);
    await db.delete("state/" + id);
    return json({});
  }
  if (op === "delete" && post && app) {
    if (app.dev !== user && user !== process.env.ADMIN_USER) return fail("Not yours", 403);
    await remove(app);
    return json({});
  }
  return fail("Not found", 404);
};
