import { getStore } from "@netlify/blobs";
import { createHmac, scryptSync, randomBytes, timingSafeEqual } from "node:crypto";

export const config = { path: "/api" };

const SEC = () => process.env.SESSION_SECRET || "";
const hm = (s) => createHmac("sha256", SEC()).update(s).digest("hex");
const J = (o, c = 200) => new Response(JSON.stringify(o), { status: c, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
const bad = (e, c = 400) => J({ e }, c);
const cl = (v, n) => String(v ?? "").trim().slice(0, n);

function rutOk(r) {
  r = String(r).replace(/[^0-9kK]/g, "").toUpperCase();
  if (r.length < 8 || r.length > 9) return null;
  const b = r.slice(0, -1), d = r.slice(-1);
  let s = 0, m = 2;
  for (let i = b.length - 1; i >= 0; i--) { s += b[i] * m; m = m == 7 ? 2 : m + 1; }
  const e = 11 - (s % 11);
  return (e == 11 ? "0" : e == 10 ? "K" : "" + e) == d && !/^(\d)\1+$/.test(b) ? b + "-" + d : null;
}
const tok = (id) => { const b = id + "." + (Date.now() + 7 * 864e5); return b + "." + hm(b); };
function who(req) {
  const [id, ex, sg] = (req.headers.get("authorization") || "").slice(7).split(".");
  if (!sg || +ex < Date.now()) return null;
  const a = Buffer.from(hm(id + "." + ex)), b = Buffer.from(sg);
  return a.length == b.length && timingSafeEqual(a, b) ? id : null;
}
const isAdm = (id) => (process.env.ADMIN_RUTS || "").split(",").map(rutOk).filter(Boolean).some((r) => hm("rut:" + r) == id);
const pw = (p, salt) => scryptSync(p, salt, 64).toString("hex");
const FLAGS = /(pago|dep[oó]sito|transferencia|cobro).{0,30}(adelantad|para (postular|ingresar|comenzar|empezar))|inversi[oó]n garantizada|ganancias? (f[aá]cil|asegurad)|dinero f[aá]cil|sin contrato|pir[aá]mide|trata de|escort|acompa[nñ]ante|clonad|armas|drogas?|western union|criptomoned|trabaja desde casa y gana/i;

export default async (req) => {
  if (req.method != "POST") return bad("Método no permitido", 405);
  if (SEC().length < 16) return bad("El servidor no está configurado (falta SESSION_SECRET).", 500);
  let b; try { b = await req.json(); } catch { return bad("Solicitud inválida"); }
  const st = getStore("mct"), a = b.a, uid = who(req);
  const get = (k) => st.get(k, { type: "json" }), put = (k, v) => st.setJSON(k, v);
  const all = async (p) => { const { blobs } = await st.list({ prefix: p }); return (await Promise.all(blobs.map((x) => get(x.key)))).filter(Boolean); };

  if (a == "reg") {
    const rut = rutOk(b.rut), n = cl(b.n, 80), em = cl(b.em, 100), p = String(b.pw || "");
    if (n.length < 3) return bad("Escribe tu nombre completo.");
    if (!rut) return bad("El RUT no es válido.");
    if (!/^\S+@\S+\.\S+$/.test(em)) return bad("Escribe un correo válido.");
    if (p.length < 8 || p.length > 200) return bad("La contraseña debe tener al menos 8 caracteres.");
    const id = hm("rut:" + rut);
    if (await get("u:" + id)) return bad("Ya existe una cuenta con ese RUT. Inicia sesión.", 409);
    const salt = randomBytes(16).toString("hex");
    await put("u:" + id, { id, n, em, salt, ph: pw(p, salt), ts: Date.now() });
    return J({ t: tok(id), u: { id, n, em, adm: isAdm(id) } });
  }
  if (a == "log") {
    const rut = rutOk(b.rut); if (!rut) return bad("El RUT no es válido.");
    const id = hm("rut:" + rut), f = (await get("f:" + id)) || { n: 0, until: 0 };
    if (Date.now() < f.until) return bad("Demasiados intentos. Espera 5 minutos.", 429);
    const u = await get("u:" + id), p = String(b.pw || "").slice(0, 200);
    if (u && timingSafeEqual(Buffer.from(pw(p, u.salt)), Buffer.from(u.ph))) {
      if (f.n) await put("f:" + id, { n: 0, until: 0 });
      return J({ t: tok(id), u: { id, n: u.n, em: u.em, adm: isAdm(id) } });
    }
    f.n++; if (f.n >= 5) { f.until = Date.now() + 3e5; f.n = 0; }
    await put("f:" + id, f);
    return bad("RUT o contraseña incorrectos.", 401);
  }

  if (!uid) return bad("Sesión vencida. Vuelve a entrar.", 401);
  const u = await get("u:" + uid); if (!u) return bad("Sesión inválida.", 401);
  const adm = isAdm(uid);

  if (a == "me") return J({ u: { id: uid, n: u.n, em: u.em, adm } });
  if (a == "list") {
    const ps = (await all("p:")).sort((x, y) => y.ts - x.ts);
    const strip = ({ rb, ...p }) => p;
    return J({
      posts: ps.filter((p) => p.st == "aprobado").map(strip),
      mine: ps.filter((p) => p.o == uid).map(strip),
      pend: adm ? ps.filter((p) => p.st == "pendiente" || (p.rep > 0 && p.st == "aprobado")).map(strip) : [],
    });
  }
  if (a == "post") {
    const d = b.d || {}, ty = b.ty;
    if (!["j", "s", "t", "c"].includes(ty)) return bad("Tipo inválido.");
    const mine = (await all("p:")).filter((p) => p.o == uid && p.st == "pendiente");
    if (mine.length >= 10) return bad("Tienes 10 avisos en revisión. Espera a que se aprueben.");
    const p = { id: Date.now().toString(36) + randomBytes(3).toString("hex"), ty, o: uid, by: u.n, ts: Date.now(), st: "pendiente", rep: 0 };
    const ph = String(d.ph || ""); p.ph = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(ph) && ph.length < 250000 ? ph : "";
    if (ty == "j") {
      Object.assign(p, { t: cl(d.t, 80), e: cl(d.e, 80), c: cl(d.c, 60), r: cl(d.r, 30), s: Math.max(0, Math.min(2e7, +d.s || 0)), j: cl(d.j, 20), m: cl(d.m, 20), x: Math.max(0, Math.min(40, +d.x || 0)), d: cl(d.d, 1500) });
      if (!p.t || !p.e || !p.c || p.d.length < 20) return bad("Completa cargo, empresa, comuna y una descripción de al menos 20 caracteres.");
    } else if (ty == "s") {
      Object.assign(p, { k: cl(d.k, 40), t: cl(d.t, 80), e: cl(d.e, 80), c: cl(d.c, 60), p: cl(d.p, 40), ct: cl(d.ct, 80), d: cl(d.d, 1500) });
      if (!p.t || !p.e || !p.c || !p.ct || p.d.length < 20) return bad("Completa todos los campos. La descripción debe tener al menos 20 caracteres.");
    } else if (ty == "t") {
      Object.assign(p, { t: cl(d.t, 80), k: cl(d.k, 40), c: cl(d.c, 60), b: cl(d.b, 1500), sk: cl(d.sk, 200) });
      if (!p.t || !p.c || p.b.length < 20) return bad("Completa tu oficio, comuna y una presentación de al menos 20 caracteres.");
    } else { p.t = cl(d.t, 500); if (p.t.length < 3) return bad("Escribe un mensaje."); }
    const txt = [p.t, p.e, p.d, p.b, p.sk, p.p].join(" ");
    p.fl = [...new Set(txt.match(new RegExp(FLAGS.source, "gi")) || [])].slice(0, 5);
    await put("p:" + p.id, p);
    return J({ ok: 1 });
  }
  if (a == "del") {
    const p = await get("p:" + b.id);
    if (!p || (p.o != uid && !adm)) return bad("No encontrado.", 404);
    await st.delete("p:" + b.id);
    const { blobs } = await st.list({ prefix: "a:" + b.id + ":" });
    await Promise.all(blobs.map((x) => st.delete(x.key)));
    return J({ ok: 1 });
  }
  if (a == "report") {
    const p = await get("p:" + b.id);
    if (!p || p.st != "aprobado") return bad("No encontrado.", 404);
    p.rb = p.rb || []; if (p.rb.includes(uid)) return J({ ok: 1 });
    p.rb.push(uid); p.rep = p.rb.length; await put("p:" + p.id, p);
    return J({ ok: 1 });
  }
  if (a == "mod") {
    if (!adm) return bad("Solo moderadores.", 403);
    const p = await get("p:" + b.id); if (!p) return bad("No encontrado.", 404);
    p.st = b.ok ? "aprobado" : "rechazado"; p.why = b.ok ? "" : cl(b.why, 120); p.rep = 0; p.rb = [];
    await put("p:" + p.id, p);
    return J({ ok: 1 });
  }
  if (a == "apply") {
    const p = await get("p:" + b.to);
    if (!p || p.st != "aprobado" || !["j", "s"].includes(p.ty)) return bad("Aviso no disponible.", 404);
    if (p.o == uid) return bad("No puedes postular a tu propio aviso.");
    if (await get("a:" + p.id + ":" + uid)) return bad("Ya enviaste una solicitud a este aviso.", 409);
    const m = cl(b.m, 800), n = cl(b.n, 80), em = cl(b.em, 100);
    if (!m || !n || !/^\S+@\S+\.\S+$/.test(em)) return bad("Completa nombre, correo y mensaje.");
    await put("a:" + p.id + ":" + uid, { to: p.id, uid, n, em, m, ts: Date.now() });
    return J({ ok: 1 });
  }
  if (a == "inbox") {
    const p = await get("p:" + b.id); if (!p || p.o != uid) return bad("No encontrado.", 404);
    return J({ apps: (await all("a:" + p.id + ":")).sort((x, y) => y.ts - x.ts) });
  }
  if (a == "myapps") return J({ apps: (await all("a:")).filter((x) => x.uid == uid).sort((x, y) => y.ts - x.ts) });
  return bad("Acción desconocida.");
};
