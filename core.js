/* Benzene COA verification - shared code. Records are encrypted: only someone with a COA's code can read that COA. */
const SITE_URL = location.origin + location.pathname.replace(/[^/]*$/, ""); /* the portal's own address, whatever the GitHub account */
const ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const norm = c => String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const fmt = n => n.slice(0, 4) + "-" + n.slice(4);
const b64 = u8 => btoa(String.fromCharCode(...u8));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, "0")).join("");
const TE = new TextEncoder(), TD = new TextDecoder();
const codeLink = n => SITE_URL + "?c=" + norm(n);

async function derive(n) {
  const base = await crypto.subtle.importKey("raw", TE.encode(n), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({name: "PBKDF2", salt: TE.encode("benzene-coa-verify-v1"), iterations: 200000, hash: "SHA-256"}, base, 384));
  const key = await crypto.subtle.importKey("raw", bits.slice(16, 48), "AES-GCM", false, ["encrypt", "decrypt"]);
  return { id: hex(bits.slice(0, 16)), key };
}
async function seal(n, obj) {
  const { id, key } = await derive(n);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv}, key, TE.encode(JSON.stringify(obj))));
  return { id, iv: b64(iv), ct: b64(ct) };
}
async function unseal(records, n) {
  const { id, key } = await derive(n);
  const r = records.find(x => x.id === id);
  if (!r) return null;
  const pt = await crypto.subtle.decrypt({name: "AES-GCM", iv: unb64(r.iv)}, key, unb64(r.ct));
  return { id, key, rec: JSON.parse(TD.decode(pt)) };
}
/* Original COA PDF, stored locked: 12-byte iv then the encrypted file. Only the code opens it. */
async function openPdf(key, file) {
  const r = await fetch(file + "?t=" + Date.now(), {cache: "no-store"});
  if (!r.ok) throw new Error("pdf " + r.status);
  const buf = new Uint8Array(await r.arrayBuffer());
  const pt = await crypto.subtle.decrypt({name: "AES-GCM", iv: buf.slice(0, 12)}, key, buf.slice(12));
  return new Blob([pt], {type: "application/pdf"});
}
async function lockPdf(n, bytes) {
  const { id, key } = await derive(n);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv}, key, bytes));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return { name: "c-" + id + ".bin", blob: new Blob([out], {type: "application/octet-stream"}) };
}
async function loadRecords() {
  const r = await fetch("records.json?t=" + Date.now(), {cache: "no-store"});
  if (!r.ok) throw new Error("records " + r.status);
  return r.json();
}
