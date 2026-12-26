/* Worker LivraGo : active l'abonnement d'un patron quand Selar signale une vente.
   Secrets à créer dans Cloudflare : SELAR_WEBHOOK_SECRET et FIREBASE_SA_JSON */

const MARQUE = "LIVRAGO";

function texte(statut, message) {
  return new Response(message, { status: statut });
}

function b64u(t) {
  return btoa(t).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uOctets(octets) {
  let s = "";
  for (let i = 0; i < octets.length; i++) { s += String.fromCharCode(octets[i]); }
  return b64u(s);
}

function octetsB64(t) {
  return Uint8Array.from(atob(t), function (c) { return c.charCodeAt(0); });
}

/* Refuse tout message qui ne vient pas de Selar */
async function signatureValide(req, corps, secret) {
  const id = req.headers.get("webhook-id");
  const heure = req.headers.get("webhook-timestamp");
  const signatures = req.headers.get("webhook-signature");
  if (!id || !heure || !signatures || !secret) { return false; }
  if (!(Math.abs(Date.now() / 1000 - Number(heure)) <= 300)) { return false; }
  const cle = await crypto.subtle.importKey("raw", octetsB64(secret.trim().replace(/^whsec_/, "")), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const donnees = new TextEncoder().encode(id + "." + heure + "." + corps);
  for (const partie of signatures.split(" ")) {
    const morceaux = partie.split(",");
    if (morceaux[0] !== "v1" || !morceaux[1]) { continue; }
    if (await crypto.subtle.verify("HMAC", cle, octetsB64(morceaux[1]), donnees)) { return true; }
  }
  return false;
}

async function jetonGoogle(sa) {
  const maintenant = Math.floor(Date.now() / 1000);
  const tete = b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const corps = b64u(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: maintenant,
    exp: maintenant + 3600
  }));
  const donnees = tete + "." + corps;
  const pem = sa.private_key.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const cle = await crypto.subtle.importKey("pkcs8", octetsB64(pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", cle, new TextEncoder().encode(donnees));
  const jwt = donnees + "." + b64uOctets(new Uint8Array(sig));
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + jwt
  });
  const j = await r.json();
  if (!j.access_token) { throw new Error("jeton Google refusé"); }
  return j.access_token;
}

function valeur(doc, champ) {
  const f = doc && doc.fields ? doc.fields[champ] : null;
  if (!f) { return null; }
  if (f.integerValue !== undefined) { return Number(f.integerValue); }
  if (f.stringValue !== undefined) { return f.stringValue; }
  if (f.doubleValue !== undefined) { return Number(f.doubleValue); }
  return null;
}

/* Le nom du produit Selar doit contenir LivraGo et "1 mois" ou "3 mois" */
function moisAchetes(articles) {
  let total = 0;
  for (const a of articles || []) {
    const nom = String((a.product && a.product.name) || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (nom.indexOf(MARQUE) < 0) { continue; }
    const m = nom.match(/(1|3)(MOIS|MONTH)/);
    if (m) { total += Number(m[1]) * (Number(a.quantity) || 1); }
  }
  return total;
}

async function chercherPatron(base, entetes, email) {
  const r = await fetch(base + ":runQuery", {
    method: "POST",
    headers: entetes,
    body: JSON.stringify({ structuredQuery: {
      from: [{ collectionId: "users" }],
      where: { fieldFilter: { field: { fieldPath: "email" }, op: "EQUAL", value: { stringValue: email } } }
    } })
  });
  if (!r.ok) { throw new Error("recherche du compte"); }
  for (const ligne of await r.json()) {
    if (ligne.document && valeur(ligne.document, "role") === "patron") {
      return ligne.document.name.split("/").pop();
    }
  }
  return null;
}

export default {
  async fetch(req, env) {
    if (req.method !== "POST") { return texte(405, "Méthode non autorisée."); }
    const corps = await req.text();

    try {
      if (!(await signatureValide(req, corps, env.SELAR_WEBHOOK_SECRET))) { return texte(400, "Signature invalide."); }
      const ev = JSON.parse(corps);
      if (ev.test || ev.type !== "order.completed") { return texte(200, "Reçu."); }

      const data = ev.data || {};
      const mois = moisAchetes(data.items);
      if (!mois) { return texte(200, "Pas un abonnement LivraGo."); }
      const commande = data.order || {};
      const email = String((data.customer && data.customer.email) || "").trim().toLowerCase();
      if (!commande.code || !email) { return texte(200, "Commande incomplète."); }

      const sa = JSON.parse(env.FIREBASE_SA_JSON);
      const jeton = await jetonGoogle(sa);
      const base = "https://firestore.googleapis.com/v1/projects/" + sa.project_id + "/databases/(default)/documents";
      const entetes = { Authorization: "Bearer " + jeton, "Content-Type": "application/json" };

      const uid = await chercherPatron(base, entetes, email);
      const idVente = ("s_" + commande.code + "_" + (commande.paid_at || "")).replace(/[^A-Za-z0-9]/g, "_");
      const creation = await fetch(base + "/licences?documentId=" + idVente, {
        method: "POST",
        headers: entetes,
        body: JSON.stringify({ fields: {
          patronUid: { stringValue: uid || "" },
          email: { stringValue: email },
          mois: { integerValue: String(mois) },
          statut: { stringValue: uid ? "active" : "compte_introuvable" },
          le: { integerValue: String(Date.now()) }
        } })
      });
      if (creation.status === 409) { return texte(200, "Déjà traité."); }
      if (!creation.ok) { throw new Error("enregistrement de la vente"); }
      if (!uid) { return texte(200, "Compte introuvable : vente notée."); }

      try {
        const lu = await fetch(base + "/abonnements/" + uid, { headers: entetes });
        if (!lu.ok && lu.status !== 404) { throw new Error("lecture de l'abonnement"); }
        const abo = lu.status === 404 ? null : await lu.json();
        const d = new Date(Math.max(Date.now(), Number(valeur(abo, "expireLe")) || 0));
        d.setUTCMonth(d.getUTCMonth() + mois);
        const maj = await fetch(base + "/abonnements/" + uid + "?updateMask.fieldPaths=expireLe&updateMask.fieldPaths=formule", {
          method: "PATCH",
          headers: entetes,
          body: JSON.stringify({ fields: { expireLe: { integerValue: String(d.getTime()) }, formule: { stringValue: mois + "m" } } })
        });
        if (!maj.ok) { throw new Error("mise à jour de l'abonnement"); }
      } catch (e) {
        await fetch(base + "/licences/" + idVente, { method: "DELETE", headers: entetes });
        throw e;
      }
      return texte(200, "Abonnement activé.");
    } catch (e) {
      return texte(500, "Erreur du serveur.");
    }
  }
};
