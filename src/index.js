/* Worker LivraGo : active l'abonnement d'un patron avec un code de licence Chariow.
   Secrets à créer dans Cloudflare : CHARIOW_KEY et FIREBASE_SA_JSON */

const API_KEY = "AIzaSyBa-5Nl8pb5E-ZII11wS8Rl5zBbZYe27RE";
const ORIGINES = ["https://alkao-ltd.github.io"];
const MARQUE = "LIVRAGO";

function entetes(req) {
  const o = req.headers.get("Origin") || "";
  return {
    "Access-Control-Allow-Origin": ORIGINES.includes(o) ? o : ORIGINES[0],
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };
}

function reponse(req, statut, corps) {
  return new Response(JSON.stringify(corps), {
    status: statut,
    headers: Object.assign({ "Content-Type": "application/json" }, entetes(req))
  });
}

function b64u(texte) {
  return btoa(texte).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uOctets(octets) {
  let s = "";
  for (let i = 0; i < octets.length; i++) { s += String.fromCharCode(octets[i]); }
  return b64u(s);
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
  const der = Uint8Array.from(atob(pem), function (c) { return c.charCodeAt(0); });
  const cle = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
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

async function utilisateurDuJeton(idToken) {
  const r = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + API_KEY, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken: idToken })
  });
  if (!r.ok) { return null; }
  const j = await r.json();
  return j.users && j.users[0] ? j.users[0] : null;
}

function racine(sa) {
  return "https://firestore.googleapis.com/v1/projects/" + sa.project_id + "/databases/(default)/documents";
}

async function lireDoc(sa, jeton, chemin) {
  const r = await fetch(racine(sa) + "/" + chemin, { headers: { Authorization: "Bearer " + jeton } });
  if (r.status === 404) { return null; }
  if (!r.ok) { throw new Error("lecture " + chemin); }
  return r.json();
}

function valeur(doc, champ) {
  const f = doc && doc.fields ? doc.fields[champ] : null;
  if (!f) { return null; }
  if (f.integerValue !== undefined) { return Number(f.integerValue); }
  if (f.stringValue !== undefined) { return f.stringValue; }
  if (f.doubleValue !== undefined) { return Number(f.doubleValue); }
  return null;
}

function nombreDeMois(nomProduit) {
  const n = String(nomProduit || "").toUpperCase();
  if (n.indexOf(MARQUE) < 0) { return 0; }
  if (n.indexOf("3MONTH") >= 0) { return 3; }
  if (n.indexOf("1MONTH") >= 0) { return 1; }
  return 0;
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") { return new Response(null, { status: 204, headers: entetes(req) }); }
    if (req.method !== "POST") { return reponse(req, 405, { error: "Méthode non autorisée." }); }

    let corps;
    try { corps = await req.json(); } catch (e) { return reponse(req, 400, { error: "Requête invalide." }); }
    const code = String(corps.code || "").trim();
    const idToken = String(corps.idToken || "");
    if (!code || code.length > 200 || !idToken) { return reponse(req, 400, { error: "Code ou connexion manquant." }); }

    try {
      const user = await utilisateurDuJeton(idToken);
      if (!user) { return reponse(req, 401, { error: "Connexion invalide. Reconnectez-vous." }); }
      const uid = user.localId;

      const lic = await fetch("https://api.chariow.com/v1/licenses/" + encodeURIComponent(code), {
        headers: { Authorization: "Bearer " + env.CHARIOW_KEY, Accept: "application/json" }
      });
      if (lic.status === 404) { return reponse(req, 404, { error: "Code introuvable. Vérifiez qu'il est bien copié en entier." }); }
      if (!lic.ok) { return reponse(req, 502, { error: "Chariow ne répond pas. Réessayez dans un instant." }); }
      const L = (await lic.json()).data || {};
      if (L.is_expired || L.status === "expired" || L.status === "revoked") {
        return reponse(req, 400, { error: "Ce code n'est plus valide." });
      }
      const mois = nombreDeMois(L.product && L.product.name);
      if (!mois) { return reponse(req, 400, { error: "Ce code ne correspond pas à un abonnement LivraGo." }); }

      const sa = JSON.parse(env.FIREBASE_SA_JSON);
      const jeton = await jetonGoogle(sa);

      const profil = await lireDoc(sa, jeton, "users/" + uid);
      if (!profil || valeur(profil, "role") !== "patron") {
        return reponse(req, 403, { error: "Seul le compte patron peut activer un abonnement." });
      }

      const idCode = "c_" + code.toUpperCase().replace(/[^A-Z0-9]/g, "_");
      const creation = await fetch(racine(sa) + "/licences?documentId=" + encodeURIComponent(idCode), {
        method: "POST",
        headers: { Authorization: "Bearer " + jeton, "Content-Type": "application/json" },
        body: JSON.stringify({ fields: { patronUid: { stringValue: uid }, mois: { integerValue: String(mois) }, le: { integerValue: String(Date.now()) } } })
      });
      if (creation.status === 409) { return reponse(req, 409, { error: "Ce code a déjà été utilisé." }); }
      if (!creation.ok) { throw new Error("enregistrement du code"); }

      const abo = await lireDoc(sa, jeton, "abonnements/" + uid);
      const actuel = Number(valeur(abo, "expireLe")) || 0;
      const d = new Date(Math.max(Date.now(), actuel));
      d.setUTCMonth(d.getUTCMonth() + mois);
      const maj = await fetch(racine(sa) + "/abonnements/" + uid + "?updateMask.fieldPaths=expireLe&updateMask.fieldPaths=formule", {
        method: "PATCH",
        headers: { Authorization: "Bearer " + jeton, "Content-Type": "application/json" },
        body: JSON.stringify({ fields: { expireLe: { integerValue: String(d.getTime()) }, formule: { stringValue: mois + "m" } } })
      });
      if (!maj.ok) {
        await fetch(racine(sa) + "/licences/" + idCode, { method: "DELETE", headers: { Authorization: "Bearer " + jeton } });
        throw new Error("mise à jour de l'abonnement");
      }
      return reponse(req, 200, { ok: true, months: mois });
    } catch (e) {
      return reponse(req, 500, { error: "Erreur du serveur. Réessayez dans un instant." });
    }
  }
};
