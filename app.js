"use strict";
// Página estática WebAuthn AUTH_ONLY (GO-13 FASE A). Sin red, sin fetch, sin almacenamiento,
// sin dependencias externas. El Mac verifica la firma; esta página no decide permisos.
const RP_ID = "speligros.github.io";
const RP_ORIGIN = "https://speligros.github.io";
const $ = (id) => document.getElementById(id);
let current = null; // { kind: "enrollment"|"approval", request }
function b64urlToBytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("base64url inválido");
  const pad = "=".repeat((4 - (value.length % 4)) % 4);
  const bin = atob(value.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64url(bytes) {
  const b = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function setError(message) {
  const el = $("host-status");
  if (!message) { el.hidden = true; el.textContent = ""; return; }
  el.hidden = false; el.textContent = message;
}
function showSummary(entries) {
  const dl = $("summary"); dl.replaceChildren();
  for (const [k, v] of entries) {
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = typeof v === "string" ? v : JSON.stringify(v);
    dl.append(dt, dd);
  }
}
function disableActions() { $("enroll-btn").disabled = true; $("approve-btn").disabled = true; }
function clearOutput() { $("output").value = ""; }
function parseInput() {
  let parsed;
  try { parsed = JSON.parse($("request-input").value); } catch { throw new Error("JSON inválido: pega el sobre exacto copiado del Mac"); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("El sobre debe ser un objeto JSON");
  if (parsed.mode === "ENROLLMENT") {
    if (parsed.schema_version !== "1.0.0" || parsed.rp_id !== RP_ID || parsed.origin !== RP_ORIGIN) throw new Error("Solicitud de emparejamiento con RP/origen no permitido");
    if (!parsed.rp || parsed.rp.id !== RP_ID || parsed.rp.name !== "MUSE-IMALE Approval") throw new Error("rp no permitido");
    if (!parsed.user || typeof parsed.user.id !== "string" || typeof parsed.user.name !== "string" || typeof parsed.user.displayName !== "string") throw new Error("usuario inválido");
    if (!Array.isArray(parsed.pubKeyCredParams) || parsed.pubKeyCredParams.length !== 2) throw new Error("pubKeyCredParams inválidos");
    if (!parsed.authenticatorSelection || parsed.authenticatorSelection.residentKey !== "required" || parsed.authenticatorSelection.userVerification !== "required") throw new Error("se exige residentKey=required (credencial detectable) y userVerification=required");
    return { kind: "enrollment", request: parsed };
  }
  if (parsed.schema_version === "1.0.0" && parsed.purpose === "AUTH_ONLY") {
    if (parsed.rp_id !== RP_ID || parsed.origin !== RP_ORIGIN) throw new Error("Sobre con RP/origen no permitido");
    if (parsed.execution_allowed !== false || parsed.remote_execution_allowed !== false || parsed.unattended_allowed !== false) throw new Error("Sobre con flags de ejecución no permitidos");
    if (typeof parsed.challenge !== "string" || typeof parsed.envelope_id !== "string" || typeof parsed.expires_at !== "string") throw new Error("Sobre incompleto");
    if (!Array.isArray(parsed.allowed_paths) || parsed.allowed_paths.length === 0) throw new Error("allowed_paths inválido");
    if (Date.parse(parsed.expires_at) <= Date.now()) throw new Error("Sobre caducado");
    return { kind: "approval", request: parsed };
  }
  throw new Error("Sobre no reconocido (se espera EnrollmentRequest o ApprovalChallengeEnvelope AUTH_ONLY)");
}
function summarize() {
  clearOutput();
  const originOk = window.location.origin === RP_ORIGIN;
  if (!originOk) {
    current = null; disableActions(); setError(`Origen no permitido: ${window.location.origin}. Debe abrirse exactamente en ${RP_ORIGIN}.`);
    showSummary([["estado", "ORIGEN_NO_PERMITIDO"]]); return null;
  }
  setError("");
  try { current = parseInput(); } catch (e) { current = null; disableActions(); setError(e instanceof Error ? e.message : "entrada inválida"); showSummary([["estado", "ENTRADA_INVALIDA"]]); return null; }
  if (current.kind === "enrollment") {
    $("enroll-btn").disabled = false; $("approve-btn").disabled = true;
    showSummary([
      ["Tipo", "EMPAREJAR PASSKEY (registro)"], ["request_id", current.request.request_id],
      ["RP ID", current.request.rp.id], ["Origen", current.request.origin],
      ["Usuario", current.request.user.name], ["Credencial detectable", "residentKey=required"], ["UV requerida", "required"],
      ["Caduca", current.request.expires_at], ["Algoritmos", "ES256 (-7), RS256 (-257)"],
    ]);
  } else {
    const e = current.request;
    $("enroll-btn").disabled = true; $("approve-btn").disabled = false;
    showSummary([
      ["Tipo", "APROBAR TAREA (AUTH_ONLY, sin ejecución)"], ["envelope_id", e.envelope_id],
      ["Issue", String(e.issue_number)], ["Revisión", String(e.binding_revision)],
      ["task_id", e.task_id], ["proposal_id", e.proposal_id],
      ["plan_sha256", e.plan_sha256], ["spec_sha256", e.spec_sha256],
      ["issue_snapshot_sha256", e.issue_snapshot_sha256],
      ["Modelo / thinking", `${e.model} / ${e.thinking}`],
      ["Rutas permitidas", e.allowed_paths], ["Caduca", e.expires_at],
      ["Ejecución remota", "false (solo autenticación)"], ["Origen / RP", `${e.origin} / ${e.rp_id}`],
    ]);
  }
  return current;
}
async function enroll() {
  const ctx = summarize(); if (!ctx || ctx.kind !== "enrollment") return;
  const r = ctx.request; disableActions(); setError("");
  try {
    const publicKey = {
      challenge: b64urlToBytes(r.challenge),
      rp: { id: r.rp.id, name: r.rp.name },
      user: { id: b64urlToBytes(r.user.id), name: r.user.name, displayName: r.user.displayName },
      pubKeyCredParams: r.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg })),
      timeout: r.timeout, attestation: r.attestation,
      authenticatorSelection: { residentKey: r.authenticatorSelection.residentKey, userVerification: r.authenticatorSelection.userVerification },
      excludeCredentials: [],
    };
    const cred = await navigator.credentials.create({ publicKey });
    if (!cred) throw new Error("Sin credencial");
    const transports = typeof cred.response.getTransports === "function" ? cred.response.getTransports() : [];
    const out = {
      mode: "ENROLLMENT", request: r,
      credential: {
        id: cred.id, rawId: bytesToB64url(cred.rawId), type: cred.type,
        response: { clientDataJSON: bytesToB64url(cred.response.clientDataJSON), attestationObject: bytesToB64url(cred.response.attestationObject), transports },
        clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
      },
    };
    $("output").value = JSON.stringify(out, null, 2);
    setError("");
  } catch (e) { setError(`Emparejamiento fallido: ${e instanceof Error ? e.message : "error"}`); }
  const btn = $("enroll-btn"); if (btn) btn.disabled = false;
}
async function approve() {
  const ctx = summarize(); if (!ctx || ctx.kind !== "approval") return;
  const env = ctx.request; disableActions(); setError("");
  try {
    const publicKey = {
      challenge: b64urlToBytes(env.challenge), rpId: RP_ID,
      timeout: 60000, userVerification: "required", allowCredentials: [],
    };
    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error("Sin aserción");
    const response = {
      clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
      authenticatorData: bytesToB64url(cred.response.authenticatorData),
      signature: bytesToB64url(cred.response.signature),
    };
    if (cred.response.userHandle) response.userHandle = bytesToB64url(cred.response.userHandle);
    const out = {
      mode: "AUTHENTICATION", envelope_id: env.envelope_id, envelope: env,
      credential: {
        id: cred.id, rawId: bytesToB64url(cred.rawId), type: cred.type, response,
        clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
      },
    };
    $("output").value = JSON.stringify(out, null, 2);
    setError("");
  } catch (e) { setError(`Aprobación fallida: ${e instanceof Error ? e.message : "error"}`); }
  const btn = $("approve-btn"); if (btn) btn.disabled = false;
}
$("summarize-btn").addEventListener("click", () => { summarize(); });
$("enroll-btn").addEventListener("click", () => { enroll(); });
$("approve-btn").addEventListener("click", () => { approve(); });
$("copy-btn").addEventListener("click", async () => {
  const v = $("output").value; if (!v) return;
  try { await navigator.clipboard.writeText(v); setError(""); } catch { $("output").select(); }
});
$("clear-btn").addEventListener("click", () => {
  $("request-input").value = ""; $("output").value = ""; current = null; disableActions(); setError(""); showSummary([]);
});
disableActions();
