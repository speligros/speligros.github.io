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
function setModeWarning(message) {
  const el = $("mode-warning");
  if (!el) return;
  el.hidden = !message; el.textContent = message || "";
  el.className = message && message.startsWith("EXECUTE_ONCE") ? "warn execute-warn" : "warn";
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
  if (parsed.schema_version === "1.0.0" && parsed.purpose === "EXECUTE_ONCE") {
    const hex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    const seg = (v) => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(v);
    if (parsed.protocol_version !== "GO14_EXECUTE_ONCE_V1" || parsed.mode !== "EXECUTE_ONCE" || parsed.execution_scope !== "LAB_SYNTHETIC_MULTIFILE_V1") throw new Error("Sobre EXECUTE_ONCE con protocolo/modo/scope no permitido");
    if (parsed.repo !== "speligros/MuseIMALEBridge" || parsed.project !== "MuseIMALEBridge") throw new Error("Sobre EXECUTE_ONCE con repo/proyecto no permitido");
    if (parsed.rp_id !== RP_ID || parsed.origin !== RP_ORIGIN) throw new Error("Sobre EXECUTE_ONCE con RP/origen no permitido");
    if (!Number.isInteger(parsed.issue_number) || parsed.issue_number < 7 || parsed.issue_id !== parsed.issue_number) throw new Error("Issue EXECUTE_ONCE inválida (se exige nueva >=7)");
    if (!Number.isInteger(parsed.binding_revision) || parsed.binding_revision < 1) throw new Error("Revisión inválida");
    if (!seg(parsed.envelope_id) || !seg(parsed.proposal_id) || !seg(parsed.task_id)) throw new Error("IDs inválidos");
    if (parsed.task_type !== "SYNTHETIC_MULTIFILE_PATCH_V1") throw new Error("Tipo de tarea no permitido");
    for (const k of ["issue_snapshot_sha256","proposal_body_sha256","proposal_body_full_sha256","spec_sha256","plan_sha256","prompt_sha256"]) if (!hex64(parsed[k])) throw new Error("Hash inválido: " + k);
    if (!Array.isArray(parsed.allowed_paths) || parsed.allowed_paths.length !== 2 || parsed.allowed_paths[0] !== "src/scoreboard.ts" || parsed.allowed_paths[1] !== "src/summary.ts") throw new Error("Rutas permitidas no autorizadas");
    if (!parsed.baseline_hashes || typeof parsed.baseline_hashes !== "object" || Array.isArray(parsed.baseline_hashes) || Object.keys(parsed.baseline_hashes).length !== 2 || !hex64(parsed.baseline_hashes["src/scoreboard.ts"]) || !hex64(parsed.baseline_hashes["src/summary.ts"])) throw new Error("baseline_hashes inválido");
    if (parsed.model !== "opencode-go/deepseek-v4.1-flash" || parsed.thinking !== "low") throw new Error("Modelo/thinking no autorizados");
    if (parsed.max_invocations !== 1 || parsed.max_files !== 2 || parsed.max_file_bytes !== 32768 || parsed.max_total_bytes !== 65536 || parsed.timeout_ms !== 150000) throw new Error("Límites de ejecución no permitidos");
    if (parsed.local_activation_required !== true || parsed.unattended_allowed !== false) throw new Error("EXECUTE_ONCE exige activación local y unattended_allowed=false");
    if (typeof parsed.nonce !== "string" || !/^[0-9a-f]{64}$/.test(parsed.nonce) || /^0+$/.test(parsed.nonce)) throw new Error("Nonce inválido");
    if (typeof parsed.challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(parsed.challenge)) throw new Error("Challenge inválido");
    const created = Date.parse(parsed.created_at), expires = Date.parse(parsed.expires_at);
    if (!Number.isFinite(created) || !Number.isFinite(expires) || expires <= created || expires - created > 600000) throw new Error("Vigencia EXECUTE_ONCE inválida (TTL ≤10 min)");
    if (expires <= Date.now()) throw new Error("Sobre EXECUTE_ONCE caducado");
    return { kind: "execute", request: parsed };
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
    $("enroll-btn").disabled = false; $("approve-btn").disabled = true; $("approve-btn").textContent = "Aprobar tarea";
    setModeWarning("ENROLLMENT: solo registra una Passkey. No autoriza ninguna ejecución.");
    showSummary([
      ["Tipo", "EMPAREJAR PASSKEY (registro)"], ["request_id", current.request.request_id],
      ["RP ID", current.request.rp.id], ["Origen", current.request.origin],
      ["Usuario", current.request.user.name], ["Credencial detectable", "residentKey=required"], ["UV requerida", "required"],
      ["Caduca", current.request.expires_at], ["Algoritmos", "ES256 (-7), RS256 (-257)"],
    ]);
  } else if (current.kind === "execute") {
    const e = current.request;
    $("enroll-btn").disabled = true; $("approve-btn").disabled = false; $("approve-btn").textContent = "Aprobar ejecución única";
    setModeWarning("EXECUTE_ONCE: ESTA FIRMA SÍ AUTORIZA UNA EJECUCIÓN REAL EN EL LAB (una sola invocación Pi sobre repo sintético, tras activación local). No autoriza ejecución general, shell, merge ni FemSorollResolve.");
    showSummary([
      ["Tipo", "APROBAR EJECUCIÓN ÚNICA (EXECUTE_ONCE — autoriza 1 ejecución LAB)"], ["envelope_id", e.envelope_id],
      ["Protocolo / scope", `${e.protocol_version} / ${e.execution_scope}`], ["Repo / proyecto", `${e.repo} / ${e.project}`],
      ["Issue / issue_id / revisión", `${e.issue_number} / ${e.issue_id} / ${e.binding_revision}`],
      ["task_id / proposal_id", `${e.task_id} / ${e.proposal_id}`], ["task_type", e.task_type],
      ["plan_sha256", e.plan_sha256], ["spec_sha256", e.spec_sha256], ["prompt_sha256", e.prompt_sha256],
      ["issue_snapshot_sha256", e.issue_snapshot_sha256], ["proposal_body_sha256", e.proposal_body_sha256], ["proposal_body_full_sha256", e.proposal_body_full_sha256],
      ["Modelo / thinking", `${e.model} / ${e.thinking}`], ["Rutas permitidas", e.allowed_paths], ["Baseline hashes", e.baseline_hashes],
      ["Límites", `invocaciones=${e.max_invocations}, archivos=${e.max_files}, maxFile=${e.max_file_bytes}B, maxTotal=${e.max_total_bytes}B, timeout=${e.timeout_ms}ms`],
      ["Activación local requerida / unattended", `${e.local_activation_required} / ${e.unattended_allowed}`],
      ["Creado / caduca", `${e.created_at} → ${e.expires_at}`], ["Origen / RP", `${e.origin} / ${e.rp_id}`],
    ]);
  } else {
    const e = current.request;
    $("enroll-btn").disabled = true; $("approve-btn").disabled = false; $("approve-btn").textContent = "Aprobar tarea";
    setModeWarning("AUTH_ONLY: solo autenticación. Esta firma NO autoriza ejecución de código ni programación remota.");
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
  const ctx = summarize(); if (!ctx || (ctx.kind !== "approval" && ctx.kind !== "execute")) return;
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
  $("request-input").value = ""; $("output").value = ""; current = null; disableActions(); setError(""); setModeWarning(""); showSummary([]);
});
disableActions();
