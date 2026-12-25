"use strict";
// Página estática WebAuthn AUTH_ONLY / EXECUTE_ONCE (GO-13/GO-14).
// Sin red, sin almacenamiento persistente, sin dependencias externas. El Mac verifica.
const RP_ID = "speligros.github.io";
const RP_ORIGIN = "https://speligros.github.io";
const LINK_PREFIX = "#execute_once=";
const PROJECT_LINK_PREFIX = "#project_patch=";
const LINK_MAX_FRAGMENT_CHARS = 8192;
const LINK_MAX_DECODED_BYTES = 4096;
const EXECUTE_ONCE_MAX_TTL_MS = 1800000;
const PROJECT_PATCH_MAX_TTL_MS = 1800000;
const RETURN_ORIGIN = "https://muse-passkey-relay.sergiopeligros.workers.dev";
const RETURN_ENDPOINT = `${RETURN_ORIGIN}/v1/return`;
const RETURN_SCHEMA = "1.0.0";
const RETURN_TIMEOUT_MS = 15000;
const COMPACT_ASSERTION_VERSION = "GO14_AUTH_COMPACT_V1";
const $ = (id) => document.getElementById(id);
let current = null; // { kind: "enrollment"|"approval"|"execute"|"project", request, returnInfo? }
let pendingReturnInfo = null;
let lastAssertion = null;
let lastMuseMessage = "";
let lastExpiresAt = "";
let approvalInProgress = false;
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
  if (!el) return;
  if (!message) { el.hidden = true; el.textContent = ""; return; }
  el.hidden = false; el.textContent = message; el.className = "error";
  const details = $("advanced-details"); if (details) details.open = true;
}
function setCopyStatus(message) {
  const el = $("copy-status");
  if (!el) return;
  if (!message) { el.hidden = true; el.textContent = ""; return; }
  el.hidden = false; el.textContent = message;
}
function setReturnStatus(message, isError) {
  const el = $("return-status");
  if (!el) return;
  if (!message) { el.hidden = true; el.textContent = ""; return; }
  el.hidden = false; el.textContent = message; el.className = isError ? "error" : "ok";
  if (isError) { const details = $("advanced-details"); if (details) details.open = true; }
}
function setModeWarning(message) {
  const el = $("mode-warning");
  if (!el) return;
  el.hidden = !message; el.textContent = message || "";
  el.className = message && (message.startsWith("EXECUTE_ONCE") || message.startsWith("PROJECT_PATCH")) ? "warn execute-warn" : "warn";
}
function renderSummaryList(dl, entries) {
  if (!dl) return;
  dl.replaceChildren();
  for (const [k, v] of entries) {
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = typeof v === "string" ? v : JSON.stringify(v);
    dl.append(dt, dd);
  }
}
function showSummary(entries) {
  const details = $("advanced-details");
  const mode = current && current.kind;
  const visibleKeys = mode === "project"
    ? new Set(["Proyecto registrado", "Objetivo solicitado", "Perfil de modelo", "Archivos autorizados", "Duración / caducidad"])
    : new Set(["Tipo", "Modelo / thinking", "Caduca", "Creado / caduca", "Duración / caducidad"]);
  const primary = entries.filter(([key]) => visibleKeys.has(key)).map(([key, value]) => [key, key === "Archivos autorizados" && Array.isArray(value) ? `${value.length} archivos` : value]);
  renderSummaryList($("summary"), primary.length ? primary : entries.slice(0, 1));
  renderSummaryList($("advanced-summary"), entries);
  if (details && entries.length > 1 && (!mode || mode !== "project")) details.open = false;
}
function disableActions() {
  const e = $("enroll-btn"), a = $("approve-btn"), c = $("copy-muse-btn"), d = $("download-md-btn"), sh = $("share-btn");
  if (e) e.disabled = true;
  if (a) a.disabled = true;
  if (c) c.disabled = true;
  if (d) d.disabled = true;
  if (sh) sh.disabled = true;
}
function resetAssertion() {
  lastAssertion = null; lastMuseMessage = ""; lastExpiresAt = "";
  setReturnStatus("");
  const c = $("copy-muse-btn"), d = $("download-md-btn"), sh = $("share-btn");
  if (c) c.disabled = true;
  if (d) d.disabled = true;
  if (sh) sh.disabled = true;
  setCopyStatus("");
}
function clearOutput() { $("output").value = ""; }
function decodeB64Json(value, maxBytes, label) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error(`Codificación inválida: ${label}`);
  const bytes = b64urlToBytes(value);
  if (bytes.length === 0 || bytes.length > maxBytes) throw new Error(`Tamaño inválido: ${label}`);
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch { throw new Error(`Texto UTF-8 inválido: ${label}`); }
  try { return JSON.parse(text); } catch { throw new Error(`JSON inválido: ${label}`); }
}
function validateReturnInfo(raw, envelope) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Retorno privado inválido");
  const keys = Object.keys(raw).sort().join(",");
  if (keys !== "capability,endpoint,envelope_id,expires_at,schema_version,transport") throw new Error("Campos de retorno privado inválidos");
  if (raw.schema_version !== RETURN_SCHEMA || raw.endpoint !== RETURN_ENDPOINT || raw.transport !== "CLOUDFLARE_RELAY") throw new Error("Destino de retorno HTTPS no permitido");
  if (raw.envelope_id !== envelope.envelope_id) throw new Error("Retorno privado no ligado a este sobre");
  if (typeof raw.capability !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(raw.capability)) throw new Error("Capacidad de retorno inválida");
  const retExpires = Date.parse(raw.expires_at), envExpires = Date.parse(envelope.expires_at);
  if (!Number.isFinite(retExpires) || !Number.isFinite(envExpires) || retExpires > envExpires || retExpires <= Date.now()) throw new Error("Retorno privado caducado");
  return { schema_version: raw.schema_version, envelope_id: raw.envelope_id, endpoint: RETURN_ENDPOINT, transport: raw.transport, capability: raw.capability, expires_at: raw.expires_at };
}
function decodeLinkFragment(hash) {
  if (typeof hash !== "string" || hash.length === 0) return null;
  if (hash.length > LINK_MAX_FRAGMENT_CHARS) throw new Error("Enlace demasiado largo");
  const parts = hash.split("&");
  const main = parts[0] || "";
  const isProject = main.startsWith(PROJECT_LINK_PREFIX);
  if (!main.startsWith(LINK_PREFIX) && !isProject) throw new Error("Fragmento no reconocido");
  const prefix = isProject ? PROJECT_LINK_PREFIX : LINK_PREFIX;
  const parsed = decodeB64Json(main.slice(prefix.length), LINK_MAX_DECODED_BYTES, "solicitud");
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("El enlace no contiene un objeto de solicitud");
  if (isProject) {
    if (parsed.protocol_version !== "GO14_PROJECT_PATCH_V1" || parsed.purpose !== "PROJECT_PATCH" || parsed.mode !== "PROJECT_PATCH_ONCE") throw new Error("El enlace solo admite solicitudes PROJECT_PATCH");
  } else {
    if (parsed.purpose !== "EXECUTE_ONCE" || parsed.mode !== "EXECUTE_ONCE") throw new Error("El enlace solo admite solicitudes EXECUTE_ONCE");
    if (parts.length > 1) throw new Error("Parámetro extra no permitido en EXECUTE_ONCE");
  }
  let returnInfo = null;
  if (parts.length > 2) throw new Error("Parámetros de enlace no permitidos");
  if (parts.length === 2) {
    if (!isProject) throw new Error("Retorno no permitido para este enlace");
    const extra = parts[1] || "";
    if (!extra.startsWith("return=")) throw new Error("Parámetro de enlace no permitido");
    returnInfo = validateReturnInfo(decodeB64Json(extra.slice("return=".length), 1024, "retorno"), parsed);
  }
  return { env: parsed, returnInfo };
}
function loadFromFragment() {
  const hash = window.location && typeof window.location.hash === "string" ? window.location.hash : "";
  if (!hash) return;
  setError("");
  try {
    const decoded = decodeLinkFragment(hash);
    if (!decoded) return;
    pendingReturnInfo = decoded.returnInfo;
    $("request-input").value = JSON.stringify(decoded.env);
    summarize();
  } catch (e) {
    pendingReturnInfo = null;
    current = null; disableActions(); resetAssertion(); clearOutput();
    setError(e instanceof Error ? e.message : "Enlace inválido");
    showSummary([["estado", "ENLACE_INVALIDO"]]);
  }
}
function validateProjectModelBinding(envelope) {
  const profileId = envelope.execution_profile;
  if (profileId === "luna-low" || envelope.model === "openai-codex/gpt-6-luna") throw new Error("LUNA_REMOTE_UNAVAILABLE: este runner no confina openai-codex; no se cambia a otro modelo.");
  if (profileId === undefined && envelope.model === "opencode-go/deepseek-v4.1-flash" && envelope.thinking === "low") return "deepseek-low";
  if (typeof profileId !== "string" || !/^[a-z0-9][a-z0-9-]{0,39}$/.test(profileId)) throw new Error("MODEL_PROFILE_REQUIRED: el sobre no incluye un perfil explícito válido.");
  if (typeof envelope.model !== "string" || !/^opencode-go\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(envelope.model)) throw new Error("MODEL_PROVIDER_NOT_CONFINABLE: proveedor no autorizado para el runner local.");
  if (!["off", "minimal", "low", "medium", "high", "xhigh", "max"].includes(envelope.thinking)) throw new Error("Thinking no autorizado.");
  if (profileId === "deepseek-low" && (envelope.model !== "opencode-go/deepseek-v4.1-flash" || envelope.thinking !== "low")) throw new Error("MODEL_PROFILE_BINDING_INVALID: DeepSeek Low no coincide con su identidad fija.");
  return profileId;
}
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
    if (!Number.isFinite(created) || !Number.isFinite(expires) || expires <= created || expires - created > EXECUTE_ONCE_MAX_TTL_MS) throw new Error("Vigencia EXECUTE_ONCE inválida (TTL ≤30 min supervisado)");
    if (expires <= Date.now()) throw new Error("Sobre EXECUTE_ONCE caducado");
    return { kind: "execute", request: parsed };
  }
  if (parsed.schema_version === "1.0.0" && parsed.purpose === "PROJECT_PATCH") {
    const hex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    const seg = (v) => typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(v);
    const rel = (v) => typeof v === "string" && /^(?!\/)(?!.*\.\.)[A-Za-z0-9_$][A-Za-z0-9_$.-]*(?:\/[A-Za-z0-9_$][A-Za-z0-9_$.-]*)*$/.test(v);
    if (parsed.protocol_version !== "GO14_PROJECT_PATCH_V1" || parsed.mode !== "PROJECT_PATCH_ONCE") throw new Error("Sobre PROJECT_PATCH con protocolo/modo no permitido");
    if (parsed.repo !== "speligros/MuseIMALEBridge" || parsed.project !== "MuseIMALEBridge") throw new Error("Sobre PROJECT_PATCH con repo/proyecto no permitido");
    if (parsed.rp_id !== RP_ID || parsed.origin !== RP_ORIGIN) throw new Error("Sobre PROJECT_PATCH con RP/origen no permitido");
    if (!seg(parsed.project_alias) || !seg(parsed.task_id) || !seg(parsed.proposal_id) || !seg(parsed.envelope_id)) throw new Error("IDs de proyecto inválidos");
    if (!Number.isInteger(parsed.issue_number) || parsed.issue_number < 7) throw new Error("Issue PROJECT_PATCH inválida (>=7)");
    if (typeof parsed.objective !== "string" || parsed.objective.trim().length === 0 || parsed.objective.length > 600 || /[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(parsed.objective)) throw new Error("Objetivo PROJECT_PATCH inválido");
    if (!Array.isArray(parsed.acceptance) || parsed.acceptance.length === 0 || parsed.acceptance.length > 12 || !parsed.acceptance.every((x) => typeof x === "string" && x.trim().length > 0 && x.length <= 400 && !/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(x))) throw new Error("Criterios de aceptación inválidos");
    if (!Array.isArray(parsed.allowed_paths) || parsed.allowed_paths.length === 0 || parsed.allowed_paths.length > 16 || !parsed.allowed_paths.every(rel) || new Set(parsed.allowed_paths).size !== parsed.allowed_paths.length) throw new Error("Archivos autorizados inválidos");
    if (!Array.isArray(parsed.test_files) || parsed.test_files.length === 0 || parsed.test_files.length > 12 || !parsed.test_files.every(rel)) throw new Error("Tests fijados inválidos");
    if (!parsed.baseline_hashes || typeof parsed.baseline_hashes !== "object" || Array.isArray(parsed.baseline_hashes) || Object.keys(parsed.baseline_hashes).length !== parsed.allowed_paths.length || !parsed.allowed_paths.every((p) => hex64(parsed.baseline_hashes[p]))) throw new Error("baseline_hashes inválido");
    for (const k of ["spec_sha256", "plan_sha256", "prompt_sha256"]) if (!hex64(parsed[k])) throw new Error("Hash inválido: " + k);
    parsed.execution_profile = validateProjectModelBinding(parsed);
    if (parsed.max_invocations !== 1 || parsed.max_files !== 16 || parsed.max_total_bytes !== 65536 || parsed.timeout_ms !== 150000) throw new Error("Límites PROJECT_PATCH no permitidos");
    if (parsed.local_activation_required !== true || parsed.unattended_allowed !== false) throw new Error("PROJECT_PATCH exige activación local y unattended_allowed=false");
    if (!hex64(parsed.nonce) || /^0+$/.test(parsed.nonce)) throw new Error("Nonce inválido");
    if (typeof parsed.challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(parsed.challenge)) throw new Error("Challenge inválido");
    const created = Date.parse(parsed.created_at), expires = Date.parse(parsed.expires_at);
    if (!Number.isFinite(created) || !Number.isFinite(expires) || expires <= created || expires - created > PROJECT_PATCH_MAX_TTL_MS) throw new Error("Vigencia PROJECT_PATCH inválida (TTL ≤30 min)");
    if (expires <= Date.now()) throw new Error("Sobre PROJECT_PATCH caducado");
    return { kind: "project", request: parsed };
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
  clearOutput(); resetAssertion();
  const originOk = window.location.origin === RP_ORIGIN;
  if (!originOk) {
    current = null; disableActions(); $("approve-btn").hidden = true; $("enroll-btn").hidden = true; setError(`Origen no permitido: ${window.location.origin}. Debe abrirse exactamente en ${RP_ORIGIN}.`);
    showSummary([["estado", "ORIGEN_NO_PERMITIDO"]]); return null;
  }
  setError("");
  try { current = parseInput(); } catch (e) { current = null; disableActions(); $("approve-btn").hidden = true; $("enroll-btn").hidden = true; setError(e instanceof Error ? e.message : "entrada inválida"); showSummary([["estado", "ENTRADA_INVALIDA"]]); return null; }
  if (current.kind === "project" && pendingReturnInfo && pendingReturnInfo.envelope_id === current.request.envelope_id) current.returnInfo = pendingReturnInfo;
  else current.returnInfo = null;
  if (current.kind === "enrollment") {
    $("enroll-btn").hidden = false; $("approve-btn").hidden = true;
    $("enroll-btn").disabled = false;
    setModeWarning("ENROLLMENT: solo registra una Passkey. No autoriza ninguna ejecución.");
    showSummary([
      ["Tipo", "EMPAREJAR PASSKEY (registro)"], ["request_id", current.request.request_id],
      ["RP ID", current.request.rp.id], ["Origen", current.request.origin],
      ["Usuario", current.request.user.name], ["Credencial detectable", "residentKey=required"], ["UV requerida", "required"],
      ["Caduca", current.request.expires_at], ["Algoritmos", "ES256 (-7), RS256 (-257)"],
    ]);
  } else if (current.kind === "project") {
    const e = current.request;
    $("enroll-btn").hidden = true; $("approve-btn").hidden = false;
    $("enroll-btn").disabled = true; $("approve-btn").disabled = false;
    $("approve-btn").textContent = "Aprobar con Face ID";
    setModeWarning("PROJECT_PATCH · Ejecución real en LAB para una sola tarea de este proyecto; no autoriza shell, merge ni otros proyectos. El Mac verificará WebAuthn y la autorización local.");
    showSummary([
      ["Tipo", "PROYECTO REGISTRADO · EJECUCIÓN REAL EN LAB (PROJECT_PATCH_ONCE)"], ["Proyecto registrado", e.project_alias],
      ["Repo / proyecto", `${e.repo} / ${e.project}`], ["envelope_id", e.envelope_id],
      ["Issue / task / proposal", `${e.issue_number} / ${e.task_id} / ${e.proposal_id}`],
      ["Objetivo solicitado", e.objective], ["Perfil de modelo", `${e.execution_profile} · ${e.model} · thinking ${e.thinking}`], ["Archivos autorizados", e.allowed_paths],
      ["Criterios de aceptación", e.acceptance], ["Tests fijados", e.test_files],
      ["Baseline hashes", e.baseline_hashes], ["spec_sha256", e.spec_sha256], ["plan_sha256", e.plan_sha256], ["prompt_sha256", e.prompt_sha256],
      ["Modelo / thinking", `${e.model} / ${e.thinking}`],
      ["Límites", `invocaciones=${e.max_invocations}, archivos<=${e.max_files}, maxTotal=${e.max_total_bytes}B, timeout=${e.timeout_ms}ms`],
      ["Duración / caducidad", `${e.created_at} → ${e.expires_at} (máx 30 min)`],
      ["Activación local requerida / unattended", `${e.local_activation_required} / ${e.unattended_allowed}`],
      ["Origen / RP", `${e.origin} / ${e.rp_id}`],
      ["Retorno de firma", current.returnInfo ? `Automático por Cloudflare HTTPS (${RETURN_ENDPOINT})` : "Manual: Copiar mensaje / Descargar .md / Compartir"],
    ]);
  } else if (current.kind === "execute") {
    const e = current.request;
    $("enroll-btn").hidden = true; $("approve-btn").hidden = false;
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
    $("enroll-btn").hidden = true; $("approve-btn").hidden = false;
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
function buildMuseMessage(assertion, issueNumber) {
  const issue = Number.isInteger(issueNumber) ? issueNumber : 8;
  const body = JSON.stringify(assertion, null, 2);
  return [
    `Publica exactamente un nuevo comentario en el repositorio privado speligros/MuseIMALEBridge, Issue #${issue}.`,
    "No edites la Issue, no crees otras Issues y no resumas ni modifiques el contenido.",
    "El cuerpo del comentario debe contener un único bloque Markdown json con esta respuesta compacta (sin envelope):",
    "",
    "```json",
    body,
    "```",
    "",
    "Devuelve el ID exacto y la URL del comentario publicado.",
  ].join("\n");
}
async function enroll() {
  const ctx = summarize(); if (!ctx || ctx.kind !== "enrollment") return;
  const r = ctx.request; disableActions(); setError(""); setReturnStatus("Confirma el emparejamiento con Face ID…", false);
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
    setError(""); setReturnStatus("Passkey creada. Usa Ver detalles para el fallback manual.", false); $("advanced-details").open = true;
  } catch (e) { setReturnStatus(""); setError(`Emparejamiento fallido: ${e instanceof Error ? e.message : "error"}`); }
  const btn = $("enroll-btn"); if (btn) btn.disabled = false;
}
async function deliverReturn(ctx, assertion) {
  const ret = ctx.returnInfo, env = ctx.request;
  if (!ret || env.envelope_id !== ret.envelope_id || ret.endpoint !== RETURN_ENDPOINT) return;
  if (Date.now() >= Date.parse(ret.expires_at)) {
    setReturnStatus("La ventana de retorno privado caducó. Usa el fallback Copiar mensaje para Muse o solicita reemisión.", true);
    return;
  }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => { try { controller.abort(); } catch { /* noop */ } }, RETURN_TIMEOUT_MS) : null;
  try {
    const res = await fetch(RETURN_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ schema_version: RETURN_SCHEMA, envelope_id: env.envelope_id, capability: ret.capability, assertion }),
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      ...(controller ? { signal: controller.signal } : {}),
    });
    let data = null;
    try { data = await res.json(); } catch { data = null; }
    if (res.ok && data && data.ok === true && data.code === "PASSKEY_RETURN_RECEIVED") {
      setError("");
      setReturnStatus("El relé confirmó la entrega a Issue #8. El Mac verificará WebAuthn antes de cualquier acción; no se ha ejecutado nada todavía. Mantén Copiar/Descargar como respaldo si lo necesitas.", false);
      return;
    }
    const code = data && typeof data.code === "string" ? data.code : `HTTP_${res.status}`;
    let msg = `El relé rechazó el retorno (${code}).`;
    if (code === "REPLAY_BLOCKED") msg = "El relé ya había recibido esta firma; replay bloqueado. Solicita una nueva petición si necesitas reintentar.";
    else if (code === "RETURN_CAPABILITY_EXPIRED" || code === "EXPIRED") msg = "La ventana de retorno o el sobre caducaron; solicita una reemisión.";
    else if (code === "RATE_LIMITED") msg = "Demasiados intentos; espera un momento o usa el fallback manual.";
    else if (code === "LOCAL_ACTIVATION_REQUIRED" || code === "LOCAL_ACTIVATION_EXPIRED" || code === "LOCAL_ACTIVATION_MISMATCH" || code === "LOCAL_ACTIVATION_NOT_CONSUMED") msg = "El Mac rechazó el retorno: falta o no coincide la autorización local de esta tarea. Usa el fallback o solicita una nueva tarea.";
    else if (code === "ORIGIN_NOT_ALLOWED" || code === "CREDENTIAL_UNKNOWN" || code === "SIGNATURE_VERIFY_FAILED" || code.startsWith("EXPORT_") || code.startsWith("ASSERTION_")) msg = `El Mac rechazó la firma (${code}). No se ha ejecutado nada; usa el fallback Copiar mensaje para Muse o solicita una nueva petición.`;
    setReturnStatus(`${msg} Fallback disponible: Copiar mensaje para Muse / Descargar .md.`, true);
  } catch {
    setReturnStatus("No se pudo contactar con el relé HTTPS. Usa el fallback Copiar mensaje para Muse / Descargar .md; no se ha ejecutado nada.", true);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
async function approve() {
  if (approvalInProgress) return;
  approvalInProgress = true;
  const ctx = summarize(); if (!ctx || (ctx.kind !== "approval" && ctx.kind !== "execute" && ctx.kind !== "project")) { approvalInProgress = false; return; }
  const env = ctx.request; disableActions(); $("cancel-btn").disabled = true; setError("");
  setReturnStatus("Esperando confirmación en Face ID…", false);
  try {
    if (Date.now() >= Date.parse(env.expires_at)) throw new Error("Sobre caducado: solicita una reemisión");
    const publicKey = {
      challenge: b64urlToBytes(env.challenge), rpId: RP_ID,
      timeout: 60000, userVerification: "required", allowCredentials: [],
    };
    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error("Sin aserción");
    if (Date.now() >= Date.parse(env.expires_at)) throw new Error("Sobre caducado durante la firma: solicita una reemisión");
    const response = {
      clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
      authenticatorData: bytesToB64url(cred.response.authenticatorData),
      signature: bytesToB64url(cred.response.signature),
    };
    if (cred.response.userHandle) response.userHandle = bytesToB64url(cred.response.userHandle);
    const out = {
      compact_version: COMPACT_ASSERTION_VERSION,
      mode: "AUTHENTICATION", envelope_id: env.envelope_id,
      credential: {
        id: cred.id, rawId: bytesToB64url(cred.rawId), type: cred.type, response,
        clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
      },
    };
    $("output").value = JSON.stringify(out, null, 2);
    lastAssertion = out;
    lastExpiresAt = env.expires_at;
    lastMuseMessage = buildMuseMessage(out, env.issue_number);
    const copyBtn = $("copy-muse-btn"); if (copyBtn) copyBtn.disabled = false;
    const dlBtn = $("download-md-btn"); if (dlBtn) dlBtn.disabled = false;
    const shareBtn = $("share-btn");
    if (shareBtn && typeof navigator.share === "function") { shareBtn.disabled = false; shareBtn.hidden = false; }
    setError("");
    if (ctx.kind === "project" && ctx.returnInfo) {
      setReturnStatus("Face ID confirmado. Enviando autorización al Worker HTTPS…", false);
      await deliverReturn(ctx, out);
    } else if (ctx.kind === "project") {
      setReturnStatus("Firma creada; el Mac aún debe verificar WebAuthn. Abre Ver detalles para el envío manual.", false);
      $("advanced-details").open = true;
    } else setReturnStatus("");
  } catch (e) {
    resetAssertion();
    setError(`Aprobación fallida: ${e instanceof Error ? e.message : "error"}`);
  } finally {
    approvalInProgress = false;
    $("cancel-btn").disabled = false;
    const btn = $("approve-btn"); if (btn && current) btn.disabled = false;
  }
}
if ($("summarize-btn")) $("summarize-btn").addEventListener("click", () => { summarize(); });
if ($("enroll-btn")) $("enroll-btn").addEventListener("click", () => { enroll(); });
if ($("approve-btn")) $("approve-btn").addEventListener("click", () => { approve(); });
if ($("copy-muse-btn")) $("copy-muse-btn").addEventListener("click", async () => {
  if (!lastAssertion || !lastMuseMessage) { setError("Primero aprueba con Passkey para generar el mensaje para Muse."); return; }
  if (!lastExpiresAt || Date.now() >= Date.parse(lastExpiresAt)) {
    resetAssertion();
    setError("Sobre caducado: solicita una reemisión antes de copiar el mensaje.");
    return;
  }
  try {
    await navigator.clipboard.writeText(lastMuseMessage);
    setError("");
    setCopyStatus("Mensaje copiado. Pégalo en Muse; el comentario no se considerará publicado hasta verificarlo en GitHub.");
  } catch {
    setError("No se pudo copiar automáticamente; selecciona el texto de la salida.");
  }
});
if ($("download-md-btn")) $("download-md-btn").addEventListener("click", () => {
  if (!lastAssertion || !lastMuseMessage) { setError("Primero aprueba con Passkey para generar el mensaje para Muse."); return; }
  if (!lastExpiresAt || Date.now() >= Date.parse(lastExpiresAt)) {
    resetAssertion();
    setError("Sobre caducado: solicita una reemisión antes de descargar el mensaje.");
    return;
  }
  try {
    const blob = new Blob([lastMuseMessage + "\n"], { type: "text/markdown;charset=utf-8" });
    const href = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = href; a.download = "MUSE_G7_MENSAJE_PARA_MUSE.md";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => { try { URL.revokeObjectURL(href); } catch { /* noop */ } }, 1000);
    setError("");
    setCopyStatus("Archivo .md descargado. Pásalo al Mac por AirDrop o Archivos y pégalo en Muse; el comentario no se considerará publicado hasta verificarlo en GitHub.");
  } catch {
    setError("No se pudo descargar el .md; usa Copiar mensaje para Muse.");
  }
});
if ($("share-btn")) $("share-btn").addEventListener("click", async () => {
  if (!lastAssertion || !lastMuseMessage) { setError("Primero aprueba con Passkey para generar el mensaje."); return; }
  if (!lastExpiresAt || Date.now() >= Date.parse(lastExpiresAt)) { resetAssertion(); setError("Sobre caducado: solicita una reemisión antes de compartir el mensaje."); return; }
  if (typeof navigator.share !== "function") { setError("Este navegador no ofrece compartir del sistema; usa Copiar mensaje para Muse o Descargar .md."); return; }
  try {
    await navigator.share({ title: "Aprobación MuseIMALEBridge", text: lastMuseMessage });
    setCopyStatus("Compartido mediante la hoja del sistema. Si eliges Muse, comprueba que el comentario se ha publicado en la Issue antes de considerarlo enviado.");
  } catch (e) {
    if (e && e.name === "AbortError") return;
    setError("No se pudo compartir; usa Copiar mensaje para Muse o Descargar .md.");
  }
});
if ($("copy-btn")) $("copy-btn").addEventListener("click", async () => {
  const v = $("output").value; if (!v) return;
  try { await navigator.clipboard.writeText(v); setError(""); } catch { $("output").select(); }
});
if ($("cancel-btn")) $("cancel-btn").addEventListener("click", () => {
  if (approvalInProgress) return;
  current = null; pendingReturnInfo = null; $("request-input").value = ""; clearOutput();
  try { history.replaceState(null, "", `${window.location.pathname}${window.location.search}`); } catch { /* no-op */ }
  disableActions(); resetAssertion(); setError(""); setModeWarning("");
  $("approve-btn").hidden = true; $("enroll-btn").hidden = true; $("advanced-details").open = false;
  showSummary([["Estado", "Solicitud cancelada"]]);
});
disableActions();
loadFromFragment();
