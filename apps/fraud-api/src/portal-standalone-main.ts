import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { createServer, IncomingMessage, ServerResponse } from "node:http";
import { extname, join, resolve, sep } from "node:path";
import { checkCsrf, IdempotencyLedger, PortalActor, PortalApiError, PortalAuditStore, SAFETY_ENVELOPE } from "./portal/audit-store";
import { PortalGovAdminService } from "./portal/intelligence-governance";
import { PortalInvestigationsService } from "./portal/investigations";
import { PortalOperationsService } from "./portal/operations";
import { ShadowRulesPortalService } from "./portal/shadow-rules-service";
import { WaCaller, WaHttpError } from "./portal/whatsapp";
import { WahaWhatsAppPortalService } from "./portal/whatsapp-waha";

/**
 * Zero-dependency loopback-only (`127.0.0.1`) Core Portal BFF + optional MonitorPortal static UI server.
 * Designed for self-contained deployment on `app01` (`LMPS_ENV=local` or `LMPS_ENV=staging_shadow`)
 * without requiring npm install / node_modules on the server.
 * Preserves PC02 mTLS `portal-main.ts` untouched.
 */

type DevPersona = Omit<PortalActor, "csrfToken">;

const ALL_LAPNET_MEMBERS = [
  "BCEL", "APB", "LDB", "LVB", "JDB", "STB", "BIC", "ICBC", "BOC", "VTB",
  "IDB", "ACLEDA", "MJB", "MJBL", "SACOM", "KBANK", "BFL", "PSVB", "MB", "PB",
  "LCNB", "LMM", "SFT", "UMONEY.MB", "LBB", "VCBLAO", "LOCA.JDB", "FINA.LBB",
];

const DEV_PERSONAS: DevPersona[] = [
  { subject: "LA-07", role: "LAPNET Admin", name: "Jamie Vale", organization: "LAPNET", members: ALL_LAPNET_MEMBERS, isInternal: true, isAdmin: true, isBankAdmin: false, canReview: true, canApprove: true, canManageLists: true, canManageUsers: true, canManageWhatsApp: true },
  { subject: "SUP-02", role: "Supervisor", name: "Sam Upton", organization: "LAPNET", members: ALL_LAPNET_MEMBERS, isInternal: true, isAdmin: false, isBankAdmin: false, canReview: true, canApprove: true, canManageLists: true, canManageUsers: false, canManageWhatsApp: true },
  { subject: "AN-01", role: "Analyst", name: "Alex North", organization: "LAPNET", members: ALL_LAPNET_MEMBERS, isInternal: true, isAdmin: false, isBankAdmin: false, canReview: true, canApprove: false, canManageLists: true, canManageUsers: false, canManageWhatsApp: false },
  { subject: "SR-05", role: "SRE", name: "Sky Reed", organization: "LAPNET", members: ALL_LAPNET_MEMBERS, isInternal: true, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: true },
  { subject: "AU-06", role: "Auditor", name: "Avery Urban", organization: "LAPNET", members: ALL_LAPNET_MEMBERS, isInternal: true, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: false },
  { subject: "ML-04", role: "ML specialist", name: "Micah Lane", organization: "LAPNET", members: ALL_LAPNET_MEMBERS, isInternal: true, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: false },
  { subject: "BA-08", role: "Bank Admin", name: "Taylor Brook", organization: "BCEL", members: ["BCEL"], isInternal: false, isAdmin: false, isBankAdmin: true, canReview: false, canApprove: false, canManageLists: false, canManageUsers: true, canManageWhatsApp: true },
  { subject: "MB-03", role: "Member bank staff", name: "Morgan Brook", organization: "BCEL", members: ["BCEL"], isInternal: false, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: false },
];

type DevSession = { token: string; persona: DevPersona; csrfToken: string; expiresAt: number };

const COOKIE_NAME = "lmps_dev_portal";
const MAX_BODY_BYTES = 256 * 1024;
const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2",
  ".webp": "image/webp",
};

const sessions = new Map<string, DevSession>();

function parseCookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function getOrDefaultSession(req: IncomingMessage, res: ServerResponse): DevSession {
  const raw = parseCookies(req)[COOKIE_NAME];
  if (raw) {
    const found = sessions.get(raw);
    if (found && found.expiresAt > Date.now()) return found;
    sessions.delete(raw);
  }
  const token = randomBytes(32).toString("base64url");
  const csrfToken = randomBytes(32).toString("base64url");
  const session: DevSession = { token, persona: DEV_PERSONAS[0], csrfToken, expiresAt: Date.now() + 8 * 3600_000 };
  sessions.set(token, session);
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
  return session;
}

function requireSession(req: IncomingMessage): DevSession {
  const raw = parseCookies(req)[COOKIE_NAME];
  if (!raw) throw new PortalApiError(401, "PORTAL_AUTH_REQUIRED");
  const found = sessions.get(raw);
  if (!found || found.expiresAt <= Date.now()) {
    sessions.delete(raw);
    throw new PortalApiError(401, "PORTAL_SESSION_EXPIRED");
  }
  return found;
}

function toActor(s: DevSession): PortalActor {
  return { ...s.persona, csrfToken: s.csrfToken };
}

function toWaCaller(s: DevSession): WaCaller {
  return {
    subject: s.persona.subject,
    role: s.persona.role,
    members: s.persona.members,
    canManage: s.persona.canManageWhatsApp,
    csrfToken: s.csrfToken,
  };
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(res: ServerResponse, status: number, payload: unknown, requestId?: string): void {
  setSecurityHeaders(res);
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  if (requestId) res.setHeader("X-Request-Id", requestId);
  res.statusCode = status;
  res.end(JSON.stringify(payload));
}

function readJsonBody(req: IncomingMessage): Promise<any> {
  return new Promise((resolveBody, rejectBody) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        rejectBody(new PortalApiError(413, "PORTAL_BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (total === 0) return resolveBody({});
      try {
        resolveBody(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        rejectBody(new PortalApiError(400, "PORTAL_INVALID_JSON"));
      }
    });
    req.on("error", () => rejectBody(new PortalApiError(400, "PORTAL_BODY_READ_FAILED")));
  });
}

function serveStaticFile(staticRoot: string, pathname: string, res: ServerResponse): boolean {
  const safePath = pathname === "/" ? "/index.html" : pathname;
  let decoded: string;
  try {
    decoded = decodeURIComponent(safePath);
  } catch {
    return false;
  }
  const candidate = resolve(staticRoot, "." + decoded);
  if (candidate !== staticRoot && !candidate.startsWith(staticRoot + sep)) return false;

  let target = candidate;
  if (!existsSync(target) || statSync(target).isDirectory()) {
    if (extname(decoded)) return false;
    target = join(staticRoot, "index.html");
    if (!existsSync(target)) return false;
  }

  const ext = extname(target).toLowerCase();
  const mime = MIME_TYPES[ext] ?? "application/octet-stream";
  setSecurityHeaders(res);
  res.setHeader("Content-Type", mime);
  res.setHeader("Cache-Control", ext === ".html" ? "no-store" : "public, max-age=3600");
  res.statusCode = 200;
  res.end(readFileSync(target));
  return true;
}

function start() {
  const lmpsEnv = process.env.LMPS_ENV ?? "";
  if (lmpsEnv !== "local" && lmpsEnv !== "staging_shadow" && lmpsEnv !== "observation-shadow") {
    throw new Error("PORTAL_STANDALONE_REQUIRES_LMPS_ENV_LOCAL_OR_OBSERVATION_SHADOW");
  }
  const repoRoot = resolve(process.env.LMPS_REPO_ROOT || resolve(__dirname, "../../.."));
  const stateDir = process.env.LMPS_PORTAL_STATE_DIR ? resolve(process.env.LMPS_PORTAL_STATE_DIR) : undefined;
  const staticDir = process.env.LMPS_PORTAL_STATIC_DIR ? resolve(process.env.LMPS_PORTAL_STATIC_DIR) : undefined;
  const port = Number(process.env.LMPS_PORTAL_DEV_PORT || 8787);
  const host = (process.env.LMPS_PORTAL_HOST || "127.0.0.1").trim();

  const auditStore = new PortalAuditStore(stateDir ? join(stateDir, "audit.jsonl") : undefined);
  const idemLedger = new IdempotencyLedger();
  const waService = new WahaWhatsAppPortalService(
    process.env.LMPS_WAHA_URL || "http://127.0.0.1:3080",
    process.env.LMPS_WAHA_API_KEY || "",
    process.env.LMPS_WA_STATE_FILE ?? (stateDir ? join(stateDir, "wa-live.json") : undefined),
    process.env.LMPS_WAHA_SESSION || "default",
  );
  const opsService = new PortalOperationsService(auditStore, idemLedger, stateDir ? join(stateDir, "ops.json") : undefined);
  const invService = new PortalInvestigationsService(auditStore, idemLedger, stateDir ? join(stateDir, "inv.json") : undefined);
  const govService = new PortalGovAdminService(auditStore, idemLedger, stateDir ? join(stateDir, "gov.json") : undefined);
  const feedbackFile = stateDir ? join(stateDir, "core-feedback.json") : undefined;
  const trainingSummaryFile = stateDir ? join(stateDir, "core-training-summary.json") : undefined;
  const merchantCandidatesFile = stateDir ? join(stateDir, "merchant-candidates.json") : undefined;
  const mlSummaryFile = stateDir ? join(stateDir, "core-ml-summary.json") : undefined;
  const graphSummaryFile = stateDir ? join(stateDir, "core-graph-summary.json") : undefined;
  const decisionReportFile = process.env.LMPS_SHADOW_DECISION_FILE || (stateDir ? join(stateDir, "core-decision-latest.json") : undefined);
  const qualityReportFile = stateDir ? join(stateDir, "core-quality-report.json") : undefined;
  const uncertaintyQueueFile = stateDir ? join(stateDir, "uncertainty-queue.json") : undefined;
  const signalsFile = stateDir ? join(stateDir, "member-signals.jsonl") : undefined;
  const trainingHistoryFile = stateDir ? join(stateDir, "training-history.jsonl") : undefined;

  type CoreFeedbackDoc = {
    contract: "lmps-core-feedback-v1";
    updatedAtUtc: string;
    watchlistTokens: string[];
    restrictedTokens: string[];
    allowlistTokens: string[];
    confirmedFraudTokens: string[];
    confirmedLegitTokens: string[];
    approvedMerchants: string[];
    falsePositiveCount: Record<string, number>;
  };

  let fpCounts: Record<string, number> = {};
  const approvedMerchantsSet = new Set<string>();
  if (feedbackFile && existsSync(feedbackFile)) {
    try {
      const prev = JSON.parse(readFileSync(feedbackFile, "utf8")) as Partial<CoreFeedbackDoc>;
      if (prev && prev.falsePositiveCount && typeof prev.falsePositiveCount === "object") {
        fpCounts = { ...prev.falsePositiveCount };
      }
      if (prev && Array.isArray(prev.approvedMerchants)) {
        for (const mTok of prev.approvedMerchants) {
          const norm = String(mTok || "").toLowerCase().trim();
          if (/^[0-9a-f]{12}$/.test(norm)) approvedMerchantsSet.add(norm);
        }
      }
    } catch {
      fpCounts = {};
    }
  }

  let lastFeedbackDoc: CoreFeedbackDoc = {
    contract: "lmps-core-feedback-v1",
    updatedAtUtc: new Date().toISOString(),
    watchlistTokens: [],
    restrictedTokens: [],
    allowlistTokens: [],
    confirmedFraudTokens: [],
    confirmedLegitTokens: [],
    approvedMerchants: [...approvedMerchantsSet].sort(),
    falsePositiveCount: fpCounts,
  };

  const syncCoreFeedback = () => {
    const sysActor: PortalActor = { ...DEV_PERSONAS[0], csrfToken: "" };
    const entries = govService.listLists(sysActor).entries;
    const nowMs = Date.now();
    const watchSet = new Set<string>();
    const restrSet = new Set<string>();
    for (const e of entries) {
      if (e.status !== "ACTIVE") continue;
      if (e.expiresAt && Date.parse(e.expiresAt) <= nowMs) continue;
      const tok = String(e.entityHashPrefix12 || "").toLowerCase().trim();
      if (!/^[0-9a-f]{12}$/.test(tok)) continue;
      if (e.kind === "RESTRICTION") restrSet.add(tok);
      else watchSet.add(tok);
    }
    const fraudSet = new Set<string>();
    const legitSet = new Set<string>();
    const labels = govService.listLabels(sysActor).labels;
    for (const lbl of labels) {
      if (lbl.status !== "VERIFIED") continue;
      const refClean = String(lbl.sourceTxRef || "").toLowerCase().trim();
      const hexMatch = refClean.match(/\b([0-9a-f]{12}|[0-9a-f]{64})\b/);
      if (!hexMatch) continue;
      const tok = hexMatch[1].slice(0, 12);
      if (lbl.classification === "CONFIRMED_FRAUD") fraudSet.add(tok);
      else if (lbl.classification === "CONFIRMED_LEGITIMATE") legitSet.add(tok);
    }
    const allowSet = new Set<string>();
    for (const tok of approvedMerchantsSet) {
      if (!watchSet.has(tok) && !restrSet.has(tok) && !fraudSet.has(tok)) allowSet.add(tok);
    }
    for (const tok of legitSet) {
      if (!watchSet.has(tok) && !restrSet.has(tok) && !fraudSet.has(tok)) allowSet.add(tok);
    }
    for (const [tok, cnt] of Object.entries(fpCounts)) {
      if (cnt >= 2 && /^[0-9a-f]{12}$/.test(tok) && !watchSet.has(tok) && !restrSet.has(tok) && !fraudSet.has(tok)) {
        allowSet.add(tok);
      }
    }
    lastFeedbackDoc = {
      contract: "lmps-core-feedback-v1",
      updatedAtUtc: new Date().toISOString(),
      watchlistTokens: [...watchSet].sort(),
      restrictedTokens: [...restrSet].sort(),
      allowlistTokens: [...allowSet].sort(),
      confirmedFraudTokens: [...fraudSet].sort(),
      confirmedLegitTokens: [...legitSet].sort(),
      approvedMerchants: [...approvedMerchantsSet].sort(),
      falsePositiveCount: { ...fpCounts },
    };
    if (feedbackFile && stateDir) {
      try {
        mkdirSync(stateDir, { recursive: true, mode: 0o700 });
        const tmp = `${feedbackFile}.tmp`;
        writeFileSync(tmp, JSON.stringify(lastFeedbackDoc, null, 2), { mode: 0o600 });
        renameSync(tmp, feedbackFile);
      } catch {
        // Fail-safe: never break portal API if disk write fails transiently
      }
    }
  };
  syncCoreFeedback();

  const readJsonOpt = (filePath?: string) => {
    if (!filePath || !existsSync(filePath)) return null;
    try {
      return JSON.parse(readFileSync(filePath, "utf8"));
    } catch {
      return null;
    }
  };
  const readCoreTrainingSummary = () => readJsonOpt(trainingSummaryFile);
  const readCoreMLSummary = () => readJsonOpt(mlSummaryFile);
  const readCoreGraphSummary = () => readJsonOpt(graphSummaryFile);
  const readCoreDecisionReport = () => {
    try {
      if (!decisionReportFile || !existsSync(decisionReportFile)) return null;
      const info = statSync(decisionReportFile);
      return info.isFile() && info.size <= 8 * 1024 * 1024 ? readJsonOpt(decisionReportFile) : null;
    } catch { return null; }
  };
  const readCoreQualityReport = () => {
    const saved = readJsonOpt(qualityReportFile);
    const report = saved ? { ...saved, fraudAccuracyEstablished: false,
      labelBasis: saved.labelBasis ?? "LEGACY_PROXY_METRICS_UNVERIFIED" } : null;
    if (!report || !report.rollbackSucceeded || !report.autoRollbackTriggered) return report;
    const loaded = readCoreDecisionReport();
    const loadedAt = Date.parse(loaded?.generatedAtUtc ?? "");
    const age = Date.now() - loadedAt;
    const expected = Object.entries(report.restoredModelDigests ?? {});
    const acknowledged = loaded?.contract === "lmps-core-decision-batch-v1" &&
      loaded.configuration === report.configuration && age >= 0 && age <= 120_000 &&
      loadedAt >= Date.parse(report.generatedAtUtc) && expected.length > 0 &&
      expected.every(([kind, digest]) => loaded.modelDigests?.[kind] === digest);
    return { ...report, rollbackAcknowledged: acknowledged,
      supervisedStatus: acknowledged ? "ROLLBACK_PROTECTED" : "ROLLBACK_RESTORED_PENDING_RELOAD" };
  };
  const readUncertaintyQueue = () =>
    readJsonOpt(uncertaintyQueueFile) ?? { contract: "lmps-uncertainty-queue-v1", generatedAtUtc: null, count: 0, items: [] };
  const readTrainingHistory = () => {
    if (!trainingHistoryFile || !existsSync(trainingHistoryFile)) return [];
    try {
      return readFileSync(trainingHistoryFile, "utf8")
        .split("\n")
        .filter((l) => l.trim().length > 0)
        .slice(-50)
        .reverse()
        .map((l) => {
          try { return JSON.parse(l); } catch { return null; }
        })
        .filter(Boolean);
    } catch {
      return [];
    }
  };
  const readMerchantCandidates = () => {
    if (!merchantCandidatesFile || !existsSync(merchantCandidatesFile)) {
      return { contract: "lmps-merchant-candidates-v1", generatedAtUtc: null, count: 0, candidates: [] };
    }
    try {
      return JSON.parse(readFileSync(merchantCandidatesFile, "utf8"));
    } catch {
      return { contract: "lmps-merchant-candidates-v1", generatedAtUtc: null, count: 0, candidates: [] };
    }
  };
  const shadowService = new ShadowRulesPortalService({
    repoRoot,
    workerBin: process.env.LMPS_SHADOW_WORKER_BIN,
    observationConfig: process.env.LMPS_OBSERVATION_CONFIG,
    adminDatabaseUrl: process.env.LMPS_OBSERVATION_ADMIN_DATABASE_URL,
    runtimeDatabaseUrl: process.env.LMPS_OBSERVATION_DATABASE_URL,
    lmpsEnv: process.env.LMPS_WORKER_ENV || (lmpsEnv === "staging_shadow" ? "observation-shadow" : lmpsEnv),
  });

  const server = createServer(async (req, res) => {
    const requestId = randomUUID();
    const method = (req.method ?? "GET").toUpperCase();
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    const pathname = url.pathname;
    const csrf = typeof req.headers["x-csrf-token"] === "string" ? req.headers["x-csrf-token"] : "";

    try {
      // --- PC08: WhatsApp 12 endpoints (/api/portal/whatsapp*) backed by live WAHA gateway (zero mock) ---
      if (pathname === "/api/portal/whatsapp" || pathname.startsWith("/api/portal/whatsapp/")) {
        const sub = pathname.slice("/api/portal/whatsapp".length);
        try {
          if (method === "GET" && (sub === "" || sub === "/")) {
            const s = getOrDefaultSession(req, res);
            return sendJson(res, 200, await waService.bootstrap(toWaCaller(s), url.searchParams.get("bank") || "All permitted members"), requestId);
          }
          if (method === "POST" && sub === "/sessions") {
            const body = await readJsonBody(req);
            return sendJson(res, 201, await waService.beginSession(toWaCaller(requireSession(req)), csrf, body), requestId);
          }
          let m: RegExpMatchArray | null;
          if ((m = sub.match(/^\/sessions\/([^/]+)$/))) {
            const id = decodeURIComponent(m[1]);
            if (method === "GET") return sendJson(res, 200, await waService.getSession(toWaCaller(requireSession(req)), id), requestId);
            if (method === "DELETE") {
              await waService.cancelSession(toWaCaller(requireSession(req)), csrf, id);
              return sendJson(res, 200, { cancelled: true }, requestId);
            }
          }
          if (method === "POST" && (m = sub.match(/^\/sessions\/([^/]+)\/refresh$/))) {
            return sendJson(res, 200, await waService.refreshSession(toWaCaller(requireSession(req)), csrf, decodeURIComponent(m[1])), requestId);
          }
          if (method === "GET" && (m = sub.match(/^\/connections\/([^/]+)\/destinations$/))) {
            return sendJson(res, 200, await waService.getDestinations(toWaCaller(requireSession(req)), decodeURIComponent(m[1])), requestId);
          }
          if (method === "GET" && (m = sub.match(/^\/connections\/([^/]+)\/configuration$/))) {
            return sendJson(res, 200, await waService.getConfiguration(toWaCaller(requireSession(req)), decodeURIComponent(m[1])), requestId);
          }
          if (method === "PUT" && (m = sub.match(/^\/connections\/([^/]+)\/configuration\/destinations$/))) {
            const body = await readJsonBody(req);
            return sendJson(res, 200, await waService.saveDestinations(toWaCaller(requireSession(req)), csrf, decodeURIComponent(m[1]), body), requestId);
          }
          if (method === "PUT" && (m = sub.match(/^\/connections\/([^/]+)\/configuration\/automation$/))) {
            const body = await readJsonBody(req);
            return sendJson(res, 200, await waService.setAutomation(toWaCaller(requireSession(req)), csrf, decodeURIComponent(m[1]), body), requestId);
          }
          if (method === "POST" && (m = sub.match(/^\/connections\/([^/]+)\/disconnect$/))) {
            return sendJson(res, 200, await waService.disconnect(toWaCaller(requireSession(req)), csrf, decodeURIComponent(m[1])), requestId);
          }
          if (method === "POST" && (m = sub.match(/^\/connections\/([^/]+)\/test-messages$/))) {
            const body = await readJsonBody(req);
            return sendJson(res, 200, await waService.sendTest(toWaCaller(requireSession(req)), csrf, decodeURIComponent(m[1]), body), requestId);
          }
          if (method === "GET" && (m = sub.match(/^\/test-messages\/([^/]+)$/))) {
            return sendJson(res, 200, await waService.getTestStatus(toWaCaller(requireSession(req)), decodeURIComponent(m[1])), requestId);
          }
          return sendJson(res, 404, { code: "unavailable" }, requestId);
        } catch (err) {
          if (err instanceof WaHttpError) return sendJson(res, err.status, { code: err.code }, requestId);
          if (err instanceof PortalApiError) return sendJson(res, err.status, { code: "forbidden" }, requestId);
          return sendJson(res, 503, { code: "unavailable" }, requestId);
        }
      }

      // --- PC03-PC07 + Shadow Core (/api/portal/v1/*) ---
      if (pathname.startsWith("/api/portal/v1/")) {
        const sub = pathname.slice("/api/portal/v1".length);
        let m: RegExpMatchArray | null;

        // Session
        if (sub === "/session") {
          if (method === "POST") {
            const body = await readJsonBody(req);
            const personaId = typeof body?.personaId === "string" ? body.personaId : "LA-07";
            const persona = DEV_PERSONAS.find((p) => p.subject === personaId);
            if (!persona) return sendJson(res, 422, { code: "PORTAL_PERSONA_INVALID" }, requestId);
            const token = randomBytes(32).toString("base64url");
            const csrfToken = randomBytes(32).toString("base64url");
            sessions.set(token, { token, persona, csrfToken, expiresAt: Date.now() + 8 * 3600_000 });
            res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
            return sendJson(res, 201, {
              contract: "lmps-portal-session-v1", identityMode: "LOCAL_DEV_BROWSER_SESSION",
              subject: persona.subject, role: persona.role, name: persona.name, organization: persona.organization,
              members: persona.members, csrfToken, realIdentityIntegration: "BLOCKED", ...SAFETY_ENVELOPE,
            }, requestId);
          }
          if (method === "GET") {
            const s = getOrDefaultSession(req, res);
            return sendJson(res, 200, {
              contract: "lmps-portal-session-v1", identityMode: "LOCAL_DEV_BROWSER_SESSION",
              subject: s.persona.subject, role: s.persona.role, name: s.persona.name, organization: s.persona.organization,
              members: s.persona.members, csrfToken: s.csrfToken, realIdentityIntegration: "BLOCKED", ...SAFETY_ENVELOPE,
            }, requestId);
          }
          if (method === "DELETE") {
            const s = requireSession(req);
            checkCsrf(toActor(s), csrf);
            sessions.delete(s.token);
            res.setHeader("Set-Cookie", `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
            return sendJson(res, 200, { contract: "lmps-portal-session-v1", state: "LOGGED_OUT" }, requestId);
          }
        }

        // Overview & Health
        if (method === "GET" && sub === "/overview") {
          const actor = toActor(getOrDefaultSession(req, res));
          const [alerts, shadow] = await Promise.all([
            shadowService.listShadowAlerts(actor.members, "OPEN", 50),
            shadowService.getShadowStatus(),
          ]);
          const cases = invService.listCases(actor).cases;
          const appeals = invService.listAppeals(actor).appeals;
          const approvals = govService.listApprovals(actor).approvals.filter((a) => a.status === "PENDING");
          const notifs = invService.listNotifications(actor);
          return sendJson(res, 200, {
            contract: "lmps-portal-overview-v1", state: "AVAILABLE", members: actor.members,
            counts: {
              openShadowAlerts: alerts.alerts.length,
              openCases: cases.filter((c) => c.status !== "Resolved").length,
              openAppeals: appeals.filter((a) => a.status !== "Resolved").length,
              pendingApprovals: approvals.length,
              unreadNotifications: notifs.unreadCount,
              lockedRules: 41, totalOfficialRules: 58,
            },
            shadowEngine: shadow, ...SAFETY_ENVELOPE,
          }, requestId);
        }
        if (method === "GET" && sub === "/health") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, {
            contract: "lmps-portal-health-v1", state: "AVAILABLE", identityMode: "LOCAL_DEV_BROWSER_SESSION",
            shadowEngine: await shadowService.getShadowStatus(), whatsappContract: "lmps-portal-whatsapp-v1",
            whatsappAutoDispatch: waService.getAutoDispatchStats(),
            coreTraining: readCoreTrainingSummary(),
            coreML: readCoreMLSummary(),
            coreGraph: readCoreGraphSummary(),
            coreQuality: readCoreQualityReport(),
            coreFeedback: {
              updatedAtUtc: lastFeedbackDoc.updatedAtUtc,
              watchlistCount: lastFeedbackDoc.watchlistTokens.length,
              restrictedCount: lastFeedbackDoc.restrictedTokens.length,
              allowlistCount: lastFeedbackDoc.allowlistTokens.length,
              confirmedFraudCount: lastFeedbackDoc.confirmedFraudTokens.length,
              confirmedLegitCount: lastFeedbackDoc.confirmedLegitTokens.length,
              approvedMerchantsCount: lastFeedbackDoc.approvedMerchants.length,
            },
            stagesAvailable: ["PC03", "PC04", "PC05", "PC06", "PC07", "PC08", "SHADOW_41_RULES", "WAHA_AUTO_ALERT", "CORE_SELF_TRAINING", "BEHAVIORAL_FINGERPRINT_V2", "FEATURE_SNAPSHOT_STORE", "AI_ISOLATION_FOREST_256", "GRAPH_RISK_PROPAGATION", "SMURFING_AND_PEER_CLUSTERING", "ACTIVE_LEARNING_QUALITY", "FIVE_BRAIN_ENSEMBLE", "REDIS_HOT_STATE", "UNCERTAINTY_SAMPLING", "DRIFT_AUTO_ROLLBACK", "MEMBER_SIGNALS_58_RULES"],
            staticPortalServed: Boolean(staticDir), ...SAFETY_ENVELOPE,
          }, requestId);
        }
        if (method === "GET" && sub === "/training/candidates") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, { ...readMerchantCandidates(), approvedMerchants: lastFeedbackDoc.approvedMerchants, ...SAFETY_ENVELOPE }, requestId);
        }
        if (method === "POST" && (m = sub.match(/^\/training\/candidates\/([0-9a-fA-F]{12})\/approve$/))) {
          const actor = toActor(requireSession(req));
          if (!actor.canApprove && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
          checkCsrf(actor, csrf);
          const body = await readJsonBody(req);
          const reason = typeof body?.reason === "string" && body.reason.trim().length >= 3 ? body.reason.trim() : "";
          if (!reason) throw new PortalApiError(422, "PORTAL_REASON_REQUIRED");
          const prefix = m[1].toLowerCase();
          approvedMerchantsSet.add(prefix);
          syncCoreFeedback();
          auditStore.record({
            requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
            action: "merchant_candidate.approve", entityType: "merchant_candidate", entityId: prefix,
            member: "ALL", result: "OK", code: "200", reason,
          });
          return sendJson(res, 200, {
            contract: "lmps-merchant-candidates-v1",
            approvedPrefix12: prefix,
            approvedMerchantsCount: lastFeedbackDoc.approvedMerchants.length,
            ...SAFETY_ENVELOPE,
          }, requestId);
        }
        if (method === "GET" && sub === "/training/review-queue") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, { ...readUncertaintyQueue(), ...SAFETY_ENVELOPE }, requestId);
        }
        if (method === "GET" && sub === "/training/quality") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, { ...(readCoreQualityReport() ?? { contract: "lmps-core-quality-v1", driftStatus: "PENDING" }), ...SAFETY_ENVELOPE }, requestId);
        }
        if (method === "GET" && sub === "/training/history") {
          getOrDefaultSession(req, res);
          const runs = readTrainingHistory();
          return sendJson(res, 200, { contract: "lmps-training-history-v1", count: runs.length, runs, ...SAFETY_ENVELOPE }, requestId);
        }
        if (method === "GET" && sub === "/training/decisions") {
          const actor = toActor(requireSession(req));
          const doc = readCoreDecisionReport();
          if (!doc || doc.contract !== "lmps-core-decision-batch-v1" || !Array.isArray(doc.records)) {
            return sendJson(res, 200, { contract: "lmps-core-decisions-v1", state: "UNAVAILABLE", records: [], ...SAFETY_ENVELOPE }, requestId);
          }
          const memberScope = new Set(actor.members.map((member) => member.toUpperCase()));
          const records = doc.records.filter((row: any) => row &&
            (memberScope.has(String(row.fromMember ?? "").trim().toUpperCase()) ||
             memberScope.has(String(row.toMember ?? "").trim().toUpperCase())));
          return sendJson(res, 200, {
            contract: "lmps-core-decisions-v1", state: "AVAILABLE", generatedAtUtc: doc.generatedAtUtc,
            fresh: Number.isFinite(Date.parse(doc.generatedAtUtc)) &&
              Date.now() >= Date.parse(doc.generatedAtUtc) && Date.now() - Date.parse(doc.generatedAtUtc) <= 120_000,
            modelVersions: doc.modelVersions, count: records.length, records,
            ...SAFETY_ENVELOPE,
          }, requestId);
        }
        // Phase 6.2 + Phase 1.1: Zero-PII Member Bank Intelligence & Inquiry Signal Ingest Webhook
        if (method === "POST" && sub === "/ingest/signals") {
          const configuredKey = (process.env.LMPS_SIGNAL_API_KEY || "").trim();
          const hdrKey = typeof req.headers["x-lmps-signal-key"] === "string" ? req.headers["x-lmps-signal-key"].trim() : "";
          let actorLabel = "SIGNAL_KEY";
          if (configuredKey && hdrKey && hdrKey.length === configuredKey.length && timingSafeEqual(Buffer.from(hdrKey), Buffer.from(configuredKey))) {
            actorLabel = "BANK_FEED_API_KEY";
          } else {
            const actor = toActor(requireSession(req));
            if (!actor.canManageLists && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
            checkCsrf(actor, csrf);
            actorLabel = actor.subject;
          }
          const body = await readJsonBody(req);
          const items = Array.isArray(body?.signals) ? body.signals : [body];
          if (items.length === 0 || items.length > 200) throw new PortalApiError(422, "PORTAL_SIGNALS_BATCH_INVALID");
          const allowedSigTypes = new Set(["NEW_DEVICE", "AUTH_CHANGE", "FRAUD_REPORT", "OPEN_CASE", "PRIOR_SUSPENSION", "CROSS_BORDER_FIRST", "NEAR_TIER_LIMIT"]);
          const lines: string[] = [];
          const nowUtc = new Date().toISOString();
          for (const rawItem of items) {
            const kind = String(rawItem?.kind || "MEMBER_SIGNAL").toUpperCase().trim();
            const sourceBank = String(rawItem?.sourceBank || "").trim().slice(0, 24);
            if (kind === "INQUIRY") {
              const fromM = String(rawItem?.fromMember || "").trim().slice(0, 24);
              const toM = String(rawItem?.toMember || "").trim().slice(0, 24);
              const fromKey = String(rawItem?.fromAccountKey || "").trim().slice(0, 64);
              const toKey = String(rawItem?.toAccountKey || "").trim().slice(0, 64);
              if (!fromM || !toM || !fromKey || !toKey) throw new PortalApiError(422, "PORTAL_INQUIRY_SIGNAL_INVALID");
              lines.push(JSON.stringify({
                contract: "lmps-member-signal-v1", kind: "INQUIRY",
                observedAtUtc: typeof rawItem?.observedAtUtc === "string" && rawItem.observedAtUtc ? rawItem.observedAtUtc : nowUtc,
                sourceBank: sourceBank || fromM,
                fromMember: fromM, fromAccountKey: fromKey, toMember: toM, toAccountKey: toKey,
                result: String(rawItem?.result || "OK").trim().slice(0, 32),
                qrType: String(rawItem?.qrType || "").trim().slice(0, 16),
                reference: String(rawItem?.reference || "").trim().slice(0, 64),
                accountCurrency: String(rawItem?.accountCurrency || "LAK").trim().slice(0, 8),
              }));
            } else if (kind === "MEMBER_SIGNAL") {
              const tok = String(rawItem?.entityToken || "").toLowerCase().trim();
              const sigType = String(rawItem?.signalType || "").toUpperCase().trim();
              if (!/^[0-9a-f]{12}([0-9a-f]{52})?$/.test(tok) || !allowedSigTypes.has(sigType)) {
                throw new PortalApiError(422, "PORTAL_MEMBER_SIGNAL_INVALID");
              }
              lines.push(JSON.stringify({
                contract: "lmps-member-signal-v1", kind: "MEMBER_SIGNAL",
                observedAtUtc: typeof rawItem?.observedAtUtc === "string" && rawItem.observedAtUtc ? rawItem.observedAtUtc : nowUtc,
                sourceBank: sourceBank || "MEMBER",
                entityToken: tok, signalType: sigType,
              }));
            } else {
              throw new PortalApiError(422, "PORTAL_SIGNAL_KIND_INVALID");
            }
          }
          if (signalsFile && stateDir) {
            mkdirSync(stateDir, { recursive: true, mode: 0o700 });
            appendFileSync(signalsFile, lines.join("\n") + "\n", { mode: 0o600 });
          }
          auditStore.record({
            requestId, actor: actorLabel, role: "SIGNAL_INGEST", organization: "LAPNET",
            action: "signals.ingest", entityType: "member_signal", entityId: `batch:${lines.length}`,
            member: "ALL", result: "OK", code: "202", reason: `Ingested ${lines.length} Zero-PII signal(s)`,
          });
          return sendJson(res, 202, { contract: "lmps-member-signal-v1", accepted: lines.length, ...SAFETY_ENVELOPE }, requestId);
        }
        if (method === "GET" && sub === "/shadow/status") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, await shadowService.getShadowStatus(), requestId);
        }

        // PC03 Operations (enriched with live Zero-PII PostgreSQL observations when attached)
        if (method === "GET" && sub === "/transactions/stream") {
          const actor = toActor(getOrDefaultSession(req, res));
          const cursor = url.searchParams.get("cursor") ?? undefined;
          if (cursor && !cursor.startsWith("cur-")) {
            return sendJson(res, 409, { code: "STREAM_RESYNC_REQUIRED", ...SAFETY_ENVELOPE }, requestId);
          }
          const live = await shadowService.listShadowObservations(actor.members, 100);
          return sendJson(res, 200, live, requestId);
        }
        if (method === "GET" && sub === "/reconciliation") return sendJson(res, 200, opsService.listReconciliation(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "GET" && (m = sub.match(/^\/reconciliation\/([^/]+)$/))) return sendJson(res, 200, opsService.getReconciliation(toActor(getOrDefaultSession(req, res)), decodeURIComponent(m[1])), requestId);
        if (method === "POST" && (m = sub.match(/^\/reconciliation\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 200, opsService.commandReconciliation(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req)), requestId);
        }
        if (method === "GET" && sub === "/reversals") {
          const actor = toActor(getOrDefaultSession(req, res));
          const base = opsService.listReversals(actor);
          const live = await shadowService.listShadowObservations(actor.members, 200);
          const liveRevs = live.items
            .filter((r: any) => Boolean(r.shouldRevert))
            .map((r: any) => ({
              id: `REV-${r.sourceId}`,
              sourceTxRef: r.reference,
              member: r.fromMember,
              toMember: r.toMember,
              amountMinor: r.amount,
              status: r.sourceResult === "OK" ? "Pending" : "Unknown",
              updatedAt: r.observedAt,
              reason: r.sourceResult,
              financialOutcome: null,
            }));
          const combined = [...liveRevs, ...base.items];
          return sendJson(res, 200, { ...base, items: combined, reversals: combined }, requestId);
        }
        if (method === "GET" && (m = sub.match(/^\/reversals\/([^/]+)$/))) return sendJson(res, 200, opsService.getReversal(toActor(getOrDefaultSession(req, res)), decodeURIComponent(m[1])), requestId);
        if (method === "POST" && (m = sub.match(/^\/reversals\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 200, opsService.commandReversal(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req)), requestId);
        }
        if (method === "GET" && sub === "/members/monitoring") {
          const actor = toActor(getOrDefaultSession(req, res));
          const base = opsService.getMemberMonitoring(actor);
          const live = await shadowService.listShadowObservations(actor.members, 200);
          if (live.items.length > 0) {
            const byMember = new Map<string, { total: number; ok: number; fail: number; unknown: number; lastSeen: string }>();
            for (const r of live.items) {
              for (const code of [r.fromMember, r.toMember]) {
                if (!code || !actor.members.includes(code)) continue;
                const entry = byMember.get(code) ?? { total: 0, ok: 0, fail: 0, unknown: 0, lastSeen: "" };
                entry.total++;
                if (r.sourceResult === "OK") entry.ok++;
                else if (r.sourceResult === "UNKNOWN" || !r.sourceResult) entry.unknown++;
                else entry.fail++;
                if (!entry.lastSeen || String(r.txtime) > entry.lastSeen) entry.lastSeen = String(r.txtime);
                byMember.set(code, entry);
              }
            }
            const enriched = base.banks.map((bItem: any) => {
              const stats = byMember.get(bItem.code);
              return stats
                ? { ...bItem, member: bItem.code, telemetryState: "OBSERVED_LIVE", observedCount: stats.total, okCount: stats.ok, failCount: stats.fail, unknownCount: stats.unknown, lastSeen: stats.lastSeen }
                : { ...bItem, member: bItem.code, telemetryState: bItem.probeStatus };
            });
            return sendJson(res, 200, { ...base, banks: enriched, members: enriched }, requestId);
          }
          const normalizedBanks = base.banks.map((bItem: any) => ({ ...bItem, member: bItem.code, telemetryState: bItem.probeStatus }));
          return sendJson(res, 200, { ...base, banks: normalizedBanks, members: normalizedBanks }, requestId);
        }
        if (method === "GET" && (m = sub.match(/^\/members\/([^/]+)\/monitoring$/))) return sendJson(res, 200, opsService.getMemberMonitoring(toActor(getOrDefaultSession(req, res)), decodeURIComponent(m[1])), requestId);
        if (method === "GET" && sub === "/latency") {
          const actor = toActor(getOrDefaultSession(req, res));
          const base = opsService.getLatency(actor);
          const live = await shadowService.listShadowObservations(actor.members, 200);
          if (live.items.length > 0) {
            const byRoute = new Map<string, { from: string; to: string; responses: number[]; observed: string }>();
            for (const r of live.items) {
              if (typeof r.latencyMs !== "number" || !Number.isFinite(r.latencyMs)) continue;
              const key = `${r.fromMember}->${r.toMember}`;
              const entry = byRoute.get(key) ?? { from: r.fromMember, to: r.toMember, responses: [] as number[], observed: String(r.txtime || "") };
              entry.responses.push(Number(r.latencyMs));
              if (String(r.txtime || "") > entry.observed) entry.observed = String(r.txtime || "");
              byRoute.set(key, entry);
            }
            const routes = [...byRoute.entries()].map(([id, v]) => ({
              id,
              from: v.from,
              to: v.to,
              observed: v.observed,
              responses: v.responses,
              state: "OBSERVED_LIVE",
            }));
            return sendJson(res, 200, { ...base, routes }, requestId);
          }
          return sendJson(res, 200, base, requestId);
        }
        if (method === "GET" && sub === "/reports/summary") return sendJson(res, 200, opsService.getReportsSummary(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "GET" && sub === "/report-jobs") return sendJson(res, 200, opsService.listReportJobs(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/report-jobs") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 201, opsService.createReportJob(actor, requestId, await readJsonBody(req)), requestId);
        }
        if (method === "GET" && (m = sub.match(/^\/report-jobs\/([^/]+)\/artifact$/))) {
          const actor = toActor(requireSession(req));
          const art = opsService.getReportArtifact(actor, decodeURIComponent(m[1]));
          setSecurityHeaders(res);
          res.setHeader("Cache-Control", "no-store");
          res.setHeader("Content-Type", art.contentType);
          res.setHeader("X-Artifact-SHA256", art.sha256);
          res.statusCode = 200;
          return res.end(art.content);
        }

        // PC04 Notifications, Alerts, Deliveries, Cases, Appeals
        if (method === "GET" && sub === "/notifications") return sendJson(res, 200, invService.listNotifications(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/notifications/read") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          const body = await readJsonBody(req);
          return sendJson(res, 200, invService.markNotificationsRead(actor, body?.ids, body?.read !== false), requestId);
        }
        if (method === "GET" && sub === "/alerts") {
          const limit = Math.min(Math.max(Number(url.searchParams.get("limit")) || 50, 1), 200);
          return sendJson(res, 200, await shadowService.listShadowAlerts(toActor(getOrDefaultSession(req, res)).members, url.searchParams.get("state") || "ALL", limit), requestId);
        }
        if (method === "POST" && (m = sub.match(/^\/alerts\/([^/]+)\/notify-whatsapp$/))) {
          const s = requireSession(req);
          const actor = toActor(s);
          if (!actor.canManageWhatsApp && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
          const alertId = decodeURIComponent(m[1]);
          const allAlerts = await shadowService.listShadowAlerts(actor.members, "ALL", 100);
          const found = allAlerts.alerts.find((a: any) => String(a.id) === alertId);
          if (!found) throw new PortalApiError(404, "PORTAL_ALERT_NOT_FOUND");
          const portalBaseUrl = process.env.LMPS_PORTAL_PUBLIC_URL || `http://${host}:${port}`;
          try {
            const dispatched = await waService.dispatchSingleAlertNow(
              toWaCaller(s),
              csrf,
              found,
              shadowService.getRulesCatalog().rules,
              portalBaseUrl,
            );
            return sendJson(res, 200, { contract: "lmps-portal-whatsapp-dispatch-v1", alertId, ...dispatched, ...SAFETY_ENVELOPE }, requestId);
          } catch (err) {
            if (err instanceof WaHttpError) return sendJson(res, err.status, { code: err.code }, requestId);
            throw err;
          }
        }
        if (method === "POST" && (m = sub.match(/^\/alerts\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
          checkCsrf(actor, csrf);
          const body = await readJsonBody(req);
          const mapCmd: Record<string, string> = { acknowledge: "ACKNOWLEDGED", resolve: "RESOLVED", "false-positive": "FALSE_POSITIVE" };
          const nextState = mapCmd[String(body?.command ?? "")];
          const reason = typeof body?.reason === "string" ? body.reason.trim() : "";
          if (!nextState || !reason) throw new PortalApiError(422, "PORTAL_INPUT_INVALID");
          const alertId = decodeURIComponent(m[1]);
          const result = await shadowService.reviewShadowAlert(alertId, nextState, reason);
          if (nextState === "FALSE_POSITIVE") {
            try {
              const allAlerts = await shadowService.listShadowAlerts(ALL_LAPNET_MEMBERS, "ALL", 200);
              const matched = allAlerts.alerts.find((a: any) => String(a.id) === alertId);
              const prefix = String(matched?.entity_hash_prefix12 ?? "").toLowerCase().trim();
              if (/^[0-9a-f]{12}$/.test(prefix)) {
                fpCounts[prefix] = (fpCounts[prefix] ?? 0) + 1;
                syncCoreFeedback();
              }
            } catch {
              // Never fail review response if alert lookup is unavailable
            }
          }
          return sendJson(res, 200, { contract: "lmps-portal-alerts-v1", result, ...SAFETY_ENVELOPE }, requestId);
        }
        if (method === "GET" && sub === "/deliveries") return sendJson(res, 200, await shadowService.listDeliveries(toActor(getOrDefaultSession(req, res)).members), requestId);
        if (method === "GET" && sub === "/cases") return sendJson(res, 200, invService.listCases(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/cases") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 201, invService.createCase(actor, requestId, await readJsonBody(req)), requestId);
        }
        if (method === "GET" && (m = sub.match(/^\/cases\/([^/]+)$/))) return sendJson(res, 200, invService.getCase(toActor(getOrDefaultSession(req, res)), decodeURIComponent(m[1])), requestId);
        if (method === "POST" && (m = sub.match(/^\/cases\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 200, invService.commandCase(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req)), requestId);
        }
        if (method === "GET" && sub === "/appeals") return sendJson(res, 200, invService.listAppeals(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/appeals") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 201, invService.createAppeal(actor, requestId, await readJsonBody(req)), requestId);
        }
        if (method === "POST" && (m = sub.match(/^\/appeals\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 200, invService.commandAppeal(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req)), requestId);
        }

        // PC05-PC07 Intelligence, Governance & Admin
        if (method === "GET" && sub === "/accounts") return sendJson(res, 200, govService.listAccounts(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "GET" && sub === "/relationships") return sendJson(res, 200, govService.getRelationships(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "GET" && sub === "/lists") return sendJson(res, 200, govService.listLists(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/lists") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          const created = govService.createListEntry(actor, requestId, await readJsonBody(req));
          syncCoreFeedback();
          return sendJson(res, 201, created, requestId);
        }
        if (method === "POST" && (m = sub.match(/^\/lists\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          const updated = govService.commandListEntry(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req));
          syncCoreFeedback();
          return sendJson(res, 200, updated, requestId);
        }
        if (method === "GET" && sub === "/rules") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, shadowService.getRulesCatalog(), requestId);
        }
        if (method === "GET" && sub === "/policies") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, shadowService.getLockedPolicies(), requestId);
        }
        if (method === "GET" && sub === "/simulations") return sendJson(res, 200, govService.listSimulations(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "GET" && sub === "/approvals") return sendJson(res, 200, govService.listApprovals(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && (m = sub.match(/^\/approvals\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 200, govService.commandApproval(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req)), requestId);
        }
        if (method === "GET" && sub === "/member-reports") return sendJson(res, 200, govService.listMemberReports(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/member-reports") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 201, govService.createMemberReport(actor, requestId, await readJsonBody(req)), requestId);
        }
        if (method === "GET" && sub === "/labels") return sendJson(res, 200, govService.listLabels(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/labels") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          const created = govService.createLabel(actor, requestId, await readJsonBody(req));
          syncCoreFeedback();
          return sendJson(res, 201, created, requestId);
        }
        if (method === "POST" && (m = sub.match(/^\/labels\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          const updated = govService.commandLabel(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req));
          syncCoreFeedback();
          return sendJson(res, 200, updated, requestId);
        }
        if (method === "GET" && sub === "/users") return sendJson(res, 200, govService.listUsers(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "POST" && sub === "/users") {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 201, govService.createUser(actor, requestId, await readJsonBody(req)), requestId);
        }
        if (method === "POST" && (m = sub.match(/^\/users\/([^/]+)\/commands$/))) {
          const actor = toActor(requireSession(req));
          checkCsrf(actor, csrf);
          return sendJson(res, 200, govService.commandUser(actor, requestId, decodeURIComponent(m[1]), await readJsonBody(req)), requestId);
        }
        if (method === "GET" && sub === "/models") {
          getOrDefaultSession(req, res);
          return sendJson(res, 200, govService.listModels(), requestId);
        }
        if (method === "GET" && sub === "/access/grants") return sendJson(res, 200, govService.listAccessGrants(toActor(getOrDefaultSession(req, res))), requestId);
        if (method === "GET" && sub === "/audit-events") {
          const limit = Number(url.searchParams.get("limit")) || 100;
          return sendJson(res, 200, govService.listAuditEvents(toActor(getOrDefaultSession(req, res)), limit), requestId);
        }

        return sendJson(res, 404, { code: "PORTAL_ROUTE_NOT_FOUND" }, requestId);
      }

      // --- Built MonitorPortal Static UI (when LMPS_PORTAL_STATIC_DIR is set) ---
      if (staticDir && (method === "GET" || method === "HEAD")) {
        if (serveStaticFile(staticDir, pathname, res)) return;
      }

      return sendJson(res, 404, { code: "NOT_FOUND" }, requestId);
    } catch (err) {
      if (err instanceof PortalApiError) return sendJson(res, err.status, { code: err.code }, requestId);
      return sendJson(res, 503, { code: "PORTAL_UNAVAILABLE" }, requestId);
    }
  });

  const portalPublicUrl =
    process.env.LMPS_PORTAL_PUBLIC_URL ||
    (host && host !== "0.0.0.0" && host !== "127.0.0.1" ? `http://${host}:${port}` : undefined);
  let autoDispatchInFlight = false;
  const pollMs = Math.max(3000, Number(process.env.LMPS_WA_AUTO_POLL_MS || 10000));
  const autoDispatchTimer = setInterval(async () => {
    if (autoDispatchInFlight || !waService.hasActiveAutomation()) return;
    autoDispatchInFlight = true;
    try {
      const openAlerts = await shadowService.listShadowAlerts(ALL_LAPNET_MEMBERS, "OPEN", 50);
      if (openAlerts.alerts.length > 0) {
        await waService.dispatchOpenAlerts(
          openAlerts.alerts,
          shadowService.getRulesCatalog().rules,
          portalPublicUrl,
        );
      }
    } catch {
      // Fail-safe: never crash portal server on transient WAHA/DB hiccup
    } finally {
      autoDispatchInFlight = false;
    }
  }, pollMs);
  autoDispatchTimer.unref();

  server.listen(port, host, () => {
    console.log(`PORTAL_STANDALONE_CORE_LISTENING http://${host}:${port} static=${staticDir ? "enabled" : "disabled"} wa_auto_poll_ms=${pollMs}`);
  });
}

try {
  start();
} catch (err: any) {
  console.error("PORTAL_STANDALONE_STARTUP_FAILED", err?.message ?? "");
  process.exitCode = 1;
}
