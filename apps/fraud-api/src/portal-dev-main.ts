import "reflect-metadata";
import { Body, Controller, Delete, Get, Headers, Module, Param, Post, Put, Query, Req, Res } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { resolve } from "node:path";
import { ShadowRulesPortalService } from "./portal/shadow-rules-service";
import { WaCaller, WaHttpError, WhatsAppPortalService } from "./portal/whatsapp";

/**
 * Strictly loopback-only (`127.0.0.1`, `LMPS_ENV=local`) Browser Dev Portal Server.
 * Preserves PC02 mTLS `portal-main.ts` untouched while allowing MonitorPortal (Vite dev proxy)
 * to connect live to:
 *  - `/api/portal/v1/*` (session, overview, rules 58-catalog, locked 41-rule policies, shadow alerts, deliveries, health)
 *  - `/api/portal/whatsapp/*` (all 12 PC08 endpoints matching MonitorPortal/docs/whatsapp-api-contract.md)
 *
 * Real production IdP, fraud scoring, dispatch, and payment blocking remain explicitly disabled/blocked.
 */

type DevPersona = {
  id: string;
  role: string;
  name: string;
  organization: string;
  members: string[];
  canManageWhatsApp: boolean;
  canReviewAlerts: boolean;
};

const DEV_PERSONAS: DevPersona[] = [
  { id: "LA-07", role: "LAPNET Admin", name: "Jamie Vale", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], canManageWhatsApp: true, canReviewAlerts: true },
  { id: "SUP-02", role: "Supervisor", name: "Sam Upton", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], canManageWhatsApp: true, canReviewAlerts: true },
  { id: "AN-01", role: "Analyst", name: "Alex North", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], canManageWhatsApp: false, canReviewAlerts: true },
  { id: "SR-05", role: "SRE", name: "Sky Reed", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], canManageWhatsApp: true, canReviewAlerts: false },
  { id: "AU-06", role: "Auditor", name: "Avery Urban", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], canManageWhatsApp: false, canReviewAlerts: false },
  { id: "ML-04", role: "ML specialist", name: "Micah Lane", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], canManageWhatsApp: false, canReviewAlerts: false },
  { id: "BA-08", role: "Bank Admin", name: "Taylor Brook", organization: "BCEL", members: ["BCEL"], canManageWhatsApp: true, canReviewAlerts: false },
  { id: "MB-03", role: "Member bank staff", name: "Morgan Brook", organization: "BCEL", members: ["BCEL"], canManageWhatsApp: false, canReviewAlerts: false },
];

type DevSession = {
  token: string;
  persona: DevPersona;
  csrfToken: string;
  expiresAt: number;
};

const COOKIE_NAME = "lmps_dev_portal";
const sessions = new Map<string, DevSession>();

let waService: WhatsAppPortalService;
let shadowService: ShadowRulesPortalService;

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
  // In explicit local dev mode, auto-issue a scoped default LA-07 session cookie on first GET
  // so MonitorPortal's #whatsapp "Production" switch works smoothly with same-origin cookies + CSRF.
  const token = randomBytes(32).toString("base64url");
  const csrfToken = randomBytes(32).toString("base64url");
  const created: DevSession = {
    token,
    persona: DEV_PERSONAS[0],
    csrfToken,
    expiresAt: Date.now() + 8 * 3600_000,
  };
  sessions.set(token, created);
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
  return created;
}

function requireSession(req: IncomingMessage): DevSession {
  const raw = parseCookies(req)[COOKIE_NAME];
  const found = raw ? sessions.get(raw) : undefined;
  if (!found || found.expiresAt <= Date.now()) {
    throw new WaHttpError(401, "forbidden");
  }
  return found;
}

function toWaCaller(s: DevSession): WaCaller {
  return {
    subject: s.persona.id,
    role: s.persona.role,
    members: s.persona.members,
    canManage: s.persona.canManageWhatsApp,
    csrfToken: s.csrfToken,
  };
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Request-ID", randomUUID());
  res.setHeader("Content-Type", "application/json");
  res.statusCode = status;
  res.end(JSON.stringify(body));
}

function handleWa(res: ServerResponse, fn: () => unknown) {
  try {
    sendJson(res, 200, fn());
  } catch (err) {
    if (err instanceof WaHttpError) {
      sendJson(res, err.status, { code: err.code });
    } else {
      sendJson(res, 503, { code: "unavailable" });
    }
  }
}

@Controller("api/portal/whatsapp")
class WhatsAppPortalController {
  @Get()
  bootstrap(@Query("bank") bank: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => {
      const s = getOrDefaultSession(req, res);
      return waService.bootstrap(toWaCaller(s), bank ?? "All permitted members");
    });
  }

  @Post("sessions")
  begin(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.beginSession(toWaCaller(requireSession(req)), csrf, body ?? {}));
  }

  @Get("sessions/:id")
  session(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.getSession(toWaCaller(requireSession(req)), id));
  }

  @Post("sessions/:id/refresh")
  refresh(@Param("id") id: string, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.refreshSession(toWaCaller(requireSession(req)), csrf, id));
  }

  @Delete("sessions/:id")
  cancel(@Param("id") id: string, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.cancelSession(toWaCaller(requireSession(req)), csrf, id));
  }

  @Get("connections/:id/destinations")
  destinations(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.getDestinations(toWaCaller(requireSession(req)), id));
  }

  @Get("connections/:id/configuration")
  configuration(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.getConfiguration(toWaCaller(requireSession(req)), id));
  }

  @Put("connections/:id/configuration/destinations")
  saveDestinations(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.saveDestinations(toWaCaller(requireSession(req)), csrf, id, body ?? {}));
  }

  @Put("connections/:id/configuration/automation")
  setAutomation(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.setAutomation(toWaCaller(requireSession(req)), csrf, id, body ?? {}));
  }

  @Post("connections/:id/disconnect")
  disconnect(@Param("id") id: string, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.disconnect(toWaCaller(requireSession(req)), csrf, id));
  }

  @Post("connections/:id/test-messages")
  sendTest(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.sendTest(toWaCaller(requireSession(req)), csrf, id, body ?? {}));
  }

  @Get("test-messages/:requestId")
  testStatus(@Param("requestId") requestId: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.getTestStatus(toWaCaller(requireSession(req)), requestId));
  }
}

@Controller("api/portal/v1")
class DevPortalV1Controller {
  @Post("session")
  login(@Body() body: any, @Res() res: ServerResponse) {
    const personaId = typeof body?.personaId === "string" ? body.personaId : "LA-07";
    const persona = DEV_PERSONAS.find((p) => p.id === personaId);
    if (!persona) return sendJson(res, 422, { code: "PORTAL_PERSONA_INVALID" });
    const token = randomBytes(32).toString("base64url");
    const csrfToken = randomBytes(32).toString("base64url");
    const created: DevSession = { token, persona, csrfToken, expiresAt: Date.now() + 8 * 3600_000 };
    sessions.set(token, created);
    res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
    return sendJson(res, 201, {
      contract: "lmps-portal-session-v1",
      identityMode: "LOCAL_DEV_BROWSER_SESSION",
      subject: persona.id,
      role: persona.role,
      name: persona.name,
      organization: persona.organization,
      members: persona.members,
      csrfToken,
      realIdentityIntegration: "BLOCKED",
      scoringEnabled: false,
      dispatchEnabled: false,
      productionReady: false,
    });
  }

  @Get("session")
  session(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    const s = getOrDefaultSession(req, res);
    return sendJson(res, 200, {
      contract: "lmps-portal-session-v1",
      identityMode: "LOCAL_DEV_BROWSER_SESSION",
      subject: s.persona.id,
      role: s.persona.role,
      name: s.persona.name,
      organization: s.persona.organization,
      members: s.persona.members,
      csrfToken: s.csrfToken,
      realIdentityIntegration: "BLOCKED",
      scoringEnabled: false,
      dispatchEnabled: false,
      productionReady: false,
    });
  }

  @Delete("session")
  logout(@Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    try {
      const s = requireSession(req);
      if (!csrf || csrf.length !== s.csrfToken.length || !timingSafeEqual(Buffer.from(csrf), Buffer.from(s.csrfToken))) {
        return sendJson(res, 403, { code: "PORTAL_CSRF_DENIED" });
      }
      sessions.delete(s.token);
      res.setHeader("Set-Cookie", `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
      return sendJson(res, 200, { contract: "lmps-portal-session-v1", state: "LOGGED_OUT" });
    } catch {
      return sendJson(res, 401, { code: "PORTAL_AUTH_REQUIRED" });
    }
  }

  @Get("rules")
  rules(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    getOrDefaultSession(req, res);
    return sendJson(res, 200, shadowService.getRulesCatalog());
  }

  @Get("policies")
  policies(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    getOrDefaultSession(req, res);
    return sendJson(res, 200, shadowService.getLockedPolicies());
  }

  @Get("shadow/status")
  async shadowStatus(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    getOrDefaultSession(req, res);
    return sendJson(res, 200, await shadowService.getShadowStatus());
  }

  @Get("alerts")
  async alerts(@Query("state") state: string, @Query("limit") limit: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    const s = getOrDefaultSession(req, res);
    const lim = Math.min(Math.max(Number(limit) || 50, 1), 200);
    return sendJson(res, 200, await shadowService.listShadowAlerts(s.persona.members, state || "ALL", lim));
  }

  @Post("alerts/:id/commands")
  async reviewAlert(
    @Param("id") id: string,
    @Body() body: any,
    @Headers("x-csrf-token") csrf: string,
    @Req() req: IncomingMessage,
    @Res() res: ServerResponse,
  ) {
    try {
      const s = requireSession(req);
      if (!s.persona.canReviewAlerts) return sendJson(res, 403, { code: "PORTAL_CAPABILITY_DENIED" });
      if (!csrf || csrf.length !== s.csrfToken.length || !timingSafeEqual(Buffer.from(csrf), Buffer.from(s.csrfToken))) {
        return sendJson(res, 403, { code: "PORTAL_CSRF_DENIED" });
      }
      const mapCmd: Record<string, string> = {
        acknowledge: "ACKNOWLEDGED",
        resolve: "RESOLVED",
        "false-positive": "FALSE_POSITIVE",
      };
      const nextState = mapCmd[String(body?.command ?? "")];
      const reviewRef = typeof body?.reason === "string" ? body.reason.trim() : "";
      if (!nextState || !reviewRef) return sendJson(res, 422, { code: "PORTAL_INPUT_INVALID" });
      const result = await shadowService.reviewShadowAlert(id, nextState, reviewRef);
      return sendJson(res, 200, { contract: "lmps-portal-alerts-v1", result });
    } catch (err) {
      if (err instanceof WaHttpError) return sendJson(res, err.status, { code: err.code });
      return sendJson(res, 503, { code: "SHADOW_ALERT_REVIEW_UNAVAILABLE" });
    }
  }

  @Get("deliveries")
  async deliveries(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    const s = getOrDefaultSession(req, res);
    return sendJson(res, 200, await shadowService.listDeliveries(s.persona.members));
  }

  @Get("health")
  async health(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    getOrDefaultSession(req, res);
    const shadow = await shadowService.getShadowStatus();
    return sendJson(res, 200, {
      contract: "lmps-portal-health-v1",
      state: "AVAILABLE",
      identityMode: "LOCAL_DEV_BROWSER_SESSION",
      shadowEngine: shadow,
      whatsappContract: "lmps-portal-whatsapp-v1",
      scoringEnabled: false,
      dispatchEnabled: false,
      blockingEnabled: false,
      productionReady: false,
    });
  }
}

@Module({ controllers: [WhatsAppPortalController, DevPortalV1Controller] })
class DevPortalModule {}

async function start() {
  if (process.env.LMPS_ENV !== "local") {
    throw new Error("PORTAL_DEV_SERVER_REQUIRES_LMPS_ENV_LOCAL");
  }
  const repoRoot = resolve(process.env.LMPS_REPO_ROOT || resolve(__dirname, "../../.."));
  const port = Number(process.env.LMPS_PORTAL_DEV_PORT || 8787);
  waService = new WhatsAppPortalService(process.env.LMPS_WA_STATE_FILE);
  shadowService = new ShadowRulesPortalService({
    repoRoot,
    workerBin: process.env.LMPS_SHADOW_WORKER_BIN,
    observationConfig: process.env.LMPS_OBSERVATION_CONFIG,
    adminDatabaseUrl: process.env.LMPS_OBSERVATION_ADMIN_DATABASE_URL,
    runtimeDatabaseUrl: process.env.LMPS_OBSERVATION_DATABASE_URL,
    lmpsEnv: process.env.LMPS_ENV,
  });

  const app = await NestFactory.create<NestExpressApplication>(DevPortalModule, { logger: false });
  app.set("trust proxy", false);
  await app.listen(port, "127.0.0.1");
  console.log(`PORTAL_DEV_CORE_LISTENING http://127.0.0.1:${port}`);
}

void start().catch((err) => {
  console.error("PORTAL_DEV_STARTUP_FAILED", err?.message ?? "");
  process.exitCode = 1;
});
