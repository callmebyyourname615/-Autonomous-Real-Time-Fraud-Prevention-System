import "reflect-metadata";
import { Body, Controller, Delete, Get, Headers, Module, Param, Post, Put, Query, Req, Res } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { randomBytes, randomUUID } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { join, resolve } from "node:path";
import { checkCsrf, IdempotencyLedger, PortalActor, PortalApiError, PortalAuditStore, SAFETY_ENVELOPE } from "./portal/audit-store";
import { PortalGovAdminService } from "./portal/intelligence-governance";
import { PortalInvestigationsService } from "./portal/investigations";
import { PortalOperationsService } from "./portal/operations";
import { ShadowRulesPortalService } from "./portal/shadow-rules-service";
import { WaCaller, WaHttpError, WhatsAppPortalService } from "./portal/whatsapp";

/**
 * Strictly loopback-only (`127.0.0.1`, `LMPS_ENV=local`) Full Portal Dev BFF Server
 * covering PC03 (Operations), PC04 (Investigations), PC05 (Intelligence), PC06 (Governance),
 * PC07 (Learning & Admin), PC08 (WhatsApp 12 endpoints), and the 41-rule Shadow Core Engine.
 * Preserves PC02 mTLS `portal-main.ts` untouched.
 */

type DevPersona = Omit<PortalActor, "csrfToken">;

const DEV_PERSONAS: DevPersona[] = [
  { subject: "LA-07", role: "LAPNET Admin", name: "Jamie Vale", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], isInternal: true, isAdmin: true, isBankAdmin: false, canReview: true, canApprove: true, canManageLists: true, canManageUsers: true, canManageWhatsApp: true },
  { subject: "SUP-02", role: "Supervisor", name: "Sam Upton", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], isInternal: true, isAdmin: false, isBankAdmin: false, canReview: true, canApprove: true, canManageLists: true, canManageUsers: false, canManageWhatsApp: true },
  { subject: "AN-01", role: "Analyst", name: "Alex North", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], isInternal: true, isAdmin: false, isBankAdmin: false, canReview: true, canApprove: false, canManageLists: true, canManageUsers: false, canManageWhatsApp: false },
  { subject: "SR-05", role: "SRE", name: "Sky Reed", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], isInternal: true, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: true },
  { subject: "AU-06", role: "Auditor", name: "Avery Urban", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], isInternal: true, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: false },
  { subject: "ML-04", role: "ML specialist", name: "Micah Lane", organization: "LAPNET", members: ["BCEL", "LDB", "JDB", "APB"], isInternal: true, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: false },
  { subject: "BA-08", role: "Bank Admin", name: "Taylor Brook", organization: "BCEL", members: ["BCEL"], isInternal: false, isAdmin: false, isBankAdmin: true, canReview: false, canApprove: false, canManageLists: false, canManageUsers: true, canManageWhatsApp: true },
  { subject: "MB-03", role: "Member bank staff", name: "Morgan Brook", organization: "BCEL", members: ["BCEL"], isInternal: false, isAdmin: false, isBankAdmin: false, canReview: false, canApprove: false, canManageLists: false, canManageUsers: false, canManageWhatsApp: false },
];

type DevSession = { token: string; persona: DevPersona; csrfToken: string; expiresAt: number };

const COOKIE_NAME = "lmps_dev_portal";
const sessions = new Map<string, DevSession>();

let auditStore: PortalAuditStore;
let idemLedger: IdempotencyLedger;
let waService: WhatsAppPortalService;
let shadowService: ShadowRulesPortalService;
let opsService: PortalOperationsService;
let invService: PortalInvestigationsService;
let govService: PortalGovAdminService;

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
  const created: DevSession = { token, persona: DEV_PERSONAS[0], csrfToken, expiresAt: Date.now() + 8 * 3600_000 };
  sessions.set(token, created);
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
  return created;
}

function requireSession(req: IncomingMessage): DevSession {
  const raw = parseCookies(req)[COOKIE_NAME];
  const found = raw ? sessions.get(raw) : undefined;
  if (!found || found.expiresAt <= Date.now()) throw new PortalApiError(401, "PORTAL_AUTH_REQUIRED");
  return found;
}

const toActor = (s: DevSession): PortalActor => ({ ...s.persona, csrfToken: s.csrfToken });
const toWaCaller = (s: DevSession): WaCaller => ({
  subject: s.persona.subject,
  role: s.persona.role,
  members: s.persona.members,
  canManage: s.persona.canManageWhatsApp,
  csrfToken: s.csrfToken,
});

function sendJson(res: ServerResponse, status: number, body: unknown, requestId = randomUUID()) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Request-ID", requestId);
  res.setHeader("Content-Type", "application/json");
  res.statusCode = status;
  res.end(JSON.stringify(body));
}

async function handleApi(res: ServerResponse, fn: (requestId: string) => unknown | Promise<unknown>, okStatus = 200) {
  const requestId = randomUUID();
  try {
    const out = await fn(requestId);
    sendJson(res, okStatus, out, requestId);
  } catch (err) {
    if (err instanceof PortalApiError) {
      sendJson(res, err.status, { code: err.code, requestId, ...SAFETY_ENVELOPE }, requestId);
    } else if (err instanceof WaHttpError) {
      sendJson(res, err.status, { code: err.code, requestId }, requestId);
    } else {
      sendJson(res, 503, { code: "PORTAL_UNAVAILABLE", requestId, ...SAFETY_ENVELOPE }, requestId);
    }
  }
}

function handleWa(res: ServerResponse, fn: () => unknown) {
  try {
    sendJson(res, 200, fn());
  } catch (err) {
    if (err instanceof WaHttpError) sendJson(res, err.status, { code: err.code });
    else if (err instanceof PortalApiError) sendJson(res, err.status, { code: err.status === 401 || err.status === 403 ? "forbidden" : "failed" });
    else sendJson(res, 503, { code: "unavailable" });
  }
}

@Controller("api/portal/whatsapp")
class WhatsAppPortalController {
  @Get()
  bootstrap(@Query("bank") bank: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    handleWa(res, () => waService.bootstrap(toWaCaller(getOrDefaultSession(req, res)), bank ?? "All permitted members"));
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
  // --- Session & Overview ---
  @Post("session")
  login(@Body() body: any, @Res() res: ServerResponse) {
    const personaId = typeof body?.personaId === "string" ? body.personaId : "LA-07";
    const persona = DEV_PERSONAS.find((p) => p.subject === personaId);
    if (!persona) return sendJson(res, 422, { code: "PORTAL_PERSONA_INVALID" });
    const token = randomBytes(32).toString("base64url");
    const csrfToken = randomBytes(32).toString("base64url");
    sessions.set(token, { token, persona, csrfToken, expiresAt: Date.now() + 8 * 3600_000 });
    res.setHeader("Set-Cookie", `${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800`);
    return sendJson(res, 201, {
      contract: "lmps-portal-session-v1", identityMode: "LOCAL_DEV_BROWSER_SESSION",
      subject: persona.subject, role: persona.role, name: persona.name, organization: persona.organization,
      members: persona.members, csrfToken, realIdentityIntegration: "BLOCKED", ...SAFETY_ENVELOPE,
    });
  }

  @Get("session")
  session(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    const s = getOrDefaultSession(req, res);
    return sendJson(res, 200, {
      contract: "lmps-portal-session-v1", identityMode: "LOCAL_DEV_BROWSER_SESSION",
      subject: s.persona.subject, role: s.persona.role, name: s.persona.name, organization: s.persona.organization,
      members: s.persona.members, csrfToken: s.csrfToken, realIdentityIntegration: "BLOCKED", ...SAFETY_ENVELOPE,
    });
  }

  @Delete("session")
  logout(@Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => {
      const s = requireSession(req);
      checkCsrf(toActor(s), csrf);
      sessions.delete(s.token);
      res.setHeader("Set-Cookie", `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
      return { contract: "lmps-portal-session-v1", state: "LOGGED_OUT" };
    });
  }

  @Get("overview")
  overview(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, async () => {
      const actor = toActor(getOrDefaultSession(req, res));
      const [alerts, shadow] = await Promise.all([
        shadowService.listShadowAlerts(actor.members, "OPEN", 50),
        shadowService.getShadowStatus(),
      ]);
      const cases = invService.listCases(actor).cases;
      const appeals = invService.listAppeals(actor).appeals;
      const approvals = govService.listApprovals(actor).approvals.filter((a) => a.status === "PENDING");
      const notifs = invService.listNotifications(actor);
      return {
        contract: "lmps-portal-overview-v1",
        state: "AVAILABLE",
        members: actor.members,
        counts: {
          openShadowAlerts: alerts.alerts.length,
          openCases: cases.filter((c) => c.status !== "Resolved").length,
          openAppeals: appeals.filter((a) => a.status !== "Resolved").length,
          pendingApprovals: approvals.length,
          unreadNotifications: notifs.unreadCount,
          lockedRules: 41,
          totalOfficialRules: 58,
        },
        shadowEngine: shadow,
        ...SAFETY_ENVELOPE,
      };
    });
  }

  // --- PC03: Operations ---
  @Get("transactions/stream")
  txStream(@Query("cursor") cursor: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getTransactionStream(toActor(getOrDefaultSession(req, res)), cursor));
  }
  @Get("reconciliation")
  listRecon(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.listReconciliation(toActor(getOrDefaultSession(req, res))));
  }
  @Get("reconciliation/:id")
  getRecon(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getReconciliation(toActor(getOrDefaultSession(req, res)), id));
  }
  @Post("reconciliation/:id/commands")
  cmdRecon(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return opsService.commandReconciliation(actor, rid, id, body ?? {});
    });
  }
  @Get("reversals")
  listRev(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.listReversals(toActor(getOrDefaultSession(req, res))));
  }
  @Get("reversals/:id")
  getRev(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getReversal(toActor(getOrDefaultSession(req, res)), id));
  }
  @Post("reversals/:id/commands")
  cmdRev(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return opsService.commandReversal(actor, rid, id, body ?? {});
    });
  }
  @Get("members/monitoring")
  membersMon(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getMemberMonitoring(toActor(getOrDefaultSession(req, res))));
  }
  @Get("members/:code/monitoring")
  memberMon(@Param("code") code: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getMemberMonitoring(toActor(getOrDefaultSession(req, res)), code));
  }
  @Get("latency")
  latency(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getLatency(toActor(getOrDefaultSession(req, res))));
  }
  @Get("reports/summary")
  reportsSummary(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.getReportsSummary(toActor(getOrDefaultSession(req, res))));
  }
  @Get("report-jobs")
  listReportJobs(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => opsService.listReportJobs(toActor(getOrDefaultSession(req, res))));
  }
  @Post("report-jobs")
  createReportJob(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return opsService.createReportJob(actor, rid, body ?? {});
    }, 201);
  }
  @Get("report-jobs/:id/artifact")
  downloadReport(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    try {
      const actor = toActor(requireSession(req));
      const art = opsService.getReportArtifact(actor, id);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Content-Type", art.contentType);
      res.setHeader("X-Artifact-SHA256", art.sha256);
      res.statusCode = 200;
      res.end(art.content);
    } catch (err) {
      if (err instanceof PortalApiError) sendJson(res, err.status, { code: err.code });
      else sendJson(res, 503, { code: "PORTAL_UNAVAILABLE" });
    }
  }

  // --- PC04: Notifications, Alerts, Deliveries, Cases, Appeals ---
  @Get("notifications")
  notifications(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => invService.listNotifications(toActor(getOrDefaultSession(req, res))));
  }
  @Post("notifications/read")
  markNotifRead(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return invService.markNotificationsRead(actor, body?.ids, body?.read !== false);
    });
  }
  @Get("alerts")
  alerts(@Query("state") state: string, @Query("limit") limit: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => shadowService.listShadowAlerts(toActor(getOrDefaultSession(req, res)).members, state || "ALL", Math.min(Math.max(Number(limit) || 50, 1), 200)));
  }
  @Post("alerts/:id/commands")
  reviewAlert(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, async () => {
      const actor = toActor(requireSession(req));
      if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
      checkCsrf(actor, csrf);
      const mapCmd: Record<string, string> = { acknowledge: "ACKNOWLEDGED", resolve: "RESOLVED", "false-positive": "FALSE_POSITIVE" };
      const nextState = mapCmd[String(body?.command ?? "")];
      const reason = typeof body?.reason === "string" ? body.reason.trim() : "";
      if (!nextState || !reason) throw new PortalApiError(422, "PORTAL_INPUT_INVALID");
      const result = await shadowService.reviewShadowAlert(id, nextState, reason);
      return { contract: "lmps-portal-alerts-v1", result, ...SAFETY_ENVELOPE };
    });
  }
  @Get("deliveries")
  deliveries(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => shadowService.listDeliveries(toActor(getOrDefaultSession(req, res)).members));
  }
  @Get("cases")
  listCases(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => invService.listCases(toActor(getOrDefaultSession(req, res))));
  }
  @Post("cases")
  createCase(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return invService.createCase(actor, rid, body ?? {});
    }, 201);
  }
  @Get("cases/:id")
  getCase(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => invService.getCase(toActor(getOrDefaultSession(req, res)), id));
  }
  @Post("cases/:id/commands")
  cmdCase(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return invService.commandCase(actor, rid, id, body ?? {});
    });
  }
  @Get("appeals")
  listAppeals(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => invService.listAppeals(toActor(getOrDefaultSession(req, res))));
  }
  @Post("appeals")
  createAppeal(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return invService.createAppeal(actor, rid, body ?? {});
    }, 201);
  }
  @Post("appeals/:id/commands")
  cmdAppeal(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return invService.commandAppeal(actor, rid, id, body ?? {});
    });
  }

  // --- PC05: Intelligence ---
  @Get("accounts")
  accounts(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listAccounts(toActor(getOrDefaultSession(req, res))));
  }
  @Get("relationships")
  relationships(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.getRelationships(toActor(getOrDefaultSession(req, res))));
  }
  @Get("lists")
  listLists(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listLists(toActor(getOrDefaultSession(req, res))));
  }
  @Post("lists")
  createList(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.createListEntry(actor, rid, body ?? {});
    }, 201);
  }
  @Post("lists/:id/commands")
  cmdList(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.commandListEntry(actor, rid, id, body ?? {});
    });
  }

  // --- PC06: Governance (Rules, Policies, Simulations, Approvals) ---
  @Get("rules")
  rules(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => {
      getOrDefaultSession(req, res);
      return shadowService.getRulesCatalog();
    });
  }
  @Get("policies")
  policies(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => {
      getOrDefaultSession(req, res);
      return shadowService.getLockedPolicies();
    });
  }
  @Get("simulations")
  simulations(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listSimulations(toActor(getOrDefaultSession(req, res))));
  }
  @Get("approvals")
  approvals(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listApprovals(toActor(getOrDefaultSession(req, res))));
  }
  @Post("approvals/:id/commands")
  cmdApproval(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.commandApproval(actor, rid, id, body ?? {});
    });
  }

  // --- PC07: Learning, Users & Disabled-UI Backend Support ---
  @Get("member-reports")
  listMemberReports(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listMemberReports(toActor(getOrDefaultSession(req, res))));
  }
  @Post("member-reports")
  createMemberReport(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.createMemberReport(actor, rid, body ?? {});
    }, 201);
  }
  @Get("labels")
  listLabels(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listLabels(toActor(getOrDefaultSession(req, res))));
  }
  @Post("labels")
  createLabel(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.createLabel(actor, rid, body ?? {});
    }, 201);
  }
  @Post("labels/:id/commands")
  cmdLabel(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.commandLabel(actor, rid, id, body ?? {});
    });
  }
  @Get("users")
  listUsers(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listUsers(toActor(getOrDefaultSession(req, res))));
  }
  @Post("users")
  createUser(@Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.createUser(actor, rid, body ?? {});
    }, 201);
  }
  @Post("users/:id/commands")
  cmdUser(@Param("id") id: string, @Body() body: any, @Headers("x-csrf-token") csrf: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, (rid) => {
      const actor = toActor(requireSession(req));
      checkCsrf(actor, csrf);
      return govService.commandUser(actor, rid, id, body ?? {});
    });
  }
  @Get("models")
  models(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => {
      getOrDefaultSession(req, res);
      return govService.listModels();
    });
  }
  @Get("access/grants")
  accessGrants(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listAccessGrants(toActor(getOrDefaultSession(req, res))));
  }
  @Get("audit-events")
  auditEvents(@Query("limit") limit: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => govService.listAuditEvents(toActor(getOrDefaultSession(req, res)), Number(limit) || 100));
  }

  // --- Shadow Status & Health ---
  @Get("shadow/status")
  shadowStatus(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, () => {
      getOrDefaultSession(req, res);
      return shadowService.getShadowStatus();
    });
  }
  @Get("health")
  health(@Req() req: IncomingMessage, @Res() res: ServerResponse) {
    return handleApi(res, async () => {
      getOrDefaultSession(req, res);
      return {
        contract: "lmps-portal-health-v1",
        state: "AVAILABLE",
        identityMode: "LOCAL_DEV_BROWSER_SESSION",
        shadowEngine: await shadowService.getShadowStatus(),
        whatsappContract: "lmps-portal-whatsapp-v1",
        stagesAvailable: ["PC03", "PC04", "PC05", "PC06", "PC07", "PC08", "SHADOW_41_RULES"],
        ...SAFETY_ENVELOPE,
      };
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
  const stateDir = process.env.LMPS_PORTAL_STATE_DIR ? resolve(process.env.LMPS_PORTAL_STATE_DIR) : undefined;
  const port = Number(process.env.LMPS_PORTAL_DEV_PORT || 8787);

  auditStore = new PortalAuditStore(stateDir ? join(stateDir, "audit.jsonl") : undefined);
  idemLedger = new IdempotencyLedger();
  waService = new WhatsAppPortalService(process.env.LMPS_WA_STATE_FILE ?? (stateDir ? join(stateDir, "wa.json") : undefined));
  opsService = new PortalOperationsService(auditStore, idemLedger, stateDir ? join(stateDir, "ops.json") : undefined);
  invService = new PortalInvestigationsService(auditStore, idemLedger, stateDir ? join(stateDir, "inv.json") : undefined);
  govService = new PortalGovAdminService(auditStore, idemLedger, stateDir ? join(stateDir, "gov.json") : undefined);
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
