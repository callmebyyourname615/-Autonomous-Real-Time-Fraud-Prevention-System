import { createHash, randomBytes, randomUUID, timingSafeEqual, X509Certificate } from "node:crypto";
import { appendFileSync, lstatSync, readFileSync } from "node:fs";
import { IncomingMessage, ServerResponse } from "node:http";
import { dirname, isAbsolute, resolve } from "node:path";
import { spawn, ChildProcessWithoutNullStreams } from "node:child_process";
import { TLSSocket } from "node:tls";

const caps = ["transactions.read", "overview.read", "health.read", "capabilities.read"];
const policy = "BOTH_MEMBERS_IN_USER_SCOPE_MASKED";
const cookieName = "__Host-lmps_portal";
const challengeName = "__Host-lmps_login";
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const hash = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const token = () => randomBytes(32).toString("base64url");
const equal = (a: string, b: string) => tokenPattern.test(a) && tokenPattern.test(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));

class PortalError extends Error { constructor(readonly status: number, readonly code: string) { super(code); } }
const fail = (status: number, code: string): never => { throw new PortalError(status, code); };
const fields = (value: any, names: string[]) => value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === names.length && Object.keys(value).every(k => names.includes(k));
const synthetic = (value: unknown) => typeof value === "string" && /^SIM-[A-Za-z0-9_-]{1,100}$/.test(value);
const instant = (value: unknown): number => typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(value) ? Date.parse(value) : NaN;

function privateFile(path: string, limit = 65536): Buffer {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > limit ||
      (process.platform !== "win32" && ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid?.()))) throw new Error("PORTAL_PRIVATE_INPUT_INVALID");
  return readFileSync(path);
}

type Binding = { fingerprint: string; subject: string; organization: string; members: string[]; capabilities: string[];
  revision: string; enabled: boolean; expiresAt: string; fieldPolicy: string };
type Session = { fingerprint: string; bindingHash: string; binding: Binding; expires: number; csrf: string;
  cursors: Map<string, { value: string; resource: string; expires: number }>; id: string };
type Challenge = { fingerprint: string; bindingHash: string; expires: number; csrf: string };
type Reply = { status: number; body: any; cookies?: string[]; commit?: () => void };
type Config = { schemaVersion: number; mode: string; identityMode: string; origin: string; certificate: string; privateKey: string;
  clientCa: string; bindings: string; worker: string; workerSha256: string; observationConfig: string;
  queryRole: string; auditFile: string; maxAuditBytes: number; sessionSeconds: number; maxSessions: number;
  maxInflight: number; requestsPerMinute: number };

export class PortalRuntime {
  readonly config: Config;
  readonly origin: URL;
  readonly tls: { cert: Buffer; key: Buffer; ca: Buffer; minVersion: "TLSv1.3"; requestCert: true; rejectUnauthorized: false; sessionTimeout: number };
  private readonly sessions = new Map<string, Session>();
  private readonly challenges = new Map<string, Challenge>();
  private readonly rates = new Map<string, { start: number; count: number }>();
  private readonly children = new Set<ChildProcessWithoutNullStreams>();
  private active = 0;
  private draining = false;

  constructor(path: string) {
    if (!["local", "ci"].includes(process.env.LMPS_ENV ?? "") || process.env.LMPS_OBSERVATION_ADMIN_DATABASE_URL || process.env.LMPS_OBSERVATION_DATABASE_URL) throw new Error("PORTAL_LOCAL_IDENTITY_REQUIRED");
    const raw = JSON.parse(privateFile(path).toString("utf8"));
    const names = ["schemaVersion", "mode", "identityMode", "origin", "certificate", "privateKey", "clientCa", "bindings", "worker", "workerSha256", "observationConfig", "queryRole", "auditFile", "maxAuditBytes", "sessionSeconds", "maxSessions", "maxInflight", "requestsPerMinute"];
    if (!fields(raw, names) || raw.schemaVersion !== 1 || raw.mode !== "SYNTHETIC" || raw.identityMode !== "LOCAL_MTLS_SYNTHETIC" ||
        !/^[a-z][a-z0-9_]{0,62}$/.test(raw.queryRole) || !/^[0-9a-f]{64}$/.test(raw.workerSha256) ||
        !Number.isInteger(raw.sessionSeconds) || raw.sessionSeconds < 30 || raw.sessionSeconds > 1800 ||
        !Number.isInteger(raw.maxSessions) || raw.maxSessions < 1 || raw.maxSessions > 256 ||
        !Number.isInteger(raw.maxInflight) || raw.maxInflight < 1 || raw.maxInflight > 16 ||
        !Number.isInteger(raw.requestsPerMinute) || raw.requestsPerMinute < 16 || raw.requestsPerMinute > 10000 ||
        !Number.isInteger(raw.maxAuditBytes) || raw.maxAuditBytes < 1024 || raw.maxAuditBytes > 50 * 1024 * 1024) throw new Error("PORTAL_CONFIG_INVALID");
    this.origin = new URL(raw.origin);
    if (this.origin.protocol !== "https:" || this.origin.hostname !== "127.0.0.1" || !this.origin.port ||
        Number(this.origin.port) < 1024 || this.origin.username || this.origin.password || this.origin.pathname !== "/" || this.origin.search || this.origin.hash) throw new Error("PORTAL_ORIGIN_INVALID");
    const root = dirname(resolve(path));
    for (const key of ["certificate", "privateKey", "clientCa", "bindings", "worker", "observationConfig", "auditFile"] as const) {
      if (typeof raw[key] !== "string" || !raw[key]) throw new Error("PORTAL_PATH_INVALID");
      raw[key] = resolve(root, raw[key]);
    }
    this.config = raw;
    if (!isAbsolute(raw.worker) || !lstatSync(raw.worker).isFile() || hash(readFileSync(raw.worker)) !== raw.workerSha256 || !process.env.LMPS_OBSERVATION_QUERY_DATABASE_URL) throw new Error("PORTAL_WORKER_INVALID");
    privateFile(raw.auditFile, raw.maxAuditBytes);
    this.tls = { cert: privateFile(raw.certificate), key: privateFile(raw.privateKey), ca: privateFile(raw.clientCa),
      minVersion: "TLSv1.3", requestCert: true, rejectUnauthorized: false, sessionTimeout: 60 };
    this.bindings();
  }

  private bindings(): Binding[] {
    const value = JSON.parse(privateFile(this.config.bindings).toString("utf8"));
    if (!fields(value, ["schemaVersion", "mode", "users"]) || value.schemaVersion !== 1 || value.mode !== "SYNTHETIC" || !Array.isArray(value.users) || value.users.length < 1 || value.users.length > 128) throw new Error("PORTAL_BINDINGS_INVALID");
    const seen = new Set<string>();
    for (const user of value.users) {
      if (!fields(user, ["fingerprint", "subject", "organization", "members", "capabilities", "revision", "enabled", "expiresAt", "fieldPolicy"]) ||
          typeof user.fingerprint !== "string" || !/^[0-9a-f]{64}$/.test(user.fingerprint) || seen.has(user.fingerprint) ||
          !synthetic(user.subject) || !synthetic(user.organization) || !synthetic(user.revision) || typeof user.enabled !== "boolean" ||
          !Number.isFinite(instant(user.expiresAt)) || user.fieldPolicy !== policy ||
          !Array.isArray(user.members) || user.members.length < 1 || user.members.length > 100 || user.members.some((m: unknown) => !synthetic(m)) || new Set(user.members).size !== user.members.length ||
          !Array.isArray(user.capabilities) || user.capabilities.length < 1 || user.capabilities.length > 4 || user.capabilities.some((c: string) => !caps.includes(c)) || new Set(user.capabilities).size !== user.capabilities.length) throw new Error("PORTAL_BINDINGS_INVALID");
      seen.add(user.fingerprint);
    }
    return value.users;
  }

  private identity(req: IncomingMessage): { fingerprint: string; binding: Binding; bindingHash: string } {
    const socket = req.socket as TLSSocket;
    if (!socket.encrypted || !socket.authorized || req.headers.authorization) return fail(401, "PORTAL_AUTH_REQUIRED");
    const peer = socket.getPeerCertificate();
    if (!peer.raw) return fail(401, "PORTAL_AUTH_REQUIRED");
    const cert = new X509Certificate(peer.raw);
    if (Date.parse(cert.validTo) <= Date.now() || Date.parse(cert.validFrom) > Date.now()) return fail(401, "PORTAL_AUTH_REQUIRED");
    const fingerprint = cert.fingerprint256.replace(/:/g, "").toLowerCase();
    const binding = this.bindings().find(user => user.fingerprint === fingerprint && user.enabled && instant(user.expiresAt) > Date.now());
    if (!binding) return fail(401, "PORTAL_AUTH_REQUIRED");
    return { fingerprint, binding, bindingHash: hash(JSON.stringify(binding)) };
  }

  private cookies(req: IncomingMessage): Map<string, string> {
    const result = new Map<string, string>();
    if ((req.headers.cookie?.length ?? 0) > 4096) return fail(401, "PORTAL_AUTH_REQUIRED");
    for (const part of (req.headers.cookie ?? "").split(";")) {
      const at = part.indexOf("="); if (at < 0) continue;
      const name = part.slice(0, at).trim(), value = part.slice(at + 1).trim();
      if (![cookieName, challengeName].includes(name)) continue;
      if (result.has(name) || !tokenPattern.test(value)) return fail(401, "PORTAL_AUTH_REQUIRED");
      result.set(name, value);
    }
    return result;
  }

  private cookie(name: string, value: string, seconds: number): string { return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${seconds}`; }

  private session(req: IncomingMessage): { key: string; session: Session } {
    const identity = this.identity(req), raw = this.cookies(req).get(cookieName);
    const key = raw ? hash(raw) : "", session = this.sessions.get(key);
    if (!session || session.fingerprint !== identity.fingerprint) return fail(401, "PORTAL_AUTH_REQUIRED");
    if (session.bindingHash !== identity.bindingHash || session.expires <= Date.now()) {
      this.sessions.delete(key);
      return fail(401, "PORTAL_AUTH_REQUIRED");
    }
    return { key, session };
  }

  private originCheck(req: IncomingMessage, mutation = false): void {
    if (req.headers.host !== this.origin.host || (req.headers.origin !== undefined && req.headers.origin !== this.origin.origin) ||
        (mutation && req.headers.origin !== this.origin.origin) ||
        (req.headers["sec-fetch-site"] !== undefined && !["same-origin", "none"].includes(String(req.headers["sec-fetch-site"])))) fail(403, "PORTAL_ORIGIN_DENIED");
  }

  private async emptyBody(req: IncomingMessage): Promise<void> {
    if (req.headers["content-type"] !== "application/json") return fail(415, "PORTAL_JSON_REQUIRED");
    if (Number(req.headers["content-length"] ?? 0) > 512) return fail(413, "PORTAL_INPUT_TOO_LARGE");
    let size = 0; const chunks: Buffer[] = [];
    for await (const chunk of req) { const part = Buffer.from(chunk); size += part.length; if (size > 512) return fail(413, "PORTAL_INPUT_TOO_LARGE"); chunks.push(part); }
    if (Buffer.concat(chunks).toString("utf8").trim() !== "{}") fail(422, "PORTAL_INPUT_INVALID");
  }

  private sessionData(session: Session): any {
    return { contract: "lmps-portal-session-v1", identityMode: this.config.identityMode, subject: session.binding.subject,
      organization: session.binding.organization, members: [...session.binding.members].sort(), boundCapabilities: [...session.binding.capabilities].sort(),
      fieldPolicy: policy, expiresAt: new Date(session.expires).toISOString(), csrfToken: session.csrf,
      dataAuthority: "REQUIRES_USER_AND_SERVICE_INTERSECTION", realIdentityIntegration: "BLOCKED_APPROVED_IDP_ORG_POLICY_UNAVAILABLE" };
  }

  private prune(): void {
    const now = Date.now();
    for (const [key, value] of this.sessions) if (value.expires <= now) this.sessions.delete(key);
    for (const [key, value] of this.challenges) if (value.expires <= now) this.challenges.delete(key);
    for (const [key, value] of this.rates) if (now - value.start >= 60000) this.rates.delete(key);
  }

  private audit(requestId: string, event: string, code: string, actor?: Binding): void {
    const line = JSON.stringify({ at: new Date().toISOString(), requestId, event, code, subject: actor?.subject ?? null, organization: actor?.organization ?? null }) + "\n";
    privateFile(this.config.auditFile, this.config.maxAuditBytes);
    if (lstatSync(this.config.auditFile).size + Buffer.byteLength(line) > this.config.maxAuditBytes) throw new Error("PORTAL_AUDIT_FULL");
    appendFileSync(this.config.auditFile, line, { encoding: "utf8", mode: 0o600 });
  }

  private parseQuery(req: IncomingMessage, resource: string, id?: string): any {
    const url = new URL(req.url ?? "", this.origin);
    const keys = ["view", "from", "to", "member", "reference", "limit", "cursor", "maxAgeSeconds"];
    if (url.search.length > 8192 || (Number(req.headers["content-length"] ?? 0) !== 0)) return fail(422, "PORTAL_INPUT_INVALID");
    const q: any = { resource };
    for (const [key, value] of url.searchParams) {
      if (!keys.includes(key) || url.searchParams.getAll(key).length !== 1 || !value) return fail(422, "PORTAL_INPUT_INVALID");
      if (key === "limit" || key === "maxAgeSeconds") {
        if (!/^[1-9][0-9]{0,6}$/.test(value)) return fail(422, "PORTAL_INPUT_INVALID");
        q[key] = Number(value);
      } else q[key] = value;
    }
    if (id !== undefined) { if (id.length > 2048) return fail(422, "PORTAL_INPUT_INVALID"); q.entityId = id; }
    return q;
  }

  private async bridge(query: any, session: Session, requestId: string, signal: AbortSignal): Promise<any> {
    if (this.children.size >= this.config.maxInflight) return fail(429, "PORTAL_BUSY");
    const environment: NodeJS.ProcessEnv = {};
    for (const name of ["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP"]) if (process.env[name]) environment[name] = process.env[name];
    environment.LMPS_ENV = process.env.LMPS_ENV;
    environment.LMPS_OBSERVATION_QUERY_DATABASE_URL = process.env.LMPS_OBSERVATION_QUERY_DATABASE_URL;
    environment.LMPS_OBSERVATION_QUERY_ROLE = this.config.queryRole;
    const authority = { subject: session.binding.subject, organization: session.binding.organization, members: [...session.binding.members].sort(),
      capabilities: [...session.binding.capabilities].sort(), bindingRevision: session.bindingHash, sessionId: session.id,
      expiresAt: new Date(session.expires).toISOString(), fieldPolicy: policy, identityMode: this.config.identityMode, requestId };
    return new Promise((resolveQuery, reject) => {
      const child = spawn(this.config.worker, ["-observation-config", this.config.observationConfig, "-observation-action", "query-portal"], { env: environment, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
      this.children.add(child);
      const chunks: Buffer[] = []; let size = 0, failed = false;
      const stop = () => { failed = true; child.kill(); };
      const timer = setTimeout(stop, 12000); timer.unref();
      signal.addEventListener("abort", stop, { once: true });
      child.stdout.on("data", (part: Buffer) => { size += part.length; if (size > 2 * 1024 * 1024) stop(); else chunks.push(part); });
      child.stderr.resume();
      child.on("error", () => { failed = true; });
      child.stdin.on("error", () => { failed = true; });
      child.on("close", (code, reason) => {
        clearTimeout(timer); signal.removeEventListener("abort", stop); this.children.delete(child);
        if (failed || code === null || reason || signal.aborted || this.draining) return reject(new PortalError(503, "PORTAL_CORE_UNAVAILABLE"));
        try {
          const response = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          if (response.contract !== "lmps-core-operational-query-v1" || response.requestId !== requestId || response.scoringEnabled !== false || response.dispatchEnabled !== false || response.productionReady !== false ||
              (response.metadata && (response.metadata.mode !== "SYNTHETIC" || JSON.stringify(response.metadata.members) !== JSON.stringify(authority.members)))) throw new Error();
          resolveQuery(response);
        } catch { reject(new PortalError(503, "PORTAL_CORE_UNAVAILABLE")); }
      });
      if (signal.aborted) stop();
      child.stdin.end(JSON.stringify({ query, authority }));
    });
  }

  private hideCursor(value: any, resource: string, session: Session): any {
    if (value === null || value === undefined) return null;
    if (typeof value !== "string" || value.length > 8192) return fail(503, "PORTAL_CORE_UNAVAILABLE");
    for (const [key, cursor] of session.cursors) if (cursor.expires <= Date.now()) session.cursors.delete(key);
    if (session.cursors.size >= 128) session.cursors.delete(session.cursors.keys().next().value!);
    const opaque = token(); session.cursors.set(hash(opaque), { value, resource, expires: Math.min(session.expires, Date.now() + 15 * 60000) }); return opaque;
  }

  private async route(req: IncomingMessage, resource: string, id: string | undefined, requestId: string, signal: AbortSignal): Promise<Reply> {
    this.originCheck(req, req.method === "POST" || req.method === "DELETE");
    const cookies = this.cookies(req);
    if (resource === "challenge") {
      const identity = this.identity(req);
      if (this.challenges.size >= this.config.maxSessions) return fail(429, "PORTAL_BUSY");
      const raw = token(), csrf = token(), expires = Math.min(Date.now() + 60000, instant(identity.binding.expiresAt));
      return { status: 200, body: { contract: "lmps-portal-challenge-v1", csrfToken: csrf, identityMode: this.config.identityMode },
        cookies: [this.cookie(challengeName, raw, Math.floor((expires - Date.now()) / 1000))], commit: () => { this.challenges.set(hash(raw), { fingerprint: identity.fingerprint, bindingHash: identity.bindingHash, csrf, expires }); } };
    }
    if (resource === "create-session") {
      const identity = this.identity(req); await this.emptyBody(req);
      const pendingKey = hash(cookies.get(challengeName) ?? ""), pending = this.challenges.get(pendingKey);
      if (!pending || pending.expires <= Date.now() || pending.fingerprint !== identity.fingerprint || pending.bindingHash !== identity.bindingHash || !equal(String(req.headers["x-csrf-token"] ?? ""), pending.csrf)) return fail(403, "PORTAL_CSRF_DENIED");
      const oldKey = hash(cookies.get(cookieName) ?? ""), oldSession = this.sessions.get(oldKey);
      const rotating = oldSession?.fingerprint === identity.fingerprint && oldSession.bindingHash === identity.bindingHash;
      if (this.sessions.size >= this.config.maxSessions && !rotating) return fail(429, "PORTAL_BUSY");
      const raw = token(), key = hash(raw), expires = Math.min(Date.now() + this.config.sessionSeconds * 1000, instant(identity.binding.expiresAt));
      const session: Session = { fingerprint: identity.fingerprint, bindingHash: identity.bindingHash, binding: identity.binding, expires, csrf: token(), cursors: new Map(), id: key };
      return { status: 201, body: this.sessionData(session), cookies: [this.cookie(cookieName, raw, Math.floor((expires - Date.now()) / 1000)), this.cookie(challengeName, "", 0)],
        commit: () => {
          if (this.challenges.get(pendingKey) !== pending || pending.expires <= Date.now() || this.identity(req).bindingHash !== pending.bindingHash) return fail(403, "PORTAL_CSRF_DENIED");
          if (this.sessions.size >= this.config.maxSessions && !rotating) return fail(429, "PORTAL_BUSY");
          this.challenges.delete(pendingKey); if (rotating) this.sessions.delete(oldKey); this.sessions.set(key, session);
        } };
    }
    const { key, session } = this.session(req);
    if (resource === "logout") {
      await this.emptyBody(req);
      if (!equal(String(req.headers["x-csrf-token"] ?? ""), session.csrf)) return fail(403, "PORTAL_CSRF_DENIED");
      // Revocation stays effective even if the audit sink subsequently becomes unavailable.
      this.sessions.delete(key);
      return { status: 200, body: { contract: "lmps-portal-session-v1", state: "LOGGED_OUT" }, cookies: [this.cookie(cookieName, "", 0)] };
    }
    if (resource === "session") return { status: 200, body: this.sessionData(session) };
    const cap = resource === "transaction" || resource === "history" ? "transactions.read" : resource + ".read";
    if (!session.binding.capabilities.includes(cap)) return fail(403, "PORTAL_CAPABILITY_DENIED");
    const q = this.parseQuery(req, resource === "history" ? "transaction" : resource, id);
    if (resource === "history" && ["from", "to", "member", "reference", "view"].some(field => q[field] !== undefined)) return fail(422, "PORTAL_INPUT_INVALID");
    if (q.member && !session.binding.members.includes(q.member)) return fail(403, "PORTAL_MEMBER_DENIED");
    if (q.cursor) {
      const cursor = tokenPattern.test(q.cursor) ? session.cursors.get(hash(q.cursor)) : undefined;
      if (!cursor || cursor.resource !== resource || cursor.expires <= Date.now()) return fail(409, "CORE_QUERY_RESYNC_REQUIRED");
      q.cursor = cursor.value;
      if (resource === "history") { q.resource = "transactions"; q.view = "EVENT_HISTORY"; }
    }
    const response = await this.bridge(q, session, requestId, signal);
    this.session(req); // Expiry/revocation/binding changes during the dependency call deny release.
    const statuses: Record<string, number> = { AVAILABLE: 200, EMPTY: 200, FACT_UNAVAILABLE: 200, STALE: 200, NOT_FOUND: 404, NOT_AUTHORIZED: 403, INVALID_QUERY: 422, SOURCE_UNAVAILABLE: 503, RESYNC_REQUIRED: 409 };
    const status = statuses[response.state]; if (!status) return fail(503, "PORTAL_CORE_UNAVAILABLE");
    if (resource === "history" && !q.cursor && response.data?.history) {
      response.metadata.coverage = response.data.historyCoverage;
      response.metadata.nextCursor = response.data.historyCursor;
      response.data = response.data.history;
    }
    if (response.metadata) response.metadata.nextCursor = this.hideCursor(response.metadata.nextCursor, resource, session);
    if (resource === "transaction" && response.data?.historyCursor) response.data.historyCursor = this.hideCursor(response.data.historyCursor, "transactions", session);
    if (resource === "capabilities" && response.data) {
      response.data.httpImplemented = true; response.data.transport = "AUTHENTICATED_LOCAL_SYNTHETIC_HTTP_SESSION";
      response.data.browserSession = "LOCAL_MTLS_SYNTHETIC"; response.data.realIdentityIntegration = "BLOCKED";
    }
    return { status, body: response };
  }

  async handle(req: IncomingMessage, res: ServerResponse, resource: string, id?: string): Promise<void> {
    const requestId = randomUUID();
    res.setHeader("X-Request-ID", requestId); res.setHeader("Cache-Control", "no-store"); res.setHeader("Pragma", "no-cache");
    res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    this.prune();
    const abort = new AbortController(); const disconnected = () => { if (!res.writableEnded) abort.abort(); };
    req.once("aborted", disconnected); res.once("close", disconnected);
    let entered = false;
    try {
      const rateKey = String((req.socket as TLSSocket).getPeerCertificate?.()?.fingerprint256 ?? req.socket.remoteAddress);
      let rate = this.rates.get(rateKey); if (!rate) { if (this.rates.size >= 512) return fail(429, "PORTAL_BUSY"); rate = { start: Date.now(), count: 0 }; this.rates.set(rateKey, rate); }
      if (++rate.count > this.config.requestsPerMinute) return fail(429, "PORTAL_RATE_LIMITED");
      if (this.draining || this.active >= this.config.maxInflight) return fail(503, "PORTAL_UNAVAILABLE");
      this.active++; entered = true;
      const reply = await this.route(req, resource, id, requestId, abort.signal);
      this.audit(requestId, resource, String(reply.status), this.identity(req).binding);
      reply.commit?.(); if (reply.cookies) res.setHeader("Set-Cookie", reply.cookies);
      const body = { ...reply.body, requestId, scoringEnabled: false, dispatchEnabled: false, productionReady: false };
      res.writeHead(reply.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body));
    } catch (error) {
      let status = error instanceof PortalError ? error.status : 503, code = error instanceof PortalError ? error.code : "PORTAL_UNAVAILABLE";
      try { this.audit(requestId, resource, code); } catch { status = 503; code = "PORTAL_AUDIT_UNAVAILABLE"; }
      if (status === 401) res.setHeader("Set-Cookie", this.cookie(cookieName, "", 0));
      if (status === 429) res.setHeader("Retry-After", "60");
      if (!res.destroyed) { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify({ contract: "lmps-portal-http-v1", requestId, code, retryable: status === 503 || status === 429, scoringEnabled: false, dispatchEnabled: false, productionReady: false })); }
    } finally { if (entered) this.active--; req.removeListener("aborted", disconnected); res.removeListener("close", disconnected); }
  }

  drain(): void { this.draining = true; this.sessions.clear(); this.challenges.clear(); for (const child of this.children) child.kill(); }
}
