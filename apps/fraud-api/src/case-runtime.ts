import { Controller, Get, HttpCode, HttpException, Post, Req } from "@nestjs/common";
import { constants, createPublicKey, KeyObject, verify } from "node:crypto";
import { spawn } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { IncomingMessage } from "node:http";
import { dirname, isAbsolute, resolve } from "node:path";

const synthetic = /^SIM-[A-Z0-9_-]{1,60}$/;
const fail = (status: number, code: string): never => { throw new HttpException({ code }, status); };
type Actor = { key: KeyObject; environment: NodeJS.ProcessEnv };
type Envelope = { actor: string; requestedAt: string; operation: "GET" | "LIST" | "WRITE";
  id?: string; revision?: number; command?: string; evidenceIds?: string[]; reason?: string };

function parseEnvelope(raw: Buffer): any {
  if (!Buffer.isBuffer(raw)) return fail(400,"INVALID_INPUT");
  if (raw.length>8192) return fail(413,"INVALID_INPUT");
  let value: any;
  try { value = JSON.parse(raw.toString("utf8")); } catch { return fail(400, "INVALID_INPUT"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) return fail(400, "INVALID_INPUT");
  // The envelope is flat; tokenize complete JSON strings so colons/escapes in values cannot create keys.
  const tokens = raw.toString("utf8").match(/"(?:\\.|[^"\\])*"|:/g) ?? [];
  const keys = new Set<string>();
  for (let i = 0; i < tokens.length - 1; i++) {
    if (tokens[i + 1] !== ":") continue;
    const key = JSON.parse(tokens[i]);
    if (keys.has(key)) return fail(400, "INVALID_INPUT");
    keys.add(key);
  }
  if (typeof value.actor!=="string" || !synthetic.test(value.actor) || typeof value.requestedAt!=="string" ||
      !Number.isFinite(Date.parse(value.requestedAt)) || Math.abs(Date.now()-Date.parse(value.requestedAt))>120000) return fail(400,"INVALID_INPUT");
  return value;
}
function bodyObject(raw: Buffer): Envelope {
  const value=parseEnvelope(raw);
  const allowed = ["actor", "requestedAt", "operation"];
  if (value.operation === "GET") allowed.push("id");
  else if (value.operation === "WRITE") allowed.push("id", "revision", "command", "evidenceIds", "reason");
  else if (value.operation !== "LIST") return fail(400, "INVALID_INPUT");
  if (Object.keys(value).some(key => !allowed.includes(key)) || typeof value.actor !== "string" ||
      !synthetic.test(value.actor) || typeof value.requestedAt !== "string" ||
      !Number.isFinite(Date.parse(value.requestedAt)) || Math.abs(Date.now() - Date.parse(value.requestedAt)) > 120_000) {
    return fail(400, "INVALID_INPUT");
  }
  if (value.operation !== "LIST" && (typeof value.id !== "string" || !synthetic.test(value.id))) {
    return fail(400, "INVALID_INPUT");
  }
  if (value.operation === "WRITE") {
    if (!Number.isSafeInteger(value.revision) || value.revision < 0 || value.revision > 2147483646 ||
        !["CREATE", "ASSIGN", "INVESTIGATE", "RESOLVE", "REOPEN", "LINK"].includes(value.command) ||
        typeof value.reason !== "string" || !synthetic.test(value.reason)) return fail(400, "INVALID_INPUT");
    if (["CREATE", "LINK"].includes(value.command)) {
      if (!Array.isArray(value.evidenceIds) || value.evidenceIds.length < 1 || value.evidenceIds.length > 50 ||
          value.evidenceIds.some((id: unknown) => typeof id !== "string" || !synthetic.test(id))) {
        return fail(400, "INVALID_INPUT");
      }
    } else if (value.evidenceIds !== undefined) return fail(400, "INVALID_INPUT");
  }
  return value;
}

// Uses the existing login-bound SQL domain through the platform PostgreSQL client; no new driver.
export class DurableCases {
  private readonly actors = new Map<string, Actor>();
  private readonly noticeActors = new Map<string, Actor>();
  private readonly psql: string;
  private active = 0;
  private draining = false;
  private readonly alertNotices: boolean;
  readonly tls: { cert: Buffer; key: Buffer; minVersion: "TLSv1.3"; headersTimeout: number;
    requestTimeout: number; keepAliveTimeout: number; connectionsCheckingInterval: number };

  constructor(path: string) {
    const config = JSON.parse(readFileSync(path, "utf8"));
    const load = (name: string) => readFileSync(resolve(dirname(path), name));
    if (config.mode !== "SYNTHETIC" || !config.actors || typeof config.actors !== "object" ||
        Array.isArray(config.actors) || !Object.keys(config.actors).length ||
        Object.keys(config).some(key => !["mode", "psql", "certificate", "privateKey", "actors", "noticeActors", "alertNotices"].includes(key)) ||
        (config.alertNotices!==undefined && typeof config.alertNotices!=="boolean") ||
        !isAbsolute(config.psql) || !statSync(config.psql).isFile()) throw new Error("Invalid synthetic case configuration");
    this.psql = config.psql;
    this.alertNotices = config.alertNotices ?? false;
    this.tls = { cert: load(config.certificate), key: load(config.privateKey), minVersion: "TLSv1.3",
      headersTimeout: 2000, requestTimeout: 5000, keepAliveTimeout: 2000, connectionsCheckingInterval: 1000 };
    const logins=new Set<string>();
    const loadActor=(subject:string,raw:unknown):Actor=> {
      const entry = raw as { publicKey: string; databaseEnv: string };
      if (!synthetic.test(subject) || !entry || Object.keys(entry).some(key => !["publicKey", "databaseEnv"].includes(key)) ||
          !/^LMPS_CASE_[A-Z0-9_]+_DATABASE_URL$/.test(entry.databaseEnv)) throw new Error("Invalid synthetic case actor");
      const key = createPublicKey(load(entry.publicKey));
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (key.asymmetricKeyType !== "rsa" || bits < 2048 || bits > 8192) throw new Error("Invalid case signing key");
      const der=key.export({format:"der",type:"spki"});
      if ([...this.actors.values(),...this.noticeActors.values()].some(existing=>existing.key.export({format:"der",type:"spki"}).equals(der))) throw new Error("Case actors require separate signing keys");
      const endpoint = new URL(process.env[entry.databaseEnv] ?? "");
      if (!["postgres:", "postgresql:"].includes(endpoint.protocol) || endpoint.hostname !== "127.0.0.1" ||
          !endpoint.port || !endpoint.password || endpoint.pathname !== "/fraud_cases" ||
          !/^lmps_case_[a-z0-9_]{1,40}$/.test(endpoint.username) || endpoint.hash ||
          [...endpoint.searchParams].some(([name, value]) => name !== "sslmode" || value !== "disable")) {
        throw new Error("Case database must use a dedicated loopback fraud_cases login");
      }
      if (logins.has(endpoint.username)) {
        throw new Error("Case actors require separate database logins");
      }
      logins.add(endpoint.username);
      return { key, environment: {
        PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, LANG: "C", PGHOST: "127.0.0.1",
        PGPORT: endpoint.port, PGDATABASE: "fraud_cases", PGUSER: endpoint.username,
        PGPASSWORD: decodeURIComponent(endpoint.password), PGSSLMODE: "disable", PGCONNECT_TIMEOUT: "2",
        PGOPTIONS: "-c statement_timeout=2000 -c lock_timeout=1500 -c idle_in_transaction_session_timeout=3000",
      } };
    };
    for (const [subject,raw] of Object.entries(config.actors)) this.actors.set(subject,loadActor(subject,raw));
    if (config.noticeActors!==undefined && (!config.noticeActors || typeof config.noticeActors!=="object" || Array.isArray(config.noticeActors))) throw new Error("Invalid notice actors");
    for (const [subject,raw] of Object.entries(config.noticeActors ?? {})) {
      if (this.actors.has(subject)) throw new Error("Notice subject must be separate from interactive actors");
      const actor=loadActor(subject,raw);
      this.noticeActors.set(subject,actor);
    }
  }


  async initialize(): Promise<void> {
    for (const [actor] of this.actors) await this.execute({ actor, requestedAt: new Date().toISOString(), operation: "LIST" });
    for (const [subject,actor] of this.noticeActors) await this.query(actor.environment,`SELECT case_lab.consumer_ready('${subject}');`);
    if (this.alertNotices) for (const [subject,actor] of this.noticeActors) await this.query(actor.environment,`SELECT case_lab.alert_consumer_ready('${subject}') || jsonb_build_object('schema',case_lab.alert_delivery_version());`);
  }

  drain(): void { this.draining = true; }

  async alertReady(): Promise<void> {
    if (!this.alertNotices || this.noticeActors.size===0) return fail(503,"CASE_UNAVAILABLE");
    for (const [subject,actor] of this.noticeActors) await this.query(actor.environment,`SELECT case_lab.alert_consumer_ready('${subject}') || jsonb_build_object('schema',case_lab.alert_delivery_version());`);
  }

  async close(): Promise<void> {
    this.drain();
    const deadline = Date.now() + 6000;
    while (this.active && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 25));
  }

  async handle(raw: Buffer, signature: string): Promise<unknown> {
    if (!Buffer.isBuffer(raw)) return fail(400, "INVALID_INPUT");
    if (raw.length > 8192) return fail(413, "INVALID_INPUT");
    const envelope = bodyObject(raw);
    this.authenticate(envelope,raw,signature,this.actors);
    return this.execute(envelope);
  }

  private authenticate(envelope:{actor:string},raw:Buffer,signature:string,actors:Map<string,Actor>):void {
    const actor = actors.get(envelope.actor);
    let valid = false;
    try {
      valid = !!actor && typeof signature === "string" && signature.length <= 1400 &&
        verify("sha256", raw, { key: actor.key, padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength: constants.RSA_PSS_SALTLEN_DIGEST }, Buffer.from(signature, "base64"));
    } catch { /* Invalid signatures have one bounded response. */ }
    if (!valid) return fail(401, "SIGNATURE_REQUIRED");
  }

  async handleNotice(raw:Buffer,signature:string):Promise<unknown> {
    const body=parseEnvelope(raw);
    const fields=["actor","requestedAt","eventId","requestId","member","kind","state","action","wouldAction","knownAt"];
    if (Object.keys(body).length!==fields.length || Object.keys(body).some(key=>!fields.includes(key)) ||
        typeof body.requestId!=="string" || !synthetic.test(body.requestId) || typeof body.member!=="string" || !synthetic.test(body.member) ||
        typeof body.eventId!=="string" || body.eventId.length>192 || !body.eventId.startsWith(body.requestId+":") ||
        !["DECISION","OUTCOME"].includes(body.kind) || !["READY","BLOCKED","UNKNOWN","SUCCESS","FAILED"].includes(body.state) ||
        !["ALLOW","MONITOR","BLOCK"].includes(body.action) || !["ALLOW","MONITOR","BLOCK"].includes(body.wouldAction) ||
        typeof body.knownAt!=="string" || !Number.isFinite(Date.parse(body.knownAt)) ||
        !((body.kind==="DECISION" && ["MONITOR","BLOCK"].includes(body.wouldAction)) || (body.kind==="OUTCOME" && body.state==="UNKNOWN"))) return fail(400,"INVALID_INPUT");
    this.authenticate(body,raw,signature,this.noticeActors);
    const {actor,requestedAt,...notice}=body;
    void requestedAt;
    const encoded=Buffer.from(JSON.stringify(notice)).toString('base64');
    return this.query(this.noticeActors.get(actor)!.environment,`SELECT case_lab.consume_notice('${actor}',convert_from(decode('${encoded}','base64'),'UTF8')::jsonb,decode('${raw.toString('base64')}','base64'),decode('${Buffer.from(signature,'base64').toString('base64')}','base64'));`);
  }

  async handleAlert(raw:Buffer,signature:string,lookup:boolean):Promise<unknown> {
    if (!this.alertNotices) return fail(503,"CASE_UNAVAILABLE");
    const body=parseEnvelope(raw);
    const allowed=lookup ? ["actor","requestedAt","deliveryId","member"] : ["actor","requestedAt","deliveryId","destination","alert"];
    if (Object.keys(body).length!==allowed.length || Object.keys(body).some(key=>!allowed.includes(key)) ||
        typeof body.deliveryId!=="string" || !/^SIM-[A-Z0-9_-]{1,60}:decision@SIM-[A-Z0-9_-]{1,60}$/.test(body.deliveryId) ||
        Math.abs(Date.now()-Date.parse(body.requestedAt))>60000 ||
        (lookup ? typeof body.member!=="string" || !synthetic.test(body.member) :
          typeof body.destination!=="string" || !synthetic.test(body.destination) || !body.alert || typeof body.alert!=="object" || Array.isArray(body.alert))) return fail(400,"INVALID_INPUT");
    this.authenticate(body,raw,signature,this.noticeActors);
    const identity=this.noticeActors.get(body.actor)!;
    if (lookup) return this.query(identity.environment,`SELECT case_lab.alert_status('${body.actor}','${body.member}','${body.deliveryId}');`);
    const {actor,requestedAt,...envelope}=body;
    void requestedAt;
    const encoded=Buffer.from(JSON.stringify(envelope)).toString('base64');
    return this.query(identity.environment,`SELECT case_lab.consume_alert('${actor}',convert_from(decode('${encoded}','base64'),'UTF8')::jsonb,decode('${raw.toString('base64')}','base64'),decode('${Buffer.from(signature,'base64').toString('base64')}','base64'));`);
  }

  private async execute(envelope: Envelope): Promise<unknown> {
    const actor = this.actors.get(envelope.actor);
    if (!actor) return fail(403, "ACCESS_DENIED");
    const quote = (value: string | undefined) => value === undefined ? "NULL" : "'" + value.replace(/'/g, "''") + "'";
    const ids = envelope.evidenceIds ? "ARRAY[" + envelope.evidenceIds.map(quote).join(",") + "]::text[]" : "NULL";
    const statement = `SELECT case_lab.run_case(${quote(envelope.actor)},${quote(envelope.operation)},` +
      `${quote(envelope.id)},${envelope.revision ?? "NULL"},${quote(envelope.command)},${ids},${quote(envelope.reason)});\n`;
    return this.query(actor.environment,statement);
  }

  private async query(environment:NodeJS.ProcessEnv,statement:string):Promise<unknown> {
    if (this.draining || this.active>=8) return fail(503,"CASE_UNAVAILABLE");
    this.active++;
    try {
      return await new Promise((resolveResult, reject) => {
        const child = spawn(this.psql, ["-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate"],
          { env: environment, stdio: ["pipe", "pipe", "pipe"] });
        let output = "", errors = "", oversized = false;
        const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
        child.stdout.on("data", (chunk: Buffer) => {
          if (Buffer.byteLength(output) + chunk.length > 2 * 1024 * 1024) { oversized = true; child.kill("SIGKILL"); }
          else output += chunk.toString("utf8");
        });
        child.stderr.on("data", (chunk: Buffer) => { if (errors.length < 8192) errors += chunk.toString("utf8"); });
        child.stdin.on("error", () => { /* Process close supplies the sanitized result. */ });
        child.once("error", () => { clearTimeout(timer); reject(new HttpException({ code: "CASE_UNAVAILABLE" }, 503)); });
        child.once("close", code => {
          clearTimeout(timer);
          if (code === 0 && !oversized) {
            try { resolveResult(JSON.parse(output)); } catch { reject(new HttpException({ code: "CASE_UNAVAILABLE" }, 503)); }
            return;
          }
          const state = /ERROR:\s+([A-Z0-9]{5})\b/.exec(errors)?.[1];
          const known: Record<string, [number, string]> = { "42501": [403, "ACCESS_DENIED"],
            P0002: [404, "NOT_FOUND"], "23505": [409, "CONFLICT"], "22023": [400, "INVALID_INPUT"],
            "55000": [409, "INVALID_TRANSITION"], "40001": [409, "VERSION_CONFLICT"] };
          const [status, message] = known[state ?? ""] ?? [503, "CASE_UNAVAILABLE"];
          reject(new HttpException({ code: message }, status));
        });
        child.stdin.end(statement);
      });
    } finally { this.active--; }
  }
}

export let caseRuntime: DurableCases | undefined;
export function configureCases(path: string): DurableCases { return caseRuntime = new DurableCases(path); }

@Controller("api/sandbox/cases")
export class CasesController {
  @Get("alerts/readyz")
  @HttpCode(204)
  async alertReady():Promise<void> {
    if (!caseRuntime) return fail(503,"CASE_UNAVAILABLE");
    await caseRuntime.alertReady();
  }
  @Post("alerts")
  @HttpCode(200)
  async alert(@Req() request:IncomingMessage & {rawBody?:Buffer}):Promise<unknown> {
    if (!caseRuntime) return fail(404,"NOT_FOUND");
    return caseRuntime.handleAlert(request.rawBody!,request.headers["x-sim-signature"] as string,false);
  }
  @Post("alerts/status")
  @HttpCode(200)
  async alertStatus(@Req() request:IncomingMessage & {rawBody?:Buffer}):Promise<unknown> {
    if (!caseRuntime) return fail(404,"NOT_FOUND");
    return caseRuntime.handleAlert(request.rawBody!,request.headers["x-sim-signature"] as string,true);
  }
  @Post("notices")
  @HttpCode(200)
  async notice(@Req() request:IncomingMessage & {rawBody?:Buffer}):Promise<unknown> {
    if (!caseRuntime) return fail(404,"NOT_FOUND");
    return caseRuntime.handleNotice(request.rawBody!,request.headers["x-sim-signature"] as string);
  }
  @Post()
  @HttpCode(200)
  async command(@Req() request: IncomingMessage & { rawBody?: Buffer }): Promise<unknown> {
    if (!caseRuntime) return fail(404, "NOT_FOUND");
    return caseRuntime.handle(request.rawBody!, request.headers["x-sim-signature"] as string);
  }
}
