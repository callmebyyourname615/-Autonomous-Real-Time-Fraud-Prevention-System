import "reflect-metadata";
import { Controller, Delete, Get, Module, Param, Post, Req, Res } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { IncomingMessage, ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import { PortalRuntime } from "./portal-runtime";

let runtime: PortalRuntime;

@Controller("api/portal/v1")
class PortalController {
  @Get("session/challenge") challenge(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"challenge"); }
  @Post("session") login(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"create-session"); }
  @Delete("session") logout(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"logout"); }
  @Get("session") session(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"session"); }
  @Get("capabilities") capabilities(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"capabilities"); }
  @Get("transactions") transactions(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"transactions"); }
  @Get("transactions/:id/history") history(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"history",id); }
  @Get("transactions/:id") transaction(@Param("id") id: string, @Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"transaction",id); }
  @Get("overview") overview(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"overview"); }
  @Get("health") health(@Req() req: IncomingMessage, @Res() res: ServerResponse) { return runtime.handle(req,res,"health"); }
}

@Module({ controllers: [PortalController] })
class PortalModule {}

async function start() {
  if (!process.env.LMPS_PORTAL_CONFIG) throw new Error("PORTAL_CONFIG_REQUIRED");
  runtime = new PortalRuntime(process.env.LMPS_PORTAL_CONFIG);
  const app = await NestFactory.create<NestExpressApplication>(PortalModule, { httpsOptions: runtime.tls, bodyParser: false, logger: false });
  app.set("trust proxy", false);
  app.useGlobalFilters({ catch: (exception: unknown, host: any) => {
    const res = host.switchToHttp().getResponse();
    const proposed = (exception as { getStatus?: () => number })?.getStatus?.();
    const status = proposed && [400, 404, 405, 413, 415, 422, 429].includes(proposed) ? proposed : 503;
    const requestId = randomUUID();
    res.setHeader("Cache-Control", "no-store"); res.setHeader("X-Request-ID", requestId);
    res.status(status).json({ contract: "lmps-portal-http-v1", requestId, code: "PORTAL_REQUEST_UNAVAILABLE", retryable: status === 503, scoringEnabled: false, dispatchEnabled: false, productionReady: false });
  } });
  const server = app.getHttpServer();
  server.headersTimeout = 2000; server.requestTimeout = 15000; server.keepAliveTimeout = 2000; server.maxConnections = 32;
  let closing = false;
  const stop = async () => {
    if (closing) return; closing = true; runtime.drain();
    const timeout = setTimeout(() => server.closeAllConnections(), 5000); timeout.unref();
    await app.close(); clearTimeout(timeout);
  };
  process.once("SIGTERM", () => { void stop(); }); process.once("SIGINT", () => { void stop(); });
  await app.listen(Number(runtime.origin.port), "127.0.0.1");
  console.log("PORTAL_LOCAL_MTLS_LISTENING_REAL_IDENTITY_BLOCKED");
}

void start().catch(() => { console.error("PORTAL_STARTUP_UNAVAILABLE"); process.exitCode = 1; });
