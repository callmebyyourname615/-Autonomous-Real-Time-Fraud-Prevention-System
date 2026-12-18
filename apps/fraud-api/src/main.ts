import "reflect-metadata";
import { CasesController, caseRuntime, configureCases } from "./case-runtime";
import {
  Controller,
  Get,
  HttpCode,
  Module,
  ServiceUnavailableException,
} from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { readFileSync } from "node:fs";
import { Agent, get } from "node:https";
import { dirname, resolve } from "node:path";

function gatewayAgent(): Agent | undefined {
  const path = process.env.LMPS_API_TLS_CONFIG;
  if (!path) return;
  const config = JSON.parse(readFileSync(path, "utf8"));
  if (config.mode !== "SYNTHETIC" ||
      ![config.ca, config.cert, config.key].every(value => typeof value === "string" && value.length)) {
    throw new Error("Invalid synthetic gateway TLS configuration");
  }
  const load = (name: string) => readFileSync(resolve(dirname(path), name));
  return new Agent({ ca: load(config.ca), cert: load(config.cert), key: load(config.key),
                     minVersion: "TLSv1.3", keepAlive: true });
}

const agent = gatewayAgent();

function secureReplay(path: "/v1/replay" | "/readyz" = "/v1/replay"): Promise<unknown> {
  return new Promise((resolveReplay, reject) => {
    const request = get("https://127.0.0.1:18080" + path, { agent }, response => {
      if (path === "/readyz") {
        response.resume();
        if (response.statusCode === 204) resolveReplay(undefined);
        else reject(new Error("Gateway is not ready"));
        return;
      }
      if (response.statusCode !== 200) {
        response.resume();
        reject(new Error("Gateway rejected request"));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 1024 * 1024) {
          reject(new Error("Replay response too large"));
          request.destroy();
        } else chunks.push(chunk);
      });
      response.on("error", reject);
      response.on("end", () => {
        try { resolveReplay(JSON.parse(Buffer.concat(chunks).toString("utf8"))); }
        catch { reject(new Error("Invalid gateway response")); }
      });
    });
    const timeout = setTimeout(() => request.destroy(new Error("Gateway deadline exceeded")), 2000);
    request.on("close", () => clearTimeout(timeout));
    request.on("error", reject);
  });
}

@Controller("api")
class ReplayController {
  @Get("healthz")
  @HttpCode(204)
  health() {}

  @Get("readyz")
  @HttpCode(204)
  async ready() {
    try {
      if (caseRuntime) { await caseRuntime.initialize(); return; }
      if (agent) { await secureReplay("/readyz"); return; }
      const result = await fetch("http://127.0.0.1:18080/readyz", {
        signal: AbortSignal.timeout(2000), redirect: "error",
      });
      if (result.status === 204) return;
    } catch {
      // Readiness reports dependency failure without disclosing TLS details.
    }
    throw new ServiceUnavailableException("Replay gateway unavailable");
  }

  @Get("replay")
  async replay() {
    try {
      if (agent) return { mode: "SYNTHETIC", rows: await secureReplay() };
      const result = await fetch("http://127.0.0.1:18080/v1/replay", {
        signal: AbortSignal.timeout(2000),
        redirect: "error",
      });
      if (result.ok) return { mode: "SYNTHETIC", rows: await result.json() };
    } catch {
      // Keep local process details out of HTTP responses.
    }
    throw new ServiceUnavailableException("Replay gateway unavailable");
  }
}

@Module({ controllers: [ReplayController, CasesController] })
class AppModule {}

async function start() {
  if (process.env.LMPS_ENV && !["local", "ci"].includes(process.env.LMPS_ENV)) {
    throw new Error("Only local and CI synthetic environments are supported");
  }
  const cases = process.env.LMPS_CASE_CONFIG ? configureCases(process.env.LMPS_CASE_CONFIG) : undefined;
  if (cases) await cases.initialize();
  const app = await NestFactory.create<NestExpressApplication>(AppModule,
    { rawBody: true, ...(cases ? { httpsOptions: cases.tls } : {}) });
  if (cases) {
    app.useBodyParser("json", { limit: "8kb" });
    const server = app.getHttpServer();
    let closing = false;
    const shutdown = async () => {
      if (closing) return;
      closing = true;
      cases.drain();
      const timeout = setTimeout(() => server.closeAllConnections(), 6000);
      timeout.unref();
      await app.close();
      await cases.close();
      clearTimeout(timeout);
      process.exit(0);
    };
    process.once("SIGTERM", () => { void shutdown(); });
    process.once("SIGINT", () => { void shutdown(); });
  }
  app.useStaticAssets(resolve(__dirname, "../../fraud-web/dist"));
  await app.listen(13000, "127.0.0.1");
  console.log(`LMPS Secure at ${cases ? "https" : "http"}://127.0.0.1:13000`);
}

void start();
