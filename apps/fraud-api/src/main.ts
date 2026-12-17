import "reflect-metadata";
import {
  Controller,
  Get,
  Module,
  ServiceUnavailableException,
} from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { resolve } from "node:path";

@Controller("api")
class ReplayController {
  @Get("replay")
  async replay() {
    try {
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

@Module({ controllers: [ReplayController] })
class AppModule {}

async function start() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  app.useStaticAssets(resolve(__dirname, "../../fraud-web/dist"));
  await app.listen(13000, "127.0.0.1");
  console.log("LMPS Secure at http://127.0.0.1:13000");
}

void start();
