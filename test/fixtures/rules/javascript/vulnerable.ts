import { spawn } from "node:child_process";
import * as childProcess from "node:child_process";
import { readFile } from "node:fs/promises";
import { createHash, createCipheriv } from "node:crypto";
import { runInThisContext } from "node:vm";
import { select } from "xpath";
import { Client } from "ldapts";
import { NextRequest, NextResponse } from "next/server";
import { redirect } from "next/navigation";
import { Controller, Get, Query, Param } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import Handlebars from "handlebars";
import type { Context } from "koa";
import got from "got";

const prisma = new PrismaClient();

export async function GET(request: NextRequest): Promise<NextResponse> {
  const id = request.nextUrl.searchParams.get("id");
  // ruleid: relacel.javascript.sql-injection.built-query
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE id = '${id}'`);
  const target = request.nextUrl.searchParams.get("url") ?? "";
  // ruleid: relacel.javascript.ssrf.request-url
  const upstream = await fetch(target);
  return NextResponse.json({ rows, status: upstream.status });
}

export async function PUT(request: NextRequest): Promise<NextResponse> {
  const feed = request.nextUrl.searchParams.get("feed") ?? "";
  // ruleid: relacel.javascript.ssrf.request-url
  const fetched = await got(feed);
  return NextResponse.json({ status: fetched.statusCode });
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const body = await request.json();
  // ruleid: relacel.javascript.ssrf.request-url
  await fetch(`${body.host}/api/hooks`, { method: "POST" });
  const next = request.nextUrl.searchParams.get("next") ?? "/";
  // ruleid: relacel.javascript.open-redirect.redirect-to-request
  return NextResponse.redirect(new URL(next, request.url));
}

export async function signIn(formData: FormData): Promise<void> {
  const callbackUrl = String(formData.get("callbackUrl"));
  // ruleid: relacel.javascript.open-redirect.redirect-to-request
  redirect(callbackUrl);
}

@Controller("reports")
export class ReportsController {
  private readonly ldap = new Client({ url: "ldaps://ldap.example.com" });

  @Get("file")
  async file(@Query("name") name: string): Promise<string> {
    // ruleid: relacel.javascript.path-traversal.request-file-path
    return readFile(`/srv/reports/${name}`, "utf8");
  }

  @Get("render/:id")
  async render(@Param("id") id: string, @Query("format") format: string): Promise<void> {
    // ruleid: relacel.javascript.command-injection.child-process-shell
    spawn(`pandoc report-${id}.md -t ${format}`, { shell: true });
  }

  async member(uid: string): Promise<unknown> {
    // ruleid: relacel.javascript.ldap-injection.built-filter
    return this.ldap.search("ou=people,dc=example,dc=com", { filter: `(&(objectClass=person)(uid=${uid}))` });
  }
}

export async function koaSearch(ctx: Context): Promise<void> {
  const term = ctx.query.term as string;
  // ruleid: relacel.javascript.xss.response-from-request
  ctx.body = `<p>No results for ${term}</p>`;
}

export function gitLog(branch: string): void {
  // ruleid: relacel.javascript.command-injection.child-process-shell
  childProcess.execSync("git log --oneline " + branch);
}

export function findUser(doc: Node, name: string): unknown {
  // ruleid: relacel.javascript.xpath-injection.built-expression
  return select(`//user[@name='${name}']`, doc);
}

export function fingerprint(data: string): string {
  // ruleid: relacel.javascript.weak-hash.md5-sha1
  return createHash("md5").update(data).digest("hex");
}

export function encryptLegacy(key: Buffer, iv: Buffer, data: string): Buffer {
  // ruleid: relacel.javascript.weak-crypto.broken-cipher
  const cipher = createCipheriv("bf-cbc", key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

export function runPlugin(source: string): unknown {
  // ruleid: relacel.javascript.code-injection.eval-like
  return runInThisContext(source);
}

export function compileEmail(req: { body: { template: string } }): string {
  // ruleid: relacel.javascript.template-injection.request-template
  const template = Handlebars.compile(req.body.template);
  return template({});
}

export class Config {
  // ruleid: relacel.javascript.hardcoded-credentials.assigned-secret
  private readonly clientSecret: string = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";
}

export function makeOtp(): string {
  // ruleid: relacel.javascript.insecure-randomness.math-random-secret
  const otp: string = String(Math.floor(100000 + Math.random() * 900000));
  return otp;
}
