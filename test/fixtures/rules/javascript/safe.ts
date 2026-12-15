import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { createHash, randomInt } from "node:crypto";
import { select } from "xpath";
import { Client, EqualityFilter } from "ldapts";
import { NextRequest, NextResponse } from "next/server";
import { redirect } from "next/navigation";
import { Controller, Get, Query } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import { z } from "zod";
import type { Context } from "koa";

const prisma = new PrismaClient();
const LoginBody = z.object({ email: z.string().email() });

export async function GET(request: NextRequest): Promise<NextResponse> {
  const id = request.nextUrl.searchParams.get("id");
  const rows = await prisma.$queryRaw`SELECT * FROM "User" WHERE id = ${id}`;
  const upstream = await fetch(`https://api.example.com/items/${encodeURIComponent(id ?? "")}`);
  return NextResponse.json({ rows, status: upstream.status });
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const body = LoginBody.parse(await request.json());
  const user = await Users.findOne({ email: body.email });
  return NextResponse.redirect(new URL("/welcome", request.url), { status: 303, headers: { "x-user": String(user?.id) } });
}

export async function signIn(formData: FormData): Promise<void> {
  await createSession(formData);
  redirect("/dashboard");
}

@Controller("reports")
export class ReportsController {
  private readonly ldap = new Client({ url: "ldaps://ldap.example.com" });

  @Get("file")
  async file(@Query("name") name: string): Promise<string> {
    return readFile(`/srv/reports/${basename(name)}`, "utf8");
  }

  async member(uid: string): Promise<unknown> {
    return this.ldap.search("ou=people,dc=example,dc=com", { filter: new EqualityFilter({ attribute: "uid", value: uid }) });
  }
}

export async function koaSearch(ctx: Context): Promise<void> {
  ctx.body = { term: ctx.query.term, results: [] };
}

export function gitLog(branch: string): void {
  execFile("git", ["log", "--oneline", branch]);
}

export function findUser(doc: Node): unknown {
  return select("//user[@active='true']", doc);
}

export function fingerprint(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

export class Config {
  private readonly clientSecret: string = process.env.CLIENT_SECRET ?? "";
}

export function makeOtp(): string {
  const otp: string = String(randomInt(100000, 1000000));
  return otp;
}
