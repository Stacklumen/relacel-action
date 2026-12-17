import { html, raw } from "./html";
import { artUrl } from "./art";
import { answerFor } from "./answers";
import { wrapName } from "./markup";
import type { Request, Response } from "express";

/* Markup built from numbers and handed to an HTML helper's raw(): not a query. */
export function bars(level: number): string {
  const parts = [0, 1, 2, 3].map((i) => `<rect x="${i * 3.5}" height="${(i + 1) * 2.25 + 3}" opacity="${i < level ? 1 : 0.22}"/>`).join("");
  return html`<svg viewBox="0 0 13 12">${raw(parts)}</svg>`;
}

/* The project's own got(): it unwraps a result, it is not the HTTP library. */
function got<T>(r: { data: T | null; error: Error | null }, what: string): T | null {
  if (r.error) throw new Error(`Could not ${what}`);
  return r.data;
}

export async function device(request: Request, db: any) {
  const token = String(request.headers["authorization"] ?? "").slice(7);
  return got(await db.from("tokens").select("id").eq("token_hash", token).maybeSingle(), "check the token");
}

/* The day's answer is looked up and its picture's address built by the project's own module: the request does not choose the host. */
export async function art(ctx: { params: Record<string, string> }) {
  const day = ctx.params.day ?? "";
  const id = await answerFor(day);
  return fetch(artUrl(id), { headers: { Accept: "image/*" } });
}

/* A development proxy: the request's headers go upstream and the upstream's answer comes back, which is that server's page, not this request reflected. */
export async function relay(req: Request, res: Response) {
  const headers: Record<string, string> = {};
  if (req.headers.authorization) headers.authorization = req.headers.authorization;
  const upstream = await fetch("https://api.example.com/v1/status", { headers });
  res.end(Buffer.from(await upstream.arrayBuffer()));
}

/* The project's own markup helper: the engine cannot see inside it, and it is not taken to echo the request. */
export function greet(req: Request, res: Response) {
  res.send(wrapName(req.query.name));
}
