import React, { useEffect, useRef } from "react";
import DOMPurify from "dompurify";
import { marked } from "marked";

type Comment = { author: string; body: string };

const EMPTY_STATE = "<p>No comments yet.</p>";

export function CommentBody({ comment }: { comment: Comment }) {
  return <div className="comment" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(comment.body) as string) }} />;
}

export function Banner({ message }: { message: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) {
      ref.current.textContent = message;
      ref.current.innerHTML = "";
    }
  }, [message]);
  return <div ref={ref} />;
}

export function renderResults(list: HTMLElement, items: Comment[]): void {
  list.innerHTML = EMPTY_STATE;
  for (const item of items) {
    const li = document.createElement("li");
    li.textContent = `${item.author}: ${item.body}`;
    list.appendChild(li);
  }
}

const THEME_CSS = ".comment { color: #111; }";

export function Themed({ css }: { css: string }) {
  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: css }} />
      <div className="theme" dangerouslySetInnerHTML={{ __html: THEME_CSS }} />
    </>
  );
}

export function renderCard(card: HTMLElement, item: Comment, from: HTMLTemplateElement, markup: string): void {
  card.innerHTML = `<p class="who">${escapeHtml(item.author)}</p><p>${escHtml(item.body)}</p>`;
  card.insertAdjacentHTML("beforeend", `<small>${escapeHtml(item.author)}</small>`);
  card.innerHTML = from.innerHTML;
  card.innerHTML = sanitizeMarkup(markup);
}

export function showSearchTerm(): void {
  const term = new URLSearchParams(location.search).get("q");
  const p = document.createElement("p");
  p.textContent = `You searched for ${term}`;
  document.body.appendChild(p);
}

export function goBack(): void {
  const next = new URLSearchParams(window.location.search).get("next");
  window.location.href = "/account/" + encodeURIComponent(next ?? "");
}

export function issueClientToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const csrfToken = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return csrfToken;
}
