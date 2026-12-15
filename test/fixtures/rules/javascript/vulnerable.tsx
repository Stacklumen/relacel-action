import React, { useEffect, useRef } from "react";
import { marked } from "marked";

type Comment = { author: string; body: string };

export function CommentBody({ comment }: { comment: Comment }) {
  // ruleid: relacel.javascript.xss.react-dangerous-html
  return <div className="comment" dangerouslySetInnerHTML={{ __html: marked.parse(comment.body) as string }} />;
}

export function Banner({ message }: { message: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) {
      // ruleid: relacel.javascript.xss.dom-html-sink
      ref.current.innerHTML = `<strong>${message}</strong>`;
    }
  }, [message]);
  return <div ref={ref} />;
}

export function renderResults(list: HTMLElement, items: Comment[]): void {
  for (const item of items) {
    // ruleid: relacel.javascript.xss.dom-html-sink
    list.insertAdjacentHTML("beforeend", "<li>" + item.author + ": " + item.body + "</li>");
  }
}

export function renderCard(card: HTMLElement, item: Comment): void {
  // ruleid: relacel.javascript.xss.dom-html-sink
  card.innerHTML = `<p class="who">${escapeHtml(item.author)}</p><p>${item.body}</p>`;
}

export function showSearchTerm(): void {
  const term = new URLSearchParams(location.search).get("q");
  // ruleid: relacel.javascript.xss.dom-html-sink
  document.write("<p>You searched for " + term + "</p>");
}

export function goBack(): void {
  const next = new URLSearchParams(window.location.search).get("next");
  if (next) {
    // ruleid: relacel.javascript.open-redirect.redirect-to-request
    window.location.href = next;
  }
}

export function issueClientToken(): string {
  // ruleid: relacel.javascript.insecure-randomness.math-random-secret
  const csrfToken = Math.random().toString(36).substring(2);
  return csrfToken;
}
