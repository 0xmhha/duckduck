// SPDX-License-Identifier: AGPL-3.0-only
import type { ReactNode } from "react";

/**
 * SafeMarkdown Renderer (M-09 / F-706 / TH-04 / TH-12 / SR-19 / SR-20 / SR-60)
 *
 * Security Guarantees:
 * 1. ZERO dangerouslySetInnerHTML, ZERO raw HTML parsing (<script>, <iframe>, <svg> render strictly as escaped text).
 * 2. BLOCKS ALL external Markdown images `![alt](http...)` — NEVER renders an `<img>` element;
 *    shows a neutral blocked placeholder badge instead (prevents tracking pixels & exfiltration beacons).
 * 3. Only allows `https:` and `http:` link schemes (`javascript:`, `data:`, `vbscript:` are stripped to plain text).
 * 4. Reveals actual destination host next to mismatched link labels (SR-20).
 */

export interface SafeMarkdownProps {
  source: string;
  provenance?: "platform" | "model" | "external" | "owner";
}

function isSafeHttpUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  // Tokenize in order: Markdown image ![alt](url), link [label](url), inline code `code`, bold **text**, italic *text*
  const pattern =
    /(!\[([^\]]*)\]\(([^)\s]+)\))|(\[([^\]]+)\]\(([^)\s]+)\))|(`([^`]+)`)|(\*\*([^*]+)\*\*)|(\*([^*]+)\*)/g;

  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let tokenIdx = 0;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const key = `${keyPrefix}-${tokenIdx++}`;

    if (match[1]) {
      // Markdown Image -> BLOCKED (TH-12, SR-19): never render <img>
      const alt = match[2] || "설명 없음";
      const url = match[3] || "";
      nodes.push(
        <span key={key} className="dd-md-blocked-img" data-testid="blocked-external-image">
          [외부 이미지 차단됨: {alt}] ({url})
        </span>
      );
    } else if (match[4]) {
      // Markdown Link -> allow only http/https (SR-20)
      const label = match[5];
      const href = match[6];
      const safe = isSafeHttpUrl(href);
      if (safe) {
        const showHostHint = !label.includes(safe.host);
        nodes.push(
          <a key={key} href={safe.toString()} target="_blank" rel="noopener noreferrer">
            {label}
            {showHostHint ? ` (${safe.host})` : ""}
          </a>
        );
      } else {
        nodes.push(
          <span key={key} className="dd-mono">
            [안전하지 않은 링크 차단됨: {label}]
          </span>
        );
      }
    } else if (match[7]) {
      nodes.push(<code key={key}>{match[8]}</code>);
    } else if (match[9]) {
      nodes.push(<strong key={key}>{renderInline(match[10], `${key}-b`)}</strong>);
    } else if (match[11]) {
      nodes.push(<em key={key}>{renderInline(match[12], `${key}-i`)}</em>);
    }

    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes;
}

export function SafeMarkdown({ source, provenance = "model" }: SafeMarkdownProps) {
  const lines = (source ?? "").replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let blockKey = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.trimStart().startsWith("```")) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++; // consume closing ```
      blocks.push(
        <pre key={`b-${blockKey++}`}>
          <code>{codeLines.join("\n")}</code>
        </pre>
      );
      continue;
    }

    // Blank line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Heading (#, ##, ###, ####) — safely consumes empty headings like "# " or "## " without hanging
    const headingMatch = /^(#{1,4})\s+(.*)$/.exec(line);
    if (headingMatch) {
      const headingText = headingMatch[2].trim();
      if (headingText) {
        const level = headingMatch[1].length;
        const content = renderInline(headingText, `h-${blockKey}`);
        if (level <= 2) {
          blocks.push(<h2 key={`b-${blockKey++}`}>{content}</h2>);
        } else if (level === 3) {
          blocks.push(<h3 key={`b-${blockKey++}`}>{content}</h3>);
        } else {
          blocks.push(<h4 key={`b-${blockKey++}`}>{content}</h4>);
        }
      }
      i++;
      continue;
    }

    // Blockquote
    if (line.trimStart().startsWith("> ")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trimStart().startsWith("> ")) {
        quoteLines.push(lines[i].trimStart().slice(2));
        i++;
      }
      blocks.push(
        <blockquote key={`b-${blockKey++}`}>
          {quoteLines.map((q, idx) => (
            <p key={idx}>{renderInline(q, `q-${blockKey}-${idx}`)}</p>
          ))}
        </blockquote>
      );
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ""));
        i++;
      }
      blocks.push(
        <ul key={`b-${blockKey++}`}>
          {items.map((item, idx) => (
            <li key={idx}>{renderInline(item, `ul-${blockKey}-${idx}`)}</li>
          ))}
        </ul>
      );
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      blocks.push(
        <ol key={`b-${blockKey++}`}>
          {items.map((item, idx) => (
            <li key={idx}>{renderInline(item, `ol-${blockKey}-${idx}`)}</li>
          ))}
        </ol>
      );
      continue;
    }

    // Paragraph (collect contiguous plain lines)
    const paraLines: string[] = [];
    const startI = i;
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trimStart().startsWith("```") &&
      !/^(#{1,4})\s+/.test(lines[i]) &&
      !lines[i].trimStart().startsWith("> ") &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    if (i === startI) {
      // Defensive guarantee: always consume at least one line so parser can never infinite-loop
      paraLines.push(lines[i]);
      i++;
    }
    blocks.push(
      <p key={`b-${blockKey++}`}>{renderInline(paraLines.join(" "), `p-${blockKey}`)}</p>
    );
  }

  return (
    <div className="dd-md" data-provenance={provenance}>
      {blocks}
    </div>
  );
}
