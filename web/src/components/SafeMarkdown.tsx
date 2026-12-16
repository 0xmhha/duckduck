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
 * 4. Reveals actual destination host (including Punycode for IDN hosts) next to mismatched link labels (SR-20);
 *    downgrades non-allowlist links to non-clickable plain text with "확인하지 않은 주소" badge when allowedDomains given.
 * 5. Strips invisible Unicode control / bidi / tag characters (F-706).
 * 6. Renders GP-7 verification fail-closed notice when gp7Verified === false.
 * 7. Wraps external provenance content in distinct frame ("외부 출처 인용") and marks fenced code blocks
 *    with "외부 출처의 명령" warning (ZERO "실행" button!).
 */

export interface SafeMarkdownProps {
  source: string;
  provenance?: "platform" | "model" | "external" | "owner";
  externalRead?: boolean;
  sourceUrl?: string;
  allowedDomains?: string[];
  gp7Verified?: boolean;
}

const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

export function stripInvisibleChars(input: string): string {
  return (input ?? "").replace(INVISIBLE_UNICODE_RE, "");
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

function isHostAllowed(hostname: string, allowedDomains: string[]): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  for (const raw of allowedDomains) {
    const dom = raw.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/\.$/, "");
    if (!dom || dom.includes("*")) continue;
    if (host === dom || host.endsWith(`.${dom}`)) {
      return true;
    }
  }
  return false;
}

function isPipeTableRow(line: string): boolean {
  const trimmed = line.trim();
  return trimmed.includes("|") && trimmed.replace(/\|/g, "").trim().length > 0;
}

function isPipeTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") && !trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  if (cells.length === 0) return false;
  return cells.every((c) => /^:?-{3,}:?$/.test(c.trim()));
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  return trimmed.split("|").map((c) => c.trim());
}

function renderInline(
  text: string,
  keyPrefix: string,
  allowedDomains?: string[]
): ReactNode[] {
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
      // Markdown Link -> allow only http/https (SR-20), show Punycode for IDN, check allowlist
      const label = match[5];
      const href = match[6];
      const safe = isSafeHttpUrl(href);
      if (safe) {
        const punyHost = safe.host;
        const isIdn = punyHost.includes("xn--");
        const showHostHint = isIdn || !label.includes(punyHost);
        const allowlistActive = Array.isArray(allowedDomains);
        const allowed = !allowlistActive || isHostAllowed(safe.hostname, allowedDomains);

        if (!allowed) {
          nodes.push(
            <span key={key} className="dd-md-unverified-link" data-testid="unverified-link">
              <span>
                {label} ({punyHost})
              </span>{" "}
              <span className="dd-md-unverified-badge">확인하지 않은 주소</span>
            </span>
          );
        } else {
          nodes.push(
            <a key={key} href={safe.toString()} target="_blank" rel="noopener noreferrer">
              {label}
              {showHostHint ? ` (${punyHost})` : ""}
            </a>
          );
        }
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
      nodes.push(<strong key={key}>{renderInline(match[10], `${key}-b`, allowedDomains)}</strong>);
    } else if (match[11]) {
      nodes.push(<em key={key}>{renderInline(match[12], `${key}-i`, allowedDomains)}</em>);
    }

    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes;
}

export function SafeMarkdown({
  source,
  provenance,
  externalRead,
  sourceUrl,
  allowedDomains,
  gp7Verified,
}: SafeMarkdownProps) {
  const effectiveProvenance = provenance ?? "model";

  if (gp7Verified === false) {
    return (
      <div
        className="dd-md dd-md-unverified"
        data-provenance={effectiveProvenance}
        data-testid="gp7-unverified"
        role="note"
      >
        가드가 확인하지 못해 보이지 않아요
      </div>
    );
  }

  const sanitized = stripInvisibleChars(source ?? "");
  const lines = sanitized.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  const showCommandWarning =
    !provenance || provenance === "external" || (provenance === "model" && externalRead !== false);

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
        <div key={`b-${blockKey++}`} className="dd-md-codeblock">
          {showCommandWarning && (
            <div
              className="dd-md-cmd-warning"
              role="note"
              data-testid="external-command-warning"
            >
              외부 출처의 명령 — 내용을 직접 확인하기 전에는 실행하지 마세요.
            </div>
          )}
          <pre>
            <code>{codeLines.join("\n")}</code>
          </pre>
        </div>
      );
      continue;
    }

    // Blank line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Markdown pipe table (header + separator + rows)
    if (i + 1 < lines.length && isPipeTableRow(line) && isPipeTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(line);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].trim() !== "" && isPipeTableRow(lines[i])) {
        bodyRows.push(splitTableRow(lines[i]));
        i++;
      }
      const tblKey = blockKey++;
      blocks.push(
        <div key={`b-${tblKey}`} className="dd-md-table-wrap">
          <table>
            <thead>
              <tr>
                {headers.map((h, hIdx) => (
                  <th key={hIdx}>{renderInline(h, `th-${tblKey}-${hIdx}`, allowedDomains)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {bodyRows.map((row, rIdx) => (
                <tr key={rIdx}>
                  {headers.map((_, cIdx) => (
                    <td key={cIdx}>
                      {renderInline(row[cIdx] ?? "", `td-${tblKey}-${rIdx}-${cIdx}`, allowedDomains)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      continue;
    }

    // Heading (#, ##, ###, ####) — safely consumes empty headings like "# " or "## " without hanging
    const headingMatch = /^(#{1,4})\s+(.*)$/.exec(line);
    if (headingMatch) {
      const headingText = headingMatch[2].trim();
      if (headingText) {
        const level = headingMatch[1].length;
        const content = renderInline(headingText, `h-${blockKey}`, allowedDomains);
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
            <p key={idx}>{renderInline(q, `q-${blockKey}-${idx}`, allowedDomains)}</p>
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
            <li key={idx}>{renderInline(item, `ul-${blockKey}-${idx}`, allowedDomains)}</li>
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
            <li key={idx}>{renderInline(item, `ol-${blockKey}-${idx}`, allowedDomains)}</li>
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
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !(i + 1 < lines.length && isPipeTableRow(lines[i]) && isPipeTableSeparator(lines[i + 1]))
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
      <p key={`b-${blockKey++}`}>{renderInline(paraLines.join(" "), `p-${blockKey}`, allowedDomains)}</p>
    );
  }

  const contentNode =
    effectiveProvenance === "external" ? (
      <div className="dd-md-external-frame" data-testid="external-provenance-frame">
        <div className="dd-md-external-header">
          외부 출처 인용{sourceUrl ? ` · ${stripInvisibleChars(sourceUrl)}` : ""}
        </div>
        <div className="dd-md-external-body">{blocks}</div>
      </div>
    ) : (
      blocks
    );

  return (
    <div className="dd-md" data-provenance={effectiveProvenance}>
      {contentNode}
    </div>
  );
}
