// SPDX-License-Identifier: AGPL-3.0-only
import type { SlotName } from "./types";

export type RouteView =
  | { screen: "home" }
  | { screen: "create" }
  | { screen: "agent"; agentId: string; subTab: "chat" | "assembly" | "brain" }
  | { screen: "activity"; agentFilter?: string; runId?: string }
  | { screen: "approvals" }
  | { screen: "notifications" }
  | { screen: "market"; slotFilter?: SlotName }
  | { screen: "security" }
  | { screen: "settings" };

const VALID_SLOTS = new Set<SlotName>([
  "trigger",
  "intake_guard",
  "context",
  "think",
  "action_guard",
  "act",
  "result",
  "respond_guard",
  "respond",
  "record",
]);

/**
 * Validates opaque identifiers for URL segments/query params (F-730: ZERO PII/email in URLs).
 */
export function isSafeOpaqueId(raw?: string | null): raw is string {
  if (!raw) return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 96) return false;
  if (trimmed.includes("@") || trimmed.includes(" ")) return false;
  return /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(trimmed);
}

/**
 * Parse pathname + search into a typed RouteView (F-730 URL routing).
 */
export function parseRoute(pathname: string, search = ""): RouteView {
  const cleanPath = (pathname || "/").replace(/\/+$/, "") || "/";
  const qs = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);

  if (cleanPath === "/") {
    return { screen: "home" };
  }
  if (cleanPath === "/agents/new") {
    return { screen: "create" };
  }
  if (cleanPath === "/activity") {
    const rawAgent = qs.get("agent");
    const rawRun = qs.get("run");
    return {
      screen: "activity",
      agentFilter: isSafeOpaqueId(rawAgent) ? rawAgent : undefined,
      runId: isSafeOpaqueId(rawRun) ? rawRun : undefined,
    };
  }
  if (cleanPath === "/approvals") {
    return { screen: "approvals" };
  }
  if (cleanPath === "/notifications") {
    return { screen: "notifications" };
  }
  if (cleanPath === "/market") {
    const rawSlot = qs.get("slot") as SlotName | null;
    return {
      screen: "market",
      slotFilter: rawSlot && VALID_SLOTS.has(rawSlot) ? rawSlot : undefined,
    };
  }
  if (cleanPath === "/security") {
    return { screen: "security" };
  }
  if (cleanPath === "/settings") {
    return { screen: "settings" };
  }

  // /agents/:id/(chat|assembly|brain)
  const agentMatch = /^\/agents\/([^/]+)\/(chat|assembly|brain)$/.exec(cleanPath);
  if (agentMatch) {
    const [, rawId, subTab] = agentMatch;
    let decodedId = rawId;
    try {
      decodedId = decodeURIComponent(rawId);
    } catch {
      return { screen: "home" };
    }
    if (isSafeOpaqueId(decodedId)) {
      return {
        screen: "agent",
        agentId: decodedId,
        subTab: subTab as "chat" | "assembly" | "brain",
      };
    }
  }

  return { screen: "home" };
}

/**
 * Serialize RouteView into a canonical opaque-ID-only URL path + query string (F-730).
 */
export function serializeRoute(route: RouteView): string {
  switch (route.screen) {
    case "home":
      return "/";
    case "create":
      return "/agents/new";
    case "agent": {
      if (!isSafeOpaqueId(route.agentId)) return "/";
      return `/agents/${encodeURIComponent(route.agentId)}/${route.subTab}`;
    }
    case "activity": {
      const qs = new URLSearchParams();
      if (isSafeOpaqueId(route.agentFilter) && route.agentFilter !== "all") {
        qs.set("agent", route.agentFilter);
      }
      if (isSafeOpaqueId(route.runId)) {
        qs.set("run", route.runId);
      }
      const suffix = qs.toString();
      return suffix ? `/activity?${suffix}` : "/activity";
    }
    case "approvals":
      return "/approvals";
    case "notifications":
      return "/notifications";
    case "market": {
      if (route.slotFilter && VALID_SLOTS.has(route.slotFilter)) {
        return `/market?slot=${encodeURIComponent(route.slotFilter)}`;
      }
      return "/market";
    }
    case "security":
      return "/security";
    case "settings":
      return "/settings";
    default:
      return "/";
  }
}
