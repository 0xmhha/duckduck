// SPDX-License-Identifier: AGPL-3.0-only
import type { NotifyImportance } from "./types";

/**
 * Web Audio API synthesizer for DuckDuck's signature "duck duck" chime
 * (`sound.notify.duckduck`, docs/10-planning/design-tokens.md Section 10 & ux-concept.md Section 6).
 *
 * - Total duration: ~0.68 seconds (< 3s WCAG 2.2 1.4.2 compliant, single shot, never loops)
 * - Gentle 15ms attack envelope, warm formant-swept dual syllable ("duck" 180ms + 110ms gap + "duck" 210ms)
 * - Zero external audio assets required
 */

export const DUCK_DUCK_DURATION_MS = 680;
export const DEFAULT_DEDUPE_WINDOW_MS = 10 * 60 * 1000; // 10 minutes (F-714)
export const DEFAULT_HOURLY_SOUND_CAP = 6; // 6/hr (urgent exempt)

export interface DuckNotifyOptions {
  importance: NotifyImportance;
  soundEnabled: boolean;
  quietHoursEnabled: boolean;
  quietStart: string; // "HH:MM"
  quietEnd: string; // "HH:MM"
  timezone?: string; // IANA timezone e.g. "Asia/Seoul" (F-711)
  allowUrgentInQuietHours?: boolean;
  dedupeKey?: string;
  viewingSameContext?: boolean;
  isDirectReply?: boolean;
  isTestRun?: boolean;
  hapticEnabled?: boolean;
  edgeGlowEnabled?: boolean;
  now?: Date;
}

export interface DuckNotifyResult {
  sounded: boolean;
  vibrated: boolean;
  edgeGlow: boolean;
  suppressedReason?: string;
  durationMs: number;
}

function parseMinutes(hhmm: string, fallbackMinutes: number): number {
  const parts = hhmm.split(":");
  if (parts.length !== 2) return fallbackMinutes;
  const h = Number(parts[0]);
  const m = Number(parts[1]);
  if (!Number.isFinite(h) || !Number.isFinite(m)) return fallbackMinutes;
  return Math.max(0, Math.min(23, h)) * 60 + Math.max(0, Math.min(59, m));
}

export function isWithinQuietHours(
  now: Date,
  quietStart: string,
  quietEnd: string,
  timezone?: string
): boolean {
  let current: number;
  if (timezone && timezone.trim()) {
    try {
      const formatter = new Intl.DateTimeFormat("en-GB", {
        timeZone: timezone.trim(),
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
      });
      const parts = formatter.formatToParts(now);
      const hourPart = parts.find((p) => p.type === "hour")?.value;
      const minPart = parts.find((p) => p.type === "minute")?.value;
      const h = Number(hourPart);
      const m = Number(minPart);
      if (!Number.isFinite(h) || !Number.isFinite(m)) {
        return true; // fail-closed
      }
      current = (h % 24) * 60 + m;
    } catch {
      // Invalid IANA timezone -> fail-closed (treat as quiet hours so sound does not startle)
      return true;
    }
  } else {
    current = now.getHours() * 60 + now.getMinutes();
  }
  const start = parseMinutes(quietStart, 22 * 60);
  const end = parseMinutes(quietEnd, 7 * 60);
  if (start === end) return false;
  if (start < end) {
    return current >= start && current < end;
  }
  // Overnight wraparound (e.g., 22:00 -> 07:00)
  return current >= start || current < end;
}

export class DuckDuckSoundEngine {
  private audioCtx: AudioContext | null = null;
  private dedupeMap = new Map<string, number>();
  private hourlyTimestamps: number[] = [];
  private dedupeWindowMs: number;
  private hourlyCap: number;
  private onEdgeGlow?: () => void;

  constructor(opts?: { dedupeWindowMs?: number; hourlyCap?: number; onEdgeGlow?: () => void }) {
    this.dedupeWindowMs = opts?.dedupeWindowMs ?? DEFAULT_DEDUPE_WINDOW_MS;
    this.hourlyCap = opts?.hourlyCap ?? DEFAULT_HOURLY_SOUND_CAP;
    this.onEdgeGlow = opts?.onEdgeGlow;
  }

  public setEdgeGlowHandler(handler?: () => void): void {
    this.onEdgeGlow = handler;
  }

  public resetHistory(): void {
    this.dedupeMap.clear();
    this.hourlyTimestamps = [];
  }

  private getAudioContext(): AudioContext | null {
    if (typeof window === "undefined") return null;
    const AudioCtor =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtor) return null;
    if (!this.audioCtx) {
      this.audioCtx = new AudioCtor();
    }
    if (this.audioCtx.state === "suspended") {
      void this.audioCtx.resume().catch(() => undefined);
    }
    return this.audioCtx;
  }

  /**
   * Synthesize two warm, friendly "duck duck" syllables (~0.68s total).
   */
  public synthesizeDuckDuck(): boolean {
    const ctx = this.getAudioContext();
    if (!ctx) return false;

    try {
      const now = ctx.currentTime + 0.01;
      this.scheduleSyllable(ctx, now, 0.18, 310, 265, 650, 1350, 900);
      this.scheduleSyllable(ctx, now + 0.29, 0.21, 330, 285, 700, 1420, 950);
      return true;
    } catch {
      return false;
    }
  }

  private scheduleSyllable(
    ctx: AudioContext,
    startTime: number,
    durationSec: number,
    fStart: number,
    fEnd: number,
    formantStart: number,
    formantPeak: number,
    formantEnd: number
  ): void {
    const oscPrimary = ctx.createOscillator();
    const oscWarm = ctx.createOscillator();
    const filter = ctx.createBiquadFilter();
    const gain = ctx.createGain();

    // Blend sawtooth (reedy duck formant character) with warm triangle body
    oscPrimary.type = "sawtooth";
    oscPrimary.frequency.setValueAtTime(fStart, startTime);
    oscPrimary.frequency.exponentialRampToValueAtTime(fEnd, startTime + durationSec);

    oscWarm.type = "triangle";
    oscWarm.frequency.setValueAtTime(fStart * 0.5, startTime);
    oscWarm.frequency.exponentialRampToValueAtTime(fEnd * 0.5, startTime + durationSec);

    // Bandpass vowel-like formant sweep ("d-u-ck")
    filter.type = "bandpass";
    filter.Q.setValueAtTime(3.2, startTime);
    filter.frequency.setValueAtTime(formantStart, startTime);
    filter.frequency.exponentialRampToValueAtTime(formantPeak, startTime + durationSec * 0.42);
    filter.frequency.exponentialRampToValueAtTime(formantEnd, startTime + durationSec);

    // Gentle 15ms attack + 60ms release envelope (no startling click)
    gain.gain.setValueAtTime(0.0001, startTime);
    gain.gain.linearRampToValueAtTime(0.18, startTime + 0.015);
    gain.gain.setValueAtTime(0.16, startTime + Math.max(0.03, durationSec - 0.06));
    gain.gain.exponentialRampToValueAtTime(0.0001, startTime + durationSec);

    oscPrimary.connect(filter);
    oscWarm.connect(filter);
    filter.connect(gain);
    gain.connect(ctx.destination);

    oscPrimary.start(startTime);
    oscWarm.start(startTime);
    oscPrimary.stop(startTime + durationSec + 0.02);
    oscWarm.stop(startTime + durationSec + 0.02);
  }

  /**
   * Explicit user-triggered preview for Settings ("소리 미리 듣기").
   */
  public previewDuckDuck(): DuckNotifyResult {
    const sounded = this.synthesizeDuckDuck();
    if (this.onEdgeGlow) {
      this.onEdgeGlow();
    }
    return {
      sounded,
      vibrated: false,
      edgeGlow: Boolean(this.onEdgeGlow),
      durationMs: DUCK_DUCK_DURATION_MS,
    };
  }

  /**
   * Evaluates all DuckDuck notification sound suppression rules and fires sound/haptic/glow.
   */
  public notify(options: DuckNotifyOptions): DuckNotifyResult {
    const now = options.now ?? new Date();
    const nowMs = now.getTime();

    if (options.importance === "low") {
      return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "low_importance", durationMs: 0 };
    }
    if (options.isTestRun) {
      return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "test_run", durationMs: 0 };
    }
    if (options.isDirectReply) {
      return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "direct_reply", durationMs: 0 };
    }
    if (options.viewingSameContext) {
      return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "viewing_context", durationMs: 0 };
    }
    // Quiet hours check (F-711 IANA timezone)
    if (
      options.quietHoursEnabled &&
      isWithinQuietHours(now, options.quietStart, options.quietEnd, options.timezone)
    ) {
      const urgentAllowed = options.importance === "urgent" && Boolean(options.allowUrgentInQuietHours);
      if (!urgentAllowed) {
        return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "quiet_hours", durationMs: 0 };
      }
    }

    // 10-minute dedupe window
    if (options.dedupeKey) {
      const lastMs = this.dedupeMap.get(options.dedupeKey);
      if (lastMs !== undefined && nowMs - lastMs < this.dedupeWindowMs) {
        return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "deduped", durationMs: 0 };
      }
      this.dedupeMap.set(options.dedupeKey, nowMs);
    }

    // Evaluate audio vs visual/haptic accessibility signals
    let sounded = false;
    let suppressedReason: string | undefined;

    if (!options.soundEnabled) {
      suppressedReason = "muted";
    } else {
      // Hourly cap (urgent is exempt per ux-concept.md Section 6)
      const oneHourAgo = nowMs - 60 * 60 * 1000;
      this.hourlyTimestamps = this.hourlyTimestamps.filter((ts) => ts > oneHourAgo);
      if (options.importance !== "urgent" && this.hourlyTimestamps.length >= this.hourlyCap) {
        return { sounded: false, vibrated: false, edgeGlow: false, suppressedReason: "hourly_cap", durationMs: 0 };
      }
      this.hourlyTimestamps.push(nowMs);
      this.synthesizeDuckDuck();
      sounded = true;
    }

    // Visual Edge Glow & Haptics MUST still fire even when soundEnabled === false (WCAG accessibility)
    let vibrated = false;
    if (options.hapticEnabled && typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
      const pattern = options.importance === "urgent" ? [80, 80, 80, 400, 80, 80, 80] : [80, 80, 80];
      vibrated = navigator.vibrate(pattern);
    }

    let edgeGlow = false;
    if (options.edgeGlowEnabled && this.onEdgeGlow) {
      this.onEdgeGlow();
      edgeGlow = true;
    }

    return {
      sounded,
      vibrated,
      edgeGlow,
      suppressedReason,
      durationMs: sounded ? DUCK_DUCK_DURATION_MS : 0,
    };
  }
}

export const duckSound = new DuckDuckSoundEngine();
