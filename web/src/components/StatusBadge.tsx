// SPDX-License-Identifier: AGPL-3.0-only
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  ClockIcon,
  HandIcon,
  HelpCircleIcon,
  InfoIcon,
  LockIcon,
  ShieldIcon,
  XCircleIcon,
} from "./Icons";

export type BadgeVariant = "neutral" | "attention" | "success" | "warning" | "danger" | "info";
export type BadgeIconKind =
  | "auto"
  | "shield"
  | "hand"
  | "lock"
  | "check"
  | "warn"
  | "danger"
  | "info"
  | "clock"
  | "question";

export interface StatusBadgeProps {
  variant: BadgeVariant;
  label: string;
  icon?: BadgeIconKind;
}

/**
 * StatusBadge — Always displays Icon + Text Label + Semantic Color (WCAG 2.2 1.4.1 / UX-P-09).
 */
export function StatusBadge({ variant, label, icon = "auto" }: StatusBadgeProps) {
  const resolvedIcon =
    icon !== "auto"
      ? icon
      : variant === "success"
        ? "check"
        : variant === "attention"
          ? "hand"
          : variant === "warning"
            ? "warn"
            : variant === "danger"
              ? "danger"
              : variant === "info"
                ? "info"
                : "clock";

  return (
    <span className={`dd-badge dd-badge--${variant}`}>
      {resolvedIcon === "shield" && <ShieldIcon size={15} />}
      {resolvedIcon === "hand" && <HandIcon size={15} />}
      {resolvedIcon === "lock" && <LockIcon size={14} />}
      {resolvedIcon === "check" && <CheckCircleIcon size={15} />}
      {resolvedIcon === "warn" && <AlertTriangleIcon size={15} />}
      {resolvedIcon === "danger" && <XCircleIcon size={15} />}
      {resolvedIcon === "info" && <InfoIcon size={15} />}
      {resolvedIcon === "clock" && <ClockIcon size={15} />}
      {resolvedIcon === "question" && <HelpCircleIcon size={15} />}
      <span>{label}</span>
    </span>
  );
}
