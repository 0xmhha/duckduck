// SPDX-License-Identifier: AGPL-3.0-only
import type { AutonomyLevel, BlockKind, NotifyImportance, SlotName } from "./types";

export const AUTONOMY_META: Record<
  AutonomyLevel,
  { label: string; short: string; description: string; badgeVariant: "neutral" | "info" | "warning" | "attention" }
> = {
  L0: {
    label: "부를 때만 (L0)",
    short: "부를 때만",
    description: "내가 말을 걸 때만 움직여요.",
    badgeVariant: "neutral",
  },
  L1: {
    label: "실행 전에 물어봄 (L1)",
    short: "실행 전에 물어봄",
    description: "바깥에 영향을 주는 일은 먼저 물어봐요. (권장 기본값)",
    badgeVariant: "info",
  },
  L2: {
    label: "정해진 일은 알아서 (L2)",
    short: "정해진 일은 알아서",
    description: "규칙 안의 일은 알아서 하고, 위험한 일만 물어봐요.",
    badgeVariant: "attention",
  },
  L3: {
    label: "규칙 안에서 알아서 (L3)",
    short: "규칙 안에서 알아서",
    description: "규칙 안이면 묻지 않고 실행해요. (고급)",
    badgeVariant: "warning",
  },
};

export const SLOT_LABELS: Record<SlotName, { title: string; subtitle: string; priorityRule: string }> = {
  trigger: {
    title: "시작",
    subtitle: "언제 에이전트가 깨어날까요?",
    priorityRule: "여러 시작 조건이 동시에 맞으면 1번부터 차례로 실행해요.",
  },
  intake_guard: {
    title: "들어오는 내용 검사",
    subtitle: "들어온 글에 숨은 지시가 없는지 봐요",
    priorityRule: "플랫폼 기본 가드가 맨 먼저 검사해요.",
  },
  context: {
    title: "기억과 자료",
    subtitle: "판단할 때 참고할 자료와 기억이에요",
    priorityRule: "1번 자료부터 먼저 찾아서 생각에 넣어요.",
  },
  think: {
    title: "생각",
    subtitle: "뇌와 모델이 무엇을 할지 정해요",
    priorityRule: "1번 모델로 먼저 생각하고, 장애 시 2번으로 넘어가요.",
  },
  action_guard: {
    title: "행동 전 검사",
    subtitle: "바깥에 내보내기 전에 민감정보와 규칙을 봐요",
    priorityRule: "플랫폼 기본 가드가 항상 먼저 검사해요.",
  },
  act: {
    title: "행동",
    subtitle: "에이전트가 실제로 수행하는 도구예요",
    priorityRule: "같은 종류의 도구가 여러 개면 1번을 우선 선택해요.",
  },
  result: {
    title: "결과",
    subtitle: "행동이 돌려준 값을 정리하고 검사해요",
    priorityRule: "1번 검사 블록부터 차례로 결과를 점검해요.",
  },
  respond_guard: {
    title: "답하기 전 검사",
    subtitle: "사용자에게 답하기 직전에 안전성을 확인해요",
    priorityRule: "플랫폼 기본 가드가 답하기 전에 최종 확인해요.",
  },
  respond: {
    title: "답하기",
    subtitle: "결과를 어디로 알려 줄까요?",
    priorityRule: "1번 채널로 먼저 알리고, 실패하면 2번 채널로 알려요.",
  },
  record: {
    title: "기록",
    subtitle: "모든 실행과 보안 기록을 남겨요",
    priorityRule: "플랫폼 전용 단계로 바꿀 수 없어요.",
  },
};

export const KIND_LABELS: Record<BlockKind, string> = {
  trigger: "시작",
  guard: "가드",
  knowledge: "기억·자료",
  model: "모델",
  tool: "행동",
  channel: "답하기",
};

export const IMPORTANCE_LABELS: Record<NotifyImportance, string> = {
  urgent: "긴급",
  normal: "보통",
  low: "낮음",
};

export function formatTime(iso?: string): string {
  if (!iso) return "기록 없음";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString("ko-KR", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatRunStatus(status: string): {
  label: string;
  variant: "success" | "warning" | "danger" | "info" | "attention" | "neutral";
  icon?: "auto" | "shield" | "hand" | "lock" | "check" | "warn" | "danger" | "info" | "clock" | "question";
} {
  switch ((status || "").toLowerCase()) {
    case "completed":
    case "done":
    case "allow":
    case "succeeded":
      return { label: "완료", variant: "success", icon: "check" };
    case "waiting_approval":
      return { label: "승인 대기", variant: "attention", icon: "hand" };
    case "waiting_takeover":
      return { label: "직접 입력 대기", variant: "attention", icon: "hand" };
    case "pending":
    case "queued":
      return { label: "대기", variant: "neutral", icon: "clock" };
    case "running":
    case "in_progress":
      return { label: "실행 중", variant: "info", icon: "info" };
    case "stopping":
      return { label: "멈추는 중", variant: "warning", icon: "clock" };
    case "stopped":
      return { label: "멈춤", variant: "neutral", icon: "clock" };
    case "unknown_outcome":
      return { label: "결과 모름", variant: "warning", icon: "question" };
    case "blocked":
    case "block":
    case "site_blocked":
      return { label: "차단됨", variant: "warning", icon: "shield" };
    case "masked":
    case "mask":
      return { label: "가림 처리", variant: "warning", icon: "shield" };
    case "cancelled":
    case "canceled":
      return { label: "취소됨", variant: "neutral", icon: "clock" };
    case "expired":
      return { label: "기한 만료", variant: "neutral", icon: "clock" };
    case "failed":
    case "error":
      return { label: "실패", variant: "danger", icon: "danger" };
    default:
      return { label: status || "대기", variant: "neutral", icon: "clock" };
  }
}

export function formatTerminationReason(reason?: string): string {
  if (!reason) return "";
  const trimmed = reason.trim();
  if (!trimmed) return "";
  const low = trimmed.toLowerCase();
  switch (low) {
    case "completed":
    case "done":
      return "정상 완료";
    case "policy_changed":
    case "policy가 바뀜":
      return "규칙이 바뀜";
    case "site_blocked":
      return "사이트가 막음";
    case "unknown_outcome":
      return "결과 모름";
    case "budget_exceeded":
    case "budget":
      return "예산 한도 도달";
    case "consecutive_failures":
      return "연속 실패";
    case "loop_detected":
      return "반복 감지";
    case "user_stopped":
    case "emergency_stop":
    case "stopped":
      return "사용자가 멈춤";
    case "approval_expired":
    case "expired":
      return "승인 기한 만료";
    case "approval_rejected":
    case "rejected":
      return "승인 거절";
    case "guard_blocked":
      return "가드 차단";
    case "plugin_revoked":
      return "플러그인 회수";
    case "context_load_failed":
      return "앞 대화를 불러오지 못함";
    case "takeover_timeout":
      return "직접 입력 시간 초과";
    case "cancelled":
    case "canceled":
      return "취소됨";
    case "rate_limited":
      return "실행 속도 한도 도달";
    default:
      if (trimmed.includes("Policy가 바뀜")) {
        return trimmed.replace(/Policy가 바뀜/g, "규칙이 바뀜");
      }
      return trimmed;
  }
}

export function formatSandboxMode(mode: string): {
  label: string;
  variant: "success" | "warning" | "danger" | "info";
  description: string;
} {
  const m = (mode || "").toLowerCase();
  if (m === "isolated" || m === "gvisor" || m === "firecracker" || m === "strict") {
    return {
      label: "격리 실행 중",
      variant: "success",
      description: "외부 파일과 플러그인을 격리된 샌드박스에서 안전하게 검사해요.",
    };
  }
  if (m.includes("dev") || m.includes("container") || m.includes("runc") || m.includes("process")) {
    return {
      label: "개발용 제한 격리",
      variant: "warning",
      description: "개발자 미리보기 격리 모드로 동작 중이에요. 운영 전 완전 격리 구성을 권장해요.",
    };
  }
  if (m.includes("none") || m.includes("no_isolation") || m.includes("disabled")) {
    return {
      label: "격리 미활성",
      variant: "danger",
      description: "샌드박스 격리가 꺼져 있어요. 신뢰된 작업에만 사용하고 보안 센터에서 상태를 확인해 주세요.",
    };
  }
  return {
    label: mode || "격리 확인 중",
    variant: "info",
    description: "샌드박스 실행 환경을 점검하고 있어요.",
  };
}

export function formatRiskLevel(risk?: string): {
  label: string;
  variant: "info" | "warning" | "danger";
} {
  switch ((risk || "").toLowerCase()) {
    case "low":
      return { label: "낮음", variant: "info" };
    case "medium":
      return { label: "보통", variant: "warning" };
    case "high":
      return { label: "높음", variant: "danger" };
    case "critical":
      return { label: "매우 높음", variant: "danger" };
    default:
      return { label: risk || "보통", variant: "warning" };
  }
}

export function formatGuardVerdict(verdict?: string): {
  label: string;
  variant: "success" | "warning" | "danger" | "attention" | "neutral";
} {
  switch ((verdict || "").toLowerCase()) {
    case "allow":
    case "allowed":
      return { label: "통과", variant: "success" };
    case "mask":
    case "masked":
      return { label: "가림", variant: "warning" };
    case "block":
    case "blocked":
      return { label: "차단", variant: "danger" };
    case "require_approval":
    case "approve":
      return { label: "승인 필요", variant: "attention" };
    case "warn":
      return { label: "주의", variant: "warning" };
    default:
      return { label: verdict || "확인", variant: "neutral" };
  }
}
