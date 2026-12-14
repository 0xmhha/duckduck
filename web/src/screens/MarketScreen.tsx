// SPDX-License-Identifier: AGPL-3.0-only
import { useMemo, useState, type FormEvent } from "react";
import { PlusIcon, ShieldIcon, StarIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { KIND_LABELS } from "../lib/format";
import type { Agent, BlockKind, CustomMarket, MarketPlugin } from "../lib/types";

export interface MarketScreenProps {
  plugins: MarketPlugin[];
  customMarkets: CustomMarket[];
  agents: Agent[];
  onInstallPlugin: (pluginId: string, agentId: string) => Promise<void>;
  onUninstallPlugin: (pluginId: string) => Promise<void>;
  onRatePlugin: (pluginId: string, score: number, review: string) => Promise<void>;
  onAddCustomMarket: (input: { name: string; url: string; public_key_hex: string }) => Promise<void>;
}

/**
 * UX-S-07 — Plugin Marketplace
 * - Official & Custom Marketplaces (`Plugin@Market`)
 * - Ed25519 Signature & Verification Report badges (`통과` / `주의`)
 * - Granular Consent Modal (UX-F-06) + Install / Uninstall + Star Ratings & Reviews (F-670 / F-671)
 */
export function MarketScreen({
  plugins,
  customMarkets,
  agents,
  onInstallPlugin,
  onUninstallPlugin,
  onRatePlugin,
  onAddCustomMarket,
}: MarketScreenProps) {
  const [query, setQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<"all" | BlockKind>("all");
  const [marketScope, setMarketScope] = useState<"all" | "official" | "custom">("all");
  const [selectedPlugin, setSelectedPlugin] = useState<MarketPlugin | null>(null);
  const [targetAgentId, setTargetAgentId] = useState(agents[0]?.id ?? "");
  const [consented, setConsented] = useState(false);
  const [busy, setBusy] = useState(false);

  // Rating state (F-670 / F-671)
  const [rateScore, setRateScore] = useState(5);
  const [rateReview, setRateReview] = useState("");

  // Custom Marketplace Modal
  const [customOpen, setCustomOpen] = useState(false);
  const [cmName, setCmName] = useState("");
  const [cmUrl, setCmUrl] = useState("https://market.example.com/index.json");
  const [cmPubKey, setCmPubKey] = useState("");

  const filteredPlugins = useMemo(() => {
    return plugins.filter((p) => {
      if (marketScope === "official" && p.is_official === false) return false;
      if (marketScope === "custom" && p.is_official !== false) return false;
      if (kindFilter !== "all" && !p.blocks.some((b) => b.kind === kindFilter)) return false;
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        const hit =
          p.name.toLowerCase().includes(q) ||
          p.description.toLowerCase().includes(q) ||
          p.blocks.some((b) => b.name.toLowerCase().includes(q));
        if (!hit) return false;
      }
      return true;
    });
  }, [plugins, marketScope, kindFilter, query]);

  async function handleConfirmInstall() {
    if (!selectedPlugin || !consented) return;
    const aid = targetAgentId || agents[0]?.id || "";
    setBusy(true);
    try {
      await onInstallPlugin(selectedPlugin.id, aid);
      setSelectedPlugin(null);
      setConsented(false);
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitRate(e: FormEvent) {
    e.preventDefault();
    if (!selectedPlugin) return;
    setBusy(true);
    try {
      await onRatePlugin(selectedPlugin.id, rateScore, rateReview.trim());
      setRateReview("");
    } finally {
      setBusy(false);
    }
  }

  async function handleAddCustom(e: FormEvent) {
    e.preventDefault();
    if (!cmName.trim() || !cmUrl.trim() || !cmPubKey.trim()) return;
    setBusy(true);
    try {
      await onAddCustomMarket({
        name: cmName.trim(),
        url: cmUrl.trim(),
        public_key_hex: cmPubKey.trim(),
      });
      setCmName("");
      setCmPubKey("");
      setCustomOpen(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="dd-stack dd-stack--lg">
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">마켓</h1>
          <p className="dd-page-subtitle">
            Ed25519 서명과 안전 검사를 마친 플러그인을 찾아 권한에 동의하고 에이전트에 꽂아 보세요.
          </p>
        </div>
        <button type="button" className="dd-btn dd-btn--primary" onClick={() => setCustomOpen(true)}>
          <PlusIcon size={18} /> 커스텀 마켓 추가
        </button>
      </div>

      {/* Search & Filters */}
      <section className="dd-card dd-row">
        <input
          type="search"
          className="dd-input"
          style={{ flex: 1, minWidth: 220 }}
          placeholder="플러그인이나 블록 검색 (예: 달력, 환율, 메일)"
          aria-label="플러그인 검색"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />

        <select
          className="dd-select"
          style={{ width: "auto" }}
          aria-label="블록 종류 필터"
          value={kindFilter}
          onChange={(e) => setKindFilter(e.target.value as "all" | BlockKind)}
        >
          <option value="all">모든 블록 종류</option>
          {(["trigger", "tool", "knowledge", "guard", "channel"] as BlockKind[]).map((k) => (
            <option key={k} value={k}>
              {KIND_LABELS[k]}
            </option>
          ))}
        </select>

        <select
          className="dd-select"
          style={{ width: "auto" }}
          aria-label="마켓 출처 필터"
          value={marketScope}
          onChange={(e) => setMarketScope(e.target.value as "all" | "official" | "custom")}
        >
          <option value="all">전체 마켓</option>
          <option value="official">공식 마켓</option>
          <option value="custom">커스텀 마켓 ({customMarkets.length})</option>
        </select>
      </section>

      {/* Custom Marketplaces List */}
      {customMarkets.length > 0 && (
        <section className="dd-card dd-stack dd-stack--sm">
          <h2 style={{ margin: 0, fontSize: 17 }}>연결된 커스텀 마켓</h2>
          {customMarkets.map((cm) => (
            <div key={cm.id} className="dd-row dd-row--between">
              <div>
                <strong>{cm.name}</strong> <span className="dd-help">{cm.url}</span>
              </div>
              <span className="dd-mono dd-help">Ed25519:{cm.public_key_hex.slice(0, 12)}...</span>
            </div>
          ))}
        </section>
      )}

      {/* Plugin Cards */}
      <section className="dd-grid dd-grid--2" aria-label="플러그인 목록">
        {filteredPlugins.map((plugin) => (
          <article key={plugin.id} className="dd-card dd-stack">
            <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
              <div>
                <h2 className="dd-card__title" style={{ marginBottom: 2 }}>
                  {plugin.name}{" "}
                  <span className="dd-help" style={{ fontWeight: 500 }}>
                    v{plugin.version}
                  </span>
                </h2>
                <div className="dd-help">
                  {plugin.publisher} · {plugin.market_name || (plugin.is_official === false ? "커스텀 마켓" : "공식 마켓")}
                </div>
              </div>
              {plugin.installed && <StatusBadge variant="success" label="설치됨" icon="check" />}
            </div>

            <p className="dd-card__desc">{plugin.description}</p>
            {plugin.flow_summary && <div className="dd-help">흐름: {plugin.flow_summary}</div>}

            <div className="dd-row">
              <StatusBadge
                variant={plugin.verification_status === "passed" ? "success" : "warning"}
                label={plugin.verification_status === "passed" ? "안전 검사 통과" : "주의 필요"}
                icon="shield"
              />
              {plugin.signature_verified && (
                <StatusBadge variant="info" label="Ed25519 서명 검증됨" icon="check" />
              )}
            </div>

            {/* Included Blocks Metadata (R-12) */}
            <div className="dd-row" style={{ gap: 6 }}>
              {plugin.blocks.map((blk, i) => (
                <span key={i} className="dd-pill-mini">
                  {KIND_LABELS[blk.kind]}: {blk.name}
                </span>
              ))}
            </div>

            {/* Ratings & Low-count Honesty Notice */}
            <div className="dd-row dd-row--between">
              <div className="dd-row" style={{ gap: 6 }}>
                <StarIcon size={16} style={{ color: "var(--color-primary-600)" }} />
                <strong>{plugin.rating_average.toFixed(1)}</strong>
                <span className="dd-help">({plugin.rating_count}명)</span>
                {plugin.rating_count < 10 && <span className="dd-help">· 평가가 아직 적어요</span>}
              </div>

              <div className="dd-row">
                {plugin.installed && (
                  <button
                    type="button"
                    className="dd-btn dd-btn--ghost dd-btn--sm"
                    onClick={() => void onUninstallPlugin(plugin.id)}
                  >
                    제거
                  </button>
                )}
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary dd-btn--sm"
                  onClick={() => {
                    setSelectedPlugin(plugin);
                    setTargetAgentId(agents[0]?.id ?? "");
                    setConsented(false);
                  }}
                >
                  {plugin.installed ? "자세히·평가하기" : "권한 보고 설치"}
                </button>
              </div>
            </div>
          </article>
        ))}
      </section>

      {/* Plugin Detail, Granular Consent & Rating Modal (UX-F-06, F-670/671) */}
      {selectedPlugin && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="plugin-modal-title">
          <div className="dd-modal dd-modal--wide dd-stack">
            <div className="dd-row dd-row--between">
              <div>
                <h2 id="plugin-modal-title" style={{ margin: 0, fontSize: 22 }}>
                  {selectedPlugin.name} v{selectedPlugin.version}
                </h2>
                <p className="dd-help" style={{ margin: "2px 0 0" }}>
                  {selectedPlugin.publisher} · {selectedPlugin.verification_summary || "안전 검사 완료"}
                </p>
              </div>
              <button type="button" className="dd-btn dd-btn--ghost" onClick={() => setSelectedPlugin(null)}>
                닫기
              </button>
            </div>

            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <strong>필요한 권한 확인</strong>
              {selectedPlugin.permissions.map((perm, idx) => (
                <div key={idx} className="dd-row dd-row--between">
                  <div>
                    <strong>{perm.name}</strong>
                    <div className="dd-help">{perm.description}</div>
                  </div>
                  <StatusBadge
                    variant={perm.required ? "attention" : "neutral"}
                    label={perm.required ? "꼭 필요해요" : "선택 권한"}
                    icon="shield"
                  />
                </div>
              ))}
            </div>

            {!selectedPlugin.installed && (
              <div className="dd-stack dd-stack--sm">
                <div className="dd-field">
                  <label htmlFor="install-agent-select" className="dd-label">
                    어느 에이전트에 연결할까요?
                  </label>
                  <select
                    id="install-agent-select"
                    className="dd-select"
                    value={targetAgentId}
                    onChange={(e) => setTargetAgentId(e.target.value)}
                  >
                    {agents.map((ag) => (
                      <option key={ag.id} value={ag.id}>
                        {ag.name}
                      </option>
                    ))}
                  </select>
                </div>

                <label style={{ display: "flex", alignItems: "center", gap: 10, cursor: "pointer", minHeight: 44 }}>
                  <input
                    type="checkbox"
                    checked={consented}
                    onChange={(e) => setConsented(e.target.checked)}
                    style={{ width: 20, height: 20, accentColor: "var(--color-primary-600)" }}
                  />
                  <span>위 권한과 안전 검사 결과를 확인했고 설치에 동의해요. (보안 센터에서 언제든 끌 수 있어요)</span>
                </label>

                <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    className="dd-btn dd-btn--primary"
                    disabled={!consented || busy}
                    onClick={() => void handleConfirmInstall()}
                  >
                    <ShieldIcon size={16} />
                    <span>{busy ? "설치 중..." : "동의하고 설치하기"}</span>
                  </button>
                </div>
              </div>
            )}

            <hr className="dd-divider" />

            {/* Star Rating & Review (F-670 / F-671) */}
            <form onSubmit={handleSubmitRate} className="dd-stack dd-stack--sm">
              <h3 style={{ margin: 0, fontSize: 17 }}>평가와 후기 남기기</h3>
              <div className="dd-row">
                <label htmlFor="rate-score-select" className="dd-label">
                  별점
                </label>
                <select
                  id="rate-score-select"
                  className="dd-select"
                  style={{ width: "auto" }}
                  value={rateScore}
                  onChange={(e) => setRateScore(Number(e.target.value))}
                >
                  {[5, 4, 3, 2, 1].map((s) => (
                    <option key={s} value={s}>
                      ★ {s}점
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  className="dd-input"
                  style={{ flex: 1 }}
                  placeholder="써 보신 소감을 짧게 남겨 주세요"
                  value={rateReview}
                  onChange={(e) => setRateReview(e.target.value)}
                />
                <button type="submit" className="dd-btn dd-btn--secondary" disabled={busy}>
                  평가 남기기
                </button>
              </div>
              {(selectedPlugin.reviews ?? []).map((rev, i) => (
                <div key={i} className="dd-help">
                  ★ {rev.score} · <strong>{rev.author}</strong>: &quot;{rev.review}&quot;
                </div>
              ))}
            </form>
          </div>
        </div>
      )}

      {/* Add Custom Marketplace Modal */}
      {customOpen && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="custom-mkt-title">
          <div className="dd-modal dd-stack">
            <h2 id="custom-mkt-title" style={{ margin: 0, fontSize: 20 }}>
              커스텀 마켓 추가하기
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              신뢰할 수 있는 외부 마켓의 Ed25519 공개키를 등록해요. 추가할 때 본인 재확인을 거쳐요.
            </p>
            <form onSubmit={handleAddCustom} className="dd-stack">
              <div className="dd-field">
                <label htmlFor="cm-name" className="dd-label">
                  마켓 이름
                </label>
                <input
                  id="cm-name"
                  type="text"
                  className="dd-input"
                  value={cmName}
                  onChange={(e) => setCmName(e.target.value)}
                  placeholder="예: 우리 팀 내부 마켓"
                  required
                />
              </div>
              <div className="dd-field">
                <label htmlFor="cm-url" className="dd-label">
                  카탈로그 URL (HTTPS)
                </label>
                <input
                  id="cm-url"
                  type="url"
                  className="dd-input"
                  value={cmUrl}
                  onChange={(e) => setCmUrl(e.target.value)}
                  required
                />
              </div>
              <div className="dd-field">
                <label htmlFor="cm-key" className="dd-label">
                  Ed25519 공개키 (Hex)
                </label>
                <input
                  id="cm-key"
                  type="text"
                  className="dd-input dd-mono"
                  value={cmPubKey}
                  onChange={(e) => setCmPubKey(e.target.value)}
                  placeholder="64자리 16진수 공개키"
                  required
                />
              </div>
              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button type="button" className="dd-btn dd-btn--secondary" onClick={() => setCustomOpen(false)}>
                  취소
                </button>
                <button type="submit" className="dd-btn dd-btn--primary" disabled={busy}>
                  본인 확인하고 마켓 추가
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
