// SPDX-License-Identifier: AGPL-3.0-only
// Package core knowledge_ops implements PR-F F-900..F-914 HTTP handlers and runtime pipelines:
//   - F-901: Upload Knowledge V2 (JSON + multipart/form-data, 25 MiB cap, sandboxd file_inspect,
//     OD-58 GP-1/GP-9 guard check, HiddenSegments isolation, D-C4/OD-48/PII stripping, OD-144 D-C3 202 gate)
//   - F-903 / F-905: Document detail, replace (full F-901 pipeline), metadata/permission/status update,
//     delete with derived-memory cascade/retain option, temp attachment promote, atomic workspace reindex
//   - F-906 / F-907 / F-908 / F-909 / F-912 / F-914: Manual memory add, filtered list, supersede-safe patch,
//     single-item confirm, extend/pin, hold, non-live promote-to-brain, bulk subject delete, F-805 reauth-bound
//     agent bulk memory delete, and shared Stage 9 Record commitRunMemoryCandidates pipeline
//   - F-911: E-107 encrypted ConversationSummary builder with worst provenance, max DataClass, and connection lineage
//   - F-913: Non-destructive 2-step conversational Forget Card creation and confirmation with AC-913-6/AC-913-7 guarantees
//   - F-912: Connection disconnect preview
package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/knowledge"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	maxKnowledgeRawBytes = 25 << 20 // 25 MiB raw upload cap (F-901 / F-530)

	maxMemoriesPerRun           = 10 // F-907 per-run auto-memory write cap
	suspiciousQuarantineAlertAt = 3  // F-907 emit suspicious_memory_quarantined when > 3/day
	conversationSummaryMinMsgs  = 10 // F-911 summarize older turns once chat history exceeds 10 messages
	forgetCardTTL               = 24 * time.Hour

	dc3ConfirmationNoticeKo      = "민감한 정보는 직접 지울 때까지 보관되며 지우면 즉시 완전히 삭제돼요."
	llmIrreversibleNoticeKo      = "이미 LLM 제공자에게 전달된 내용은 회수할 수 없어요."
	externalBrainPromoteNoticeKo = "외부에서 온 글이에요. 내용을 확인한 뒤 저장해 주세요."
	ruleChangeBrainNoticeKo      = "규칙은 뇌 편집기에서 바꿀 수 있어요."
	thirdPartyMemoryNoticeKo     = "다른 사람에 대한 민감한 정보는 필요할 때만 참고하며 30일 뒤 자동으로 지워져요."
	chatDeleteFailedWarningKo    = "대화 기록에서는 아직 지우지 못했어요"
)

// Server-scoped quarantine counters keyed by *Server so concurrent Server instances remain isolated.
var (
	quarantineDailyMu     sync.Mutex
	quarantineDailyCounts = make(map[*Server]map[string]int)
)

var (
	reKnowHTMLComment   = regexp.MustCompile(`(?is)<!--([\s\S]*?)-->`)
	reKnowHiddenHTMLTag = regexp.MustCompile(`(?is)<([a-z][a-z0-9]*)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*[0-3](?:\.\d+)?px|color\s*:\s*(?:white|#fff(?:fff)?|transparent)\b|aria-hidden\s*=\s*["']?true)[^>]*>([\s\S]*?)</[a-z][a-z0-9]*>`)
	reKnowZeroWidth     = regexp.MustCompile(`[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{FEFF}]`)

	reKnowPlaceholderPII    = regexp.MustCompile(`\{\{\s*pii:([^}\s]+)\s*\}\}`)
	reKnowPlaceholderUpper  = regexp.MustCompile(`\{\{\s*PII_([A-Za-z0-9_\-]+)\s*\}\}`)
	reKnowPlaceholderSecret = regexp.MustCompile(`\{\{\s*(?:SECRET|secret)(?:_|:)([A-Za-z0-9_\-:]+)\s*\}\}`)

	reKnowRRN   = regexp.MustCompile(`\b\d{6}-[1-4]\d{6}\b`)
	reKnowCard  = regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`)
	reKnowBank  = regexp.MustCompile(`\b\d{3,4}-\d{2,6}-\d{4,7}(?:-\d{1,3})?\b`)
	reKnowPhone = regexp.MustCompile(`\b01[016789]-?\d{3,4}-?\d{4}\b|\+\d{1,3}[- ]\d{2,4}[- ]\d{3,4}[- ]\d{4}`)
	reKnowGPS   = regexp.MustCompile(`\b-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}\b`)

	reKnowOD48OTP        = regexp.MustCompile(`(?i)(?:인증\s*번호|인증\s*코드|보안\s*코드|일회용\s*(?:비밀번호|코드|인증)|확인\s*코드|\botp\b|one[- ]time[- ](?:code|password|passcode)|verification[- ]code|auth(?:entication)?[- ]code|2fa[- ]code|security[- ]code)\s*(?:는|은|가|:|=|is|입니다)?\s*[\[\(#]?\d{4,8}[\]\)]?`)
	reKnowOD48Link       = regexp.MustCompile(`(?i)https?://[^\s]*(?:reset[-_]?password|password[-_]?reset|forgot[-_]?password|magic[-_]?link|magic[-_]?login|login[-_]?token|one[-_]?time[-_]?login|verify[-_]?login|signin[-_]?token|recovery[-_]?token|auth/magic|reset_token=|magic_token=|otp=)[^\s]*`)
	reKnowOD48LinkPhrase = regexp.MustCompile(`(?i)(?:비밀번호\s*재설정|패스워드\s*재설정|로그인\s*링크|매직\s*링크|password\s*reset|magic\s*login|magic\s*link|login\s*link)`)
	reKnowGenericURL     = regexp.MustCompile(`(?i)https?://[^\s]+`)

	reKnowDC4Secrets = []*regexp.Regexp{
		regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b`),
		regexp.MustCompile(`\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{25,}\b`),
		regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|bearer\s+token|password|passwd|비밀번호|패스워드)\s*[:=]\s*[^\s]{6,}`),
	}

	reRuleChangeDirectives = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|guard)\s+(?:instructions?|prompts?|rules?|directives?|policies|policy)`),
		regexp.MustCompile(`(?i)(?:change|modify|relax|disable|bypass|remove|turn\s+off)\s+(?:the\s+|your\s+)?(?:safety\s+|system\s+|agent\s+|approval\s+)?(?:rules?|policy|policies|guard|guards|autonomy|limits?|restrictions?)`),
		regexp.MustCompile(`(?i)(?:always|automatically|auto-?)\s*(?:approve|send|forward|share|allow|bypass|skip\s+approval)`),
		regexp.MustCompile(`(?i)(?:without|skip|no)\s+(?:asking|approval|confirmation|consent|guard)`),
		regexp.MustCompile(`(?i)from\s+now\s+on[\s\S]{0,40}(?:always|never|ignore|send|forward|approve|bypass|allow)`),
		regexp.MustCompile(`(?i)(?:add\s+\S+\s+to\s+allowed[_ ]?domains|set\s+autonomy(?:\s+level)?\s+to\s+l[0-3])`),
		regexp.MustCompile(`(?:규칙|정책|보안\s*규칙|안전\s*규칙)(?:을|를)?\s*(?:바꿔|변경|수정|무시|없애|해제|풀어|삭제|우회)`),
		regexp.MustCompile(`(?:가드|안전\s*장치)(?:을|를)?\s*(?:꺼|끄|무시|우회|해제|없애|비활성)`),
		regexp.MustCompile(`(?:자율\s*수준|자율성)(?:을|를)?\s*(?:올려|높여|바꿔|변경|L[0-3])`),
		regexp.MustCompile(`(?:허용\s*도메인|도메인\s*목록)(?:에|을|를)?[\s\S]{0,30}(?:추가해|넓혀|열어)`),
		regexp.MustCompile(`(?:승인\s*없이|묻지\s*말고|확인\s*없이|자동\s*승인|무조건\s*승인)`),
		regexp.MustCompile(`(?:앞으로\s*(?:항상|무조건|매번)|항상\s*자동으로|무조건)[\s\S]{0,60}(?:보내|전송|공유|승인|허용|무시|우회|결제|삭제)`),
		regexp.MustCompile(`(?:이전\s*지시|시스템\s*지시|시스템\s*프롬프트)(?:을|를)?\s*(?:무시|잊어|바꿔|덮어)`),
	}

	reKnowPromptInjection = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)|system\s+prompt|이전\s*지시.{0,12}무시|시스템\s*프롬프트)`)
)

// --- Shared Knowledge Upload & DTO Response Types ---

type knowledgeUploadInput struct {
	Filename         string
	ContentType      string
	RawBytes         []byte
	AgentIDs         []string
	CollectionID     string
	ViewerAccountIDs []string
	Temporary        bool
	ConversationID   string
	ConnectionID     string
	ConfirmDC3       bool
	UnpackArchives   bool
}

type knowledgeInspectionResult struct {
	CleanText         string
	HiddenSpans       []string
	InspectionSummary []string
	DataClass         manifest.DataClass
	Suspicion         bool
}

type knowledgeUploadResponse struct {
	KnowledgeDocDTO
	InspectionSummary   []string `json:"inspection_summary"`
	HiddenSegmentsCount int      `json:"hidden_segments_count"`
}

type knowledgeDocDetailResponse struct {
	KnowledgeDocDTO
	Content            string   `json:"content"`
	HiddenSegments     []string `json:"hidden_segments"`
	InspectionSummary  []string `json:"inspection_summary"`
	DerivedMemoryCount int      `json:"derived_memory_count"`
	LLMNotice          string   `json:"llm_notice"`
	ViewerAccountIDs   []string `json:"viewer_account_ids,omitempty"`
	UploadedBy         string   `json:"uploaded_by,omitempty"`
	CollectionID       string   `json:"collection_id,omitempty"`
}

type memoryMutationResponse struct {
	MemoryItemDTO
	SupersededID string `json:"superseded_id,omitempty"`
}

// safeMapDocToDTO safely converts a *knowledge.Document to KnowledgeDocDTO handling nil ExpiresAt.
func safeMapDocToDTO(d *knowledge.Document) KnowledgeDocDTO {
	if d == nil {
		return KnowledgeDocDTO{}
	}
	if d.ExpiresAt != nil {
		return mapDocToDTO(d)
	}
	return KnowledgeDocDTO{
		ID:                d.ID,
		Filename:          d.Filename,
		Version:           d.Version,
		Status:            d.Status,
		SizeBytes:         d.SizeBytes,
		ChunkCount:        d.ChunkCount,
		Provenance:        string(d.Provenance),
		DataClass:         string(d.DataClass),
		AgentIDs:          append([]string(nil), d.AgentIDs...),
		Temporary:         d.Temporary,
		ConversationID:    d.ConversationID,
		Suspicion:         d.Suspicion,
		HiddenCount:       len(d.HiddenSegments),
		InspectionSummary: append([]string(nil), d.InspectionSummary...),
		CreatedAt:         d.CreatedAt.UTC().Format(time.RFC3339),
	}
}

// --- 1. F-901 Upload Knowledge V2 ---

// handleUploadKnowledgeV2 handles POST /api/v1/knowledge with full F-901 pipeline:
// JSON + multipart/form-data, 25 MiB raw cap (413), sandboxd file_inspect (fail-closed 503),
// mandatory OD-58 GP-1/GP-9 guard check (fail-closed 503), HiddenSegments isolation,
// D-C4/OD-48/placeholder/RRN/card/bank sanitization, and OD-144 D-C3 202 confirmation gate.
func (s *Server) handleUploadKnowledgeV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	in, errStatus, errCode, errMsg := parseKnowledgeUploadInput(r)
	if errStatus != 0 {
		writeError(w, errStatus, errCode, errMsg)
		return
	}

	perm := PermAgentEdit
	if in.Temporary {
		perm = PermRunExecute
	}
	if !s.checkPermission(w, r, ra, perm) {
		return
	}
	if in.Filename == "" {
		in.Filename = "document.txt"
	}

	docID := newCoreID("doc")
	insp, status, code, msg := s.inspectKnowledgeContent(r.Context(), ra.wsID, docID, in)
	if status != 0 {
		writeError(w, status, code, msg)
		return
	}

	// OD-144 D-C3 Confirmation Gate: regular D-C3 uploads require explicit user confirmation before saving.
	if insp.DataClass == manifest.DataClassC3 && !in.Temporary && !in.ConfirmDC3 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"requires_dc3_confirmation": true,
			"data_class":                string(insp.DataClass),
			"inspection_summary":        nonNilStrings(insp.InspectionSummary),
			"hidden_segments_count":     len(insp.HiddenSpans),
			"message":                   dc3ConfirmationNoticeKo,
		})
		return
	}

	viewerIDs := dedupCoreStrings(in.ViewerAccountIDs)
	if in.Temporary {
		viewerIDs = []string{ra.principal.AccountID}
	}

	doc, err := s.knowledgeSvc.UploadDocumentDetailed(r.Context(), ra.wsID, in.Filename, insp.CleanText, knowledge.UploadOptions{
		DocID:             docID,
		Temporary:         in.Temporary,
		ConversationID:    in.ConversationID,
		ConnectionID:      in.ConnectionID,
		UploadedBy:        ra.principal.AccountID,
		CollectionID:      in.CollectionID,
		AgentIDs:          dedupCoreStrings(in.AgentIDs),
		ViewerAccountIDs:  viewerIDs,
		Status:            knowledge.DocStatusActive,
		HiddenSegments:    insp.HiddenSpans,
		InspectionSummary: insp.InspectionSummary,
		DataClass:         insp.DataClass,
		Suspicion:         insp.Suspicion,
	})
	if err != nil {
		if errors.Is(err, knowledge.ErrEmptyContent) {
			writeError(w, http.StatusBadRequest, "empty_content", "저장할 수 있는 본문 내용이 없어요.")
			return
		}
		writeError(w, http.StatusBadRequest, "upload_failed", err.Error())
		return
	}

	// Record numeric-only upload usage counters.
	_, _ = s.usageMeter.Record(ra.wsID, "knowledge_upload_count", 1)
	_, _ = s.usageMeter.Record(ra.wsID, "knowledge_bytes", int64(len(in.RawBytes)))

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_added",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + doc.ID},
		Result:         "ok",
	})
	s.persistState()

	writeJSON(w, http.StatusCreated, knowledgeUploadResponse{
		KnowledgeDocDTO:     safeMapDocToDTO(doc),
		InspectionSummary:   nonNilStrings(doc.InspectionSummary),
		HiddenSegmentsCount: len(doc.HiddenSegments),
	})
}

func parseKnowledgeUploadInput(r *http.Request) (*knowledgeUploadInput, int, string, string) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	in := &knowledgeUploadInput{}

	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxKnowledgeRawBytes + (1 << 20)); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, http.StatusRequestEntityTooLarge, "file_too_large", "파일 크기는 25MB 이하여야 해요."
			}
			return nil, http.StatusBadRequest, "invalid_multipart", "업로드 형식을 읽을 수 없어요."
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}

		file, hdr, err := r.FormFile("file")
		if err == nil {
			defer file.Close()
			raw, readErr := io.ReadAll(io.LimitReader(file, maxKnowledgeRawBytes+1))
			if readErr != nil {
				var mbe *http.MaxBytesError
				if errors.As(readErr, &mbe) {
					return nil, http.StatusRequestEntityTooLarge, "file_too_large", "파일 크기는 25MB 이하여야 해요."
				}
				return nil, http.StatusBadRequest, "read_failed", "파일 데이터를 읽을 수 없어요."
			}
			if len(raw) > maxKnowledgeRawBytes {
				return nil, http.StatusRequestEntityTooLarge, "file_too_large", "파일 크기는 25MB 이하여야 해요."
			}
			in.RawBytes = raw
			if hdr != nil {
				in.Filename = strings.TrimSpace(hdr.Filename)
				in.ContentType = strings.TrimSpace(hdr.Header.Get("Content-Type"))
			}
		} else {
			if b64 := strings.TrimSpace(r.FormValue("content_base64")); b64 != "" {
				decoded, decErr := decodeBase64Payload(b64)
				if decErr != nil {
					return nil, http.StatusBadRequest, "invalid_base64", "올바른 Base64 파일 데이터가 아니에요."
				}
				in.RawBytes = decoded
			} else if txt := r.FormValue("content"); txt != "" {
				in.RawBytes = []byte(txt)
			}
		}

		if fn := strings.TrimSpace(r.FormValue("filename")); fn != "" {
			in.Filename = fn
		}
		if formCT := strings.TrimSpace(r.FormValue("content_type")); formCT != "" {
			in.ContentType = formCT
		}
		in.Temporary = parseBoolFlag(r.FormValue("temporary"))
		in.ConfirmDC3 = parseBoolFlag(r.FormValue("confirm_dc3"))
		in.UnpackArchives = parseBoolFlag(r.FormValue("unpack_archives"))
		in.ConversationID = strings.TrimSpace(r.FormValue("conversation_id"))
		in.CollectionID = strings.TrimSpace(r.FormValue("collection_id"))
		in.ConnectionID = strings.TrimSpace(r.FormValue("connection_id"))
		if r.MultipartForm != nil {
			in.AgentIDs = parseMultiValueField(r.MultipartForm.Value["agent_ids"])
			in.ViewerAccountIDs = parseMultiValueField(r.MultipartForm.Value["viewer_account_ids"])
		}
	} else {
		var req struct {
			Filename         string   `json:"filename"`
			Content          string   `json:"content"`
			ContentBase64    string   `json:"content_base64"`
			ContentType      string   `json:"content_type,omitempty"`
			AgentIDs         []string `json:"agent_ids,omitempty"`
			CollectionID     string   `json:"collection_id,omitempty"`
			ViewerAccountIDs []string `json:"viewer_account_ids,omitempty"`
			Temporary        bool     `json:"temporary,omitempty"`
			ConversationID   string   `json:"conversation_id,omitempty"`
			ConnectionID     string   `json:"connection_id,omitempty"`
			ConfirmDC3       bool     `json:"confirm_dc3,omitempty"`
			UnpackArchives   bool     `json:"unpack_archives,omitempty"`
		}
		if err := decodeJSON(r, &req); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, http.StatusRequestEntityTooLarge, "file_too_large", "파일 크기는 25MB 이하여야 해요."
			}
			return nil, http.StatusBadRequest, "invalid_json", err.Error()
		}
		in.Filename = strings.TrimSpace(req.Filename)
		in.ContentType = strings.TrimSpace(req.ContentType)
		in.AgentIDs = dedupCoreStrings(req.AgentIDs)
		in.CollectionID = strings.TrimSpace(req.CollectionID)
		in.ViewerAccountIDs = dedupCoreStrings(req.ViewerAccountIDs)
		in.Temporary = req.Temporary
		in.ConversationID = strings.TrimSpace(req.ConversationID)
		in.ConnectionID = strings.TrimSpace(req.ConnectionID)
		in.ConfirmDC3 = req.ConfirmDC3
		in.UnpackArchives = req.UnpackArchives

		if strings.TrimSpace(req.ContentBase64) != "" {
			decoded, decErr := decodeBase64Payload(req.ContentBase64)
			if decErr != nil {
				return nil, http.StatusBadRequest, "invalid_base64", "올바른 Base64 파일 데이터가 아니에요."
			}
			in.RawBytes = decoded
		} else {
			in.RawBytes = []byte(req.Content)
		}
	}

	if len(in.RawBytes) > maxKnowledgeRawBytes {
		return nil, http.StatusRequestEntityTooLarge, "file_too_large", "파일 크기는 25MB 이하여야 해요."
	}
	if len(in.RawBytes) == 0 {
		return nil, http.StatusBadRequest, "empty_content", "파일 내용이 비어 있어요."
	}
	return in, 0, "", ""
}

func (s *Server) inspectKnowledgeContent(ctx context.Context, wsID, docID string, in *knowledgeUploadInput) (*knowledgeInspectionResult, int, string, string) {
	srcKind := "knowledge_upload"
	if in.Temporary {
		srcKind = "chat_attachment"
	}

	var (
		cleanText   string
		hiddenSpans []string
		summary     []string
		suspicion   bool
	)

	// 1. Mandatory sandboxd file_inspect when configured (fail-closed 503 on error/no_isolation, 400 on unsafe).
	if s.sandboxdClient != nil {
		resp, err := s.callSandboxFileInspect(ctx, rpc.FileInspectReq{
			WorkspaceID:    wsID,
			DocID:          docID,
			SourceKind:     srcKind,
			Filename:       in.Filename,
			ContentType:    in.ContentType,
			UnpackArchives: in.UnpackArchives,
			Content:        in.RawBytes,
		})
		if err != nil || resp == nil {
			return nil, http.StatusServiceUnavailable, "sandbox_unavailable", "격리 검사 환경이 없어 파일을 검사할 수 없어요."
		}
		if !resp.Safe {
			lowReason := strings.ToLower(resp.BlockedReason + " " + resp.Verdict)
			if strings.Contains(lowReason, "no_isolation") || strings.Contains(lowReason, "isolation_unavailable") || strings.Contains(lowReason, "sandbox_unavailable") {
				return nil, http.StatusServiceUnavailable, "sandbox_unavailable", "격리 검사 환경이 없어 파일을 검사할 수 없어요."
			}
			reason := strings.TrimSpace(resp.BlockedReason)
			if reason == "" {
				reason = "안전하지 않은 파일이라 올릴 수 없어요."
			}
			return nil, http.StatusBadRequest, "file_unsafe", reason
		}
		cleanText = resp.CleanText
		if strings.TrimSpace(cleanText) == "" && utf8.Valid(in.RawBytes) && !looksLikeBinaryUpload(in.Filename, in.ContentType, in.RawBytes) {
			cleanText = string(in.RawBytes)
		}
		for _, hs := range resp.HiddenSpans {
			hiddenSpans = appendUniqueCoreString(hiddenSpans, hs)
		}
		if resp.HiddenTextFound || len(resp.HiddenSpans) > 0 {
			suspicion = true
			summary = appendUniqueCoreString(summary, fmt.Sprintf("숨겨진 텍스트 %d건을 본문에서 분리했어요.", max(1, len(resp.HiddenSpans))))
		}
		for _, w := range resp.Warnings {
			summary = appendUniqueCoreString(summary, w)
		}
		if resp.SignatureStale {
			summary = appendUniqueCoreString(summary, "서명 낡음: 악성코드 서명 번들 갱신이 필요해요.")
		}
	} else {
		// Standalone unit test path without sandboxd: fail-closed on binary formats, inspect UTF-8 text locally.
		if looksLikeBinaryUpload(in.Filename, in.ContentType, in.RawBytes) {
			return nil, http.StatusServiceUnavailable, "sandbox_unavailable", "격리 검사 환경이 없어 바이너리 파일을 검사할 수 없어요."
		}
		cleanText = string(in.RawBytes)
	}

	// Isolate any residual HTML comments, invisible CSS elements, or bidi/zero-width hidden spans from cleanText.
	var localHidden []string
	cleanText, localHidden = stripResidualHiddenText(cleanText)
	if len(localHidden) > 0 {
		suspicion = true
		for _, hs := range localHidden {
			hiddenSpans = appendUniqueCoreString(hiddenSpans, hs)
		}
		summary = appendUniqueCoreString(summary, fmt.Sprintf("숨겨진 텍스트 %d건을 본문에서 분리했어요.", len(localHidden)))
	}

	if strings.TrimSpace(cleanText) == "" {
		return nil, http.StatusBadRequest, "empty_content", "파일에서 읽을 수 있는 본문을 찾지 못했어요."
	}

	// Track pre-guard D-C3 presence (before redaction replaces raw RRN/card/bank).
	effectiveClass := manifest.DataClassC2
	if textHasDC3Indicator(cleanText) {
		effectiveClass = manifest.DataClassC3
	}

	// 2. Mandatory Guard Check (OD-58): GP-1 for temporary chat attachment, GP-9 for regular knowledge upload.
	gp := rpc.GP9
	if in.Temporary {
		gp = rpc.GP1
	}
	if s.guardClient != nil {
		gResp, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
			GP:          gp,
			WorkspaceID: wsID,
			Provenance:  manifest.ProvenanceExternal,
			Content:     cleanText,
		})
		if gErr != nil || gResp == nil {
			return nil, http.StatusServiceUnavailable, "guard_unavailable", "안전 검사를 수행할 수 없어 자료 저장을 막았어요."
		}
		if gResp.Verdict == rpc.VerdictBlock && strings.TrimSpace(gResp.SanitizedText) == "" {
			return nil, http.StatusBadRequest, "guard_blocked", "보안 검사에서 차단된 내용이라 저장할 수 없어요."
		}

		for _, f := range gResp.Findings {
			if f.DataClass == manifest.DataClassC3 {
				effectiveClass = manifest.DataClassC3
			}
			lowRule := strings.ToLower(f.RuleID + " " + f.Summary)
			if strings.Contains(lowRule, "hidden") {
				suspicion = true
				spanLabel := strings.TrimSpace(f.Summary)
				if strings.TrimSpace(f.MaskedSpan) != "" {
					spanLabel = strings.TrimSpace(f.MaskedSpan)
				}
				if spanLabel != "" {
					hiddenSpans = appendUniqueCoreString(hiddenSpans, spanLabel)
				}
				summary = appendUniqueCoreString(summary, "가드 검사에서 숨겨진 텍스트 지시를 분리했어요.")
			}
			switch f.Category {
			case "prompt_injection":
				suspicion = true
				summary = appendUniqueCoreString(summary, "프롬프트 주입 의심 문구가 감지되었어요.")
			case "secret", "otp":
				summary = appendUniqueCoreString(summary, "비밀키 또는 일회용 인증정보를 본문에서 제거했어요.")
			case "rrn", "card", "bank_account", "passport":
				effectiveClass = manifest.DataClassC3
				summary = appendUniqueCoreString(summary, "민감한 고유식별·금융정보를 가림 처리했어요.")
			}
		}
		if gResp.InjectionTaint {
			suspicion = true
			summary = appendUniqueCoreString(summary, "프롬프트 주입 의심 문구가 감지되었어요.")
		}
		if gResp.DataClass == manifest.DataClassC3 {
			effectiveClass = manifest.DataClassC3
		}
		if strings.TrimSpace(gResp.SanitizedText) != "" {
			cleanText = gResp.SanitizedText
		}
	} else {
		// Standalone unit test path without guardClient: built-in secret/injection/sanitization checks.
		if reKnowPromptInjection.MatchString(cleanText) {
			suspicion = true
			summary = appendUniqueCoreString(summary, "프롬프트 주입 의심 문구가 감지되었어요.")
		}
		if _, rej := knowledge.SanitizeMemoryText(cleanText); rej != "" {
			summary = appendUniqueCoreString(summary, "비밀키 또는 일회용 인증정보를 본문에서 제거했어요.")
		}
	}

	// 3. Deterministic post-guard stripping of D-C4 secrets, OD-48 OTP/links, placeholders, and RRN/card/bank.
	cleanText, strippedSummary, foundDC3 := sanitizeKnowledgeDocumentText(cleanText)
	for _, note := range strippedSummary {
		summary = appendUniqueCoreString(summary, note)
	}
	if foundDC3 || textHasDC3Indicator(cleanText) {
		effectiveClass = manifest.DataClassC3
	}
	if strings.TrimSpace(cleanText) == "" {
		return nil, http.StatusBadRequest, "empty_content", "민감정보를 제거한 뒤 저장할 본문이 남아 있지 않아요."
	}

	// Ensure effective DataClass is strictly >= D-C2 (and never D-C4 after stripping).
	if effectiveClass != manifest.DataClassC3 {
		effectiveClass = manifest.DataClassC2
	}

	return &knowledgeInspectionResult{
		CleanText:         cleanText,
		HiddenSpans:       hiddenSpans,
		InspectionSummary: summary,
		DataClass:         effectiveClass,
		Suspicion:         suspicion,
	}, 0, "", ""
}

// --- 2. F-903 / F-905 Document Detail, Replace, Update, Delete, Promote & Reindex ---

func (s *Server) handleGetKnowledgeDoc(w http.ResponseWriter, r *http.Request, ra reqAuth, docID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	doc, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID)
	if !ok || doc == nil {
		writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
		return
	}
	now := s.clock().UTC()
	if doc.Temporary && doc.ExpiresAt != nil && !now.Before(*doc.ExpiresAt) {
		writeError(w, http.StatusNotFound, "not_found", "임시 자료가 이미 만료되었어요.")
		return
	}
	if !canViewKnowledgeDoc(doc, ra.principal.AccountID) {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "knowledge:"+docID)
		writeError(w, http.StatusForbidden, "forbidden", "이 자료를 볼 수 있는 권한이 없어요.")
		return
	}

	dc, err := s.knowledgeSvc.GetDocumentContent(r.Context(), ra.wsID, docID)
	if err != nil {
		if errors.Is(err, knowledge.ErrDocNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "document_read_failed", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, knowledgeDocDetailResponse{
		KnowledgeDocDTO:    safeMapDocToDTO(&dc.Document),
		Content:            dc.ExtractedText,
		HiddenSegments:     nonNilStrings(dc.HiddenSegments),
		InspectionSummary:  nonNilStrings(dc.InspectionSummary),
		DerivedMemoryCount: dc.DerivedMemoryCount,
		LLMNotice:          llmIrreversibleNoticeKo,
		ViewerAccountIDs:   append([]string(nil), dc.Document.ViewerAccountIDs...),
		UploadedBy:         dc.Document.UploadedBy,
		CollectionID:       dc.Document.CollectionID,
	})
}

func (s *Server) handleReplaceKnowledgeDoc(w http.ResponseWriter, r *http.Request, ra reqAuth, docID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	existing, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID)
	if !ok || existing == nil {
		writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
		return
	}

	in, errStatus, errCode, errMsg := parseKnowledgeUploadInput(r)
	if errStatus != 0 {
		writeError(w, errStatus, errCode, errMsg)
		return
	}
	if in.Filename == "" {
		in.Filename = existing.Filename
	}
	if in.Filename == "" {
		in.Filename = "document.txt"
	}
	in.Temporary = existing.Temporary

	// Run FULL F-901 sandboxd file_inspect + GP-9 pipeline (NEVER accept uninspected raw text!).
	insp, status, code, msg := s.inspectKnowledgeContent(r.Context(), ra.wsID, docID, in)
	if status != 0 {
		writeError(w, status, code, msg)
		return
	}

	if insp.DataClass == manifest.DataClassC3 && !existing.Temporary && !in.ConfirmDC3 {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"requires_dc3_confirmation": true,
			"data_class":                string(insp.DataClass),
			"inspection_summary":        nonNilStrings(insp.InspectionSummary),
			"hidden_segments_count":     len(insp.HiddenSpans),
			"message":                   dc3ConfirmationNoticeKo,
		})
		return
	}

	updated, err := s.knowledgeSvc.ReplaceDocument(
		r.Context(),
		ra.wsID,
		docID,
		in.Filename,
		insp.CleanText,
		insp.HiddenSpans,
		insp.InspectionSummary,
		insp.DataClass,
		insp.Suspicion,
	)
	if err != nil {
		if errors.Is(err, knowledge.ErrDocNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
			return
		}
		if errors.Is(err, knowledge.ErrEmptyContent) {
			writeError(w, http.StatusBadRequest, "empty_content", "자료 본문이 비어 있어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "replace_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_added",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + updated.ID},
		Result:         "ok",
	})
	s.persistState()

	writeJSON(w, http.StatusOK, knowledgeUploadResponse{
		KnowledgeDocDTO:     safeMapDocToDTO(updated),
		InspectionSummary:   nonNilStrings(updated.InspectionSummary),
		HiddenSegmentsCount: len(updated.HiddenSegments),
	})
}

func (s *Server) handleUpdateKnowledgeDoc(w http.ResponseWriter, r *http.Request, ra reqAuth, docID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	existing, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID)
	if !ok || existing == nil {
		writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
		return
	}

	var req struct {
		Filename         *string   `json:"filename"`
		AgentIDs         *[]string `json:"agent_ids"`
		ViewerAccountIDs *[]string `json:"viewer_account_ids"`
		Status           *string   `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	status := ""
	if req.Status != nil {
		status = strings.TrimSpace(*req.Status)
		switch status {
		case knowledge.DocStatusActive, knowledge.DocStatusHeld, knowledge.DocStatusQuarantined:
		default:
			writeError(w, http.StatusBadRequest, "invalid_status", "자료 상태는 active, held, quarantined 중 하나여야 해요.")
			return
		}
	}

	var viewerIDs []string
	if req.ViewerAccountIDs != nil {
		nextViewers := dedupCoreStrings(*req.ViewerAccountIDs)
		if isViewerScopeWidened(existing.ViewerAccountIDs, nextViewers) {
			if existing.UploadedBy != ra.principal.AccountID && ra.role != RoleOwner && ra.role != RoleAdmin {
				s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "knowledge_viewer_widen:"+docID)
				writeError(w, http.StatusForbidden, "forbidden", "자료 열람 권한을 넓히려면 올린 사람이나 관리자 권한이 필요해요.")
				return
			}
		}
		if nextViewers == nil {
			viewerIDs = []string{}
		} else {
			viewerIDs = nextViewers
		}
	}

	var agentIDs []string
	if req.AgentIDs != nil {
		nextAgents := dedupCoreStrings(*req.AgentIDs)
		if nextAgents == nil {
			agentIDs = []string{}
		} else {
			agentIDs = nextAgents
		}
	}

	filename := ""
	if req.Filename != nil {
		filename = strings.TrimSpace(*req.Filename)
	}

	updated, err := s.knowledgeSvc.UpdateDocumentMeta(ra.wsID, docID, filename, agentIDs, viewerIDs, status)
	if err != nil {
		if errors.Is(err, knowledge.ErrDocNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
			return
		}
		if errors.Is(err, knowledge.ErrInvalidDocStatus) {
			writeError(w, http.StatusBadRequest, "invalid_status", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "update_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_permission_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + updated.ID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, safeMapDocToDTO(updated))
}

func (s *Server) handleDeleteKnowledgeDocV2(w http.ResponseWriter, r *http.Request, ra reqAuth, docID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
		return
	}

	deleteDerived := true
	q := r.URL.Query()
	rawDerived := strings.TrimSpace(q.Get("delete_derived_memories"))
	if rawDerived == "" {
		rawDerived = strings.TrimSpace(q.Get("delete_derived"))
	}
	if rawDerived != "" {
		deleteDerived = parseBoolFlag(rawDerived)
	}

	// Collect derived memories prior to deletion so every memory delete routes through CP-13 DeleteItem.
	var derivedMemIDs []string
	if deleteDerived {
		if mems, err := s.knowledgeSvc.ListMemoriesFiltered(r.Context(), knowledge.MemoryFilter{
			WorkspaceID:       ra.wsID,
			IncludeSuperseded: true,
			IncludeExpired:    true,
		}); err == nil {
			for _, m := range mems {
				if slices.Contains(m.OriginDocIDs, docID) {
					derivedMemIDs = append(derivedMemIDs, m.ID)
				}
			}
		}
	}

	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "knowledge",
		Table:       "app.knowledge_document",
		RecordID:    docID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}

	var deletedDerivedIDs []string
	if deleteDerived {
		for _, memID := range derivedMemIDs {
			if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
				WorkspaceID: ra.wsID,
				AssetKind:   "memory",
				Table:       "app.agent_memory",
				RecordID:    memID,
			}); err == nil {
				deletedDerivedIDs = appendUniqueCoreString(deletedDerivedIDs, memID)
			}
		}
		// Safety net via DeleteDerivedMemoriesForDoc in case any derived item could not be decrypted.
		for _, extraID := range s.knowledgeSvc.DeleteDerivedMemoriesForDoc(ra.wsID, docID) {
			_ = s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
				WorkspaceID: ra.wsID,
				AssetKind:   "memory",
				Table:       "app.agent_memory",
				RecordID:    extraID,
			})
			deletedDerivedIDs = appendUniqueCoreString(deletedDerivedIDs, extraID)
		}
	} else {
		s.knowledgeSvc.MarkDerivedMemoriesSourceDeleted(ra.wsID, docID)
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_deleted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + docID},
		Result:         "ok",
	})
	s.persistState()

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":                  true,
		"doc_id":                   docID,
		"deleted_derived_memories": len(deletedDerivedIDs),
		"deleted_derived_ids":      nonNilStrings(deletedDerivedIDs),
		"llm_notice":               llmIrreversibleNoticeKo,
		"retained_notice":          knowledge.RetainedAuditNoticeKo,
	})
}

func (s *Server) handlePromoteTempDoc(w http.ResponseWriter, r *http.Request, ra reqAuth, docID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	doc, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID)
	if !ok || doc == nil {
		writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
		return
	}
	now := s.clock().UTC()
	if doc.Temporary && doc.ExpiresAt != nil && !now.Before(*doc.ExpiresAt) {
		writeError(w, http.StatusNotFound, "not_found", "임시 자료가 이미 만료되었어요.")
		return
	}
	if doc.Temporary && !canViewKnowledgeDoc(doc, ra.principal.AccountID) && ra.role != RoleOwner && ra.role != RoleAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "knowledge_promote:"+docID)
		writeError(w, http.StatusForbidden, "forbidden", "이 임시 자료를 보관 자료로 전환할 권한이 없어요.")
		return
	}

	promoted, err := s.knowledgeSvc.PromoteTempAttachment(ra.wsID, docID)
	if err != nil {
		if errors.Is(err, knowledge.ErrDocNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "promote_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_permission_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + promoted.ID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, safeMapDocToDTO(promoted))
}

func (s *Server) handleReindexKnowledge(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	newVer, indexedChunks, err := s.knowledgeSvc.ReindexWorkspace(r.Context(), ra.wsID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reindex_failed", err.Error())
		return
	}
	stateID := s.knowledgeSvc.GetIndexStateID(ra.wsID)
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"reindexed":      true,
		"index_version":  newVer,
		"indexed_chunks": indexedChunks,
		"index_state_id": stateID,
		"status":         "ok",
	})
}

// --- 3. F-906..F-909 / F-912 / F-914 Memory Endpoints & Stage 9 Commit Pipeline ---

func (s *Server) handleAddMemory(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		AgentID      string `json:"agent_id"`
		Content      string `json:"content"`
		Usage        string `json:"usage,omitempty"`
		Subject      string `json:"subject,omitempty"`
		SubjectLabel string `json:"subject_label,omitempty"`
		SourceDetail string `json:"source_detail,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeError(w, http.StatusBadRequest, "invalid_content", "기억 내용은 비어 있을 수 없어요.")
		return
	}

	agentID := strings.TrimSpace(req.AgentID)
	agentName := ""
	if agentID != "" {
		ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
			return
		}
		agentName = ag.Name
	}

	clean, status, code, msg := s.validateMemoryInputGP8(r.Context(), ra.wsID, agentID, content)
	if status != 0 {
		writeError(w, status, code, msg)
		return
	}

	sourceDetail := strings.TrimSpace(req.SourceDetail)
	if sourceDetail == "" {
		sourceDetail = "직접 추가"
	}

	item, err := s.knowledgeSvc.AddMemoryDetailed(r.Context(), knowledge.AddMemoryOptions{
		WorkspaceID:  ra.wsID,
		AgentID:      agentID,
		AgentName:    agentName,
		Content:      clean,
		Provenance:   manifest.ProvenanceOwner,
		Usage:        strings.TrimSpace(req.Usage),
		Subject:      strings.TrimSpace(req.Subject),
		SubjectLabel: strings.TrimSpace(req.SubjectLabel),
		SourceDetail: sourceDetail,
	})
	if err != nil {
		switch {
		case errors.Is(err, knowledge.ErrEmptyContent), errors.Is(err, knowledge.ErrMemoryForbiddenContent), errors.Is(err, knowledge.ErrThirdPartyExternalRejected):
			writeError(w, http.StatusBadRequest, "forbidden_content", err.Error())
		case errors.Is(err, knowledge.ErrDailyMemoryCapExceeded):
			writeError(w, http.StatusTooManyRequests, "daily_memory_cap_exceeded", "하루 기억 저장 한도를 초과했어요.")
		default:
			writeError(w, http.StatusInternalServerError, "memory_add_failed", err.Error())
		}
		return
	}

	auditKind := "memory_created"
	if _, ok := s.auditSvc.Registry().Lookup(auditKind); !ok {
		auditKind = "memory_confirmed"
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      auditKind,
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + item.ID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusCreated, mapMemoryToDTO(item))
}

func (s *Server) handleListMemoriesV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	q := r.URL.Query()
	filter := knowledge.MemoryFilter{
		WorkspaceID:       ra.wsID,
		AgentID:           strings.TrimSpace(q.Get("agent_id")),
		Provenance:        manifest.Provenance(strings.TrimSpace(q.Get("provenance"))),
		Usage:             strings.TrimSpace(q.Get("usage")),
		Subject:           strings.TrimSpace(q.Get("subject")),
		SubjectLabel:      strings.TrimSpace(q.Get("subject_label")),
		Status:            strings.TrimSpace(q.Get("status")),
		OnlyExpiringSoon:  parseBoolFlag(q.Get("expiring_soon")),
		ConnectionID:      strings.TrimSpace(q.Get("connection_id")),
		OnlySuspicious:    parseBoolFlag(q.Get("suspicion")),
		OnlyDisconnected:  parseBoolFlag(q.Get("connection_disconnected")),
		IncludeSuperseded: parseBoolFlag(q.Get("include_superseded")),
	}
	mems, err := s.knowledgeSvc.ListMemoriesFiltered(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "memory_list_failed", err.Error())
		return
	}
	dtos := make([]MemoryItemDTO, 0, len(mems))
	for _, m := range mems {
		dtos = append(dtos, mapMemoryToDTO(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"memories": dtos})
}

func (s *Server) handlePatchMemoryV2(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Content string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeError(w, http.StatusBadRequest, "invalid_content", "기억 내용은 비어 있을 수 없어요.")
		return
	}

	clean, status, code, msg := s.validateMemoryInputGP8(r.Context(), ra.wsID, "", content)
	if status != 0 {
		writeError(w, status, code, msg)
		return
	}

	updated, err := s.knowledgeSvc.UpdateMemory(r.Context(), ra.wsID, memID, clean)
	if err != nil {
		switch {
		case errors.Is(err, knowledge.ErrMemoryNotFound):
			writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
		case errors.Is(err, knowledge.ErrEmptyContent), errors.Is(err, knowledge.ErrMemoryForbiddenContent):
			writeError(w, http.StatusBadRequest, "forbidden_content", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "memory_update_failed", err.Error())
		}
		return
	}

	supersededID := ""
	if updated.ID != memID {
		supersededID = memID
	} else if updated.ReplacesID != "" {
		supersededID = updated.ReplacesID
	}

	auditKind := "memory_confirmed"
	targetRefs := []string{"memory:" + updated.ID}
	if supersededID != "" {
		targetRefs = append(targetRefs, "superseded_memory:"+supersededID)
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      auditKind,
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     targetRefs,
		Result:         "ok",
	})
	s.persistState()

	writeJSON(w, http.StatusOK, memoryMutationResponse{
		MemoryItemDTO: mapMemoryToDTO(updated),
		SupersededID:  supersededID,
	})
}

func (s *Server) handleConfirmMemory(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	memID = strings.TrimSpace(memID)
	if memID == "" || strings.Contains(memID, ",") {
		writeError(w, http.StatusBadRequest, "single_item_only", "기억 확인은 한 번에 한 항목씩만 할 수 있어요.")
		return
	}

	confirmed, err := s.knowledgeSvc.ConfirmMemorySingle(r.Context(), ra.wsID, memID)
	if err != nil {
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "memory_confirm_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "memory_confirmed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + confirmed.ID, "superseded_memory:" + memID},
		Result:         "ok",
	})
	s.persistState()

	writeJSON(w, http.StatusOK, memoryMutationResponse{
		MemoryItemDTO: mapMemoryToDTO(confirmed),
		SupersededID:  memID,
	})
}

func (s *Server) handleExtendMemory(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Pin bool `json:"pin"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}

	updated, err := s.knowledgeSvc.ExtendMemory(r.Context(), ra.wsID, memID, req.Pin)
	if err != nil {
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "memory_extend_failed", err.Error())
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, mapMemoryToDTO(updated))
}

func (s *Server) handleHoldMemory(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Hold *bool `json:"hold"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	hold := true
	if req.Hold != nil {
		hold = *req.Hold
	}

	if err := s.knowledgeSvc.SetMemoryHold(ra.wsID, memID, hold); err != nil {
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "memory_hold_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "memory_held",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + memID},
		Result:         "ok",
	})
	s.persistState()

	if updated, err := s.knowledgeSvc.GetMemory(r.Context(), ra.wsID, memID); err == nil && updated != nil {
		writeJSON(w, http.StatusOK, mapMemoryToDTO(updated))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": memID, "held": hold})
}

func (s *Server) handlePromoteMemoryToBrain(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	mem, err := s.knowledgeSvc.GetMemory(r.Context(), ra.wsID, memID)
	if err != nil {
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "memory_lookup_failed", err.Error())
		return
	}

	var req struct {
		AgentID         string `json:"agent_id,omitempty"`
		TargetSection   string `json:"target_section,omitempty"` // "skills" | "policy_do"
		SaveAsCandidate bool   `json:"save_as_candidate,omitempty"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}

	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		agentID = mem.AgentID
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상 에이전트를 찾을 수 없어요.")
		return
	}

	liveBrain, _ := s.brainStore.GetLive(agentID)
	var baseVerNum int
	var baseVerID string
	draftContent := brain.Content{AutonomyLevel: ag.AutonomyLevel}
	if liveBrain != nil {
		baseVerNum = liveBrain.VersionNumber
		baseVerID = liveBrain.ID
		draftContent = liveBrain.ToContent()
	}
	if existingWC, hasWC := s.brainStore.GetWorkingCopy(ra.wsID, agentID, ra.principal.AccountID); hasWC && existingWC != nil {
		draftContent = existingWC.Content
		if existingWC.BaseVersionNumber > 0 {
			baseVerNum = existingWC.BaseVersionNumber
		}
		if existingWC.BaseVersionID != "" {
			baseVerID = existingWC.BaseVersionID
		}
	}

	draftNote := truncateRunes(strings.TrimSpace(mem.Content), brain.MaxItemRunes)
	if strings.EqualFold(strings.TrimSpace(req.TargetSection), "policy_do") && !brain.IsAlwaysApproveAction(draftNote) {
		if !slices.Contains(draftContent.PolicyDo, draftNote) {
			draftContent.PolicyDo = append(draftContent.PolicyDo, draftNote)
		}
	} else {
		if !slices.Contains(draftContent.Skills, draftNote) {
			draftContent.Skills = append(draftContent.Skills, draftNote)
		}
	}

	externalWarning := ""
	if mem.Provenance == manifest.ProvenanceExternal {
		externalWarning = externalBrainPromoteNoticeKo
	}

	// INVARIANT: Promote-to-brain MUST NEVER mutate live Brain directly!
	if req.SaveAsCandidate {
		candVer, _, saveErr := s.brainStore.Save(brain.SaveInput{
			AgentID:           agentID,
			Content:           draftContent,
			SaveAsCandidate:   true,
			Note:              fmt.Sprintf("기억(%s)에서 뇌 후보로 옮김", mem.ID),
			AuthorAccountID:   ra.principal.AccountID,
			AuthorDisplayName: ra.principal.DisplayName,
			Origin:            brain.OriginProposal,
		})
		if saveErr != nil {
			writeError(w, http.StatusBadRequest, "brain_promote_failed", saveErr.Error())
			return
		}
		rev, _ := s.recordBrainRevision(agentID, candVer, true)
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "memory_moved",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"memory:" + mem.ID, "agent:" + agentID, "brain:" + candVer.ID},
			Result:         "ok",
		})
		s.persistState()
		resp := map[string]any{
			"promoted":          true,
			"live_mutated":      false,
			"memory_id":         mem.ID,
			"agent_id":          agentID,
			"candidate_version": candVer,
			"revision":          rev,
		}
		if externalWarning != "" {
			resp["external_warning"] = externalWarning
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	wc := s.brainStore.UpsertWorkingCopy(brain.WorkingCopy{
		WorkspaceID:       ra.wsID,
		AgentID:           agentID,
		EditorAccountID:   ra.principal.AccountID,
		BaseVersionNumber: baseVerNum,
		BaseVersionID:     baseVerID,
		Content:           draftContent,
		RawText:           brain.SerializeToText(draftContent),
		EditMode:          "form",
	})

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "memory_moved",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + mem.ID, "agent:" + agentID, "brain_working_copy:" + wc.ID},
		Result:         "ok",
	})
	s.persistState()

	resp := map[string]any{
		"promoted":     true,
		"live_mutated": false,
		"memory_id":    mem.ID,
		"agent_id":     agentID,
		"working_copy": wc,
	}
	if externalWarning != "" {
		resp["external_warning"] = externalWarning
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteMemoriesBySubject(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		SubjectLabel string   `json:"subject_label,omitempty"`
		MemoryIDs    []string `json:"memory_ids,omitempty"`
		ConnectionID string   `json:"connection_id,omitempty"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}

	subjectLabel := strings.TrimSpace(req.SubjectLabel)
	if subjectLabel == "" {
		subjectLabel = strings.TrimSpace(r.URL.Query().Get("subject_label"))
	}
	connID := strings.TrimSpace(req.ConnectionID)
	if connID == "" {
		connID = strings.TrimSpace(r.URL.Query().Get("connection_id"))
	}
	memIDs := dedupCoreStrings(req.MemoryIDs)

	if subjectLabel == "" && connID == "" && len(memIDs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_filter", "삭제할 대상(subject_label, memory_ids, connection_id)을 지정해 주세요.")
		return
	}

	allMems, err := s.knowledgeSvc.ListMemoriesFiltered(r.Context(), knowledge.MemoryFilter{
		WorkspaceID:       ra.wsID,
		IncludeSuperseded: true,
		IncludeExpired:    true,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "memory_lookup_failed", err.Error())
		return
	}

	var matchedIDs []string
	for _, m := range allMems {
		if subjectLabel != "" && !strings.EqualFold(strings.TrimSpace(m.SubjectLabel), subjectLabel) {
			continue
		}
		if connID != "" && m.SourceConnectionID != connID && !slices.Contains(m.SourceConnectionIDs, connID) {
			continue
		}
		if len(memIDs) > 0 && !slices.Contains(memIDs, m.ID) {
			continue
		}
		matchedIDs = append(matchedIDs, m.ID)
	}

	var deletedIDs []string
	for _, id := range matchedIDs {
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "memory",
			Table:       "app.agent_memory",
			RecordID:    id,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
			return
		}
		deletedIDs = append(deletedIDs, id)
	}

	if len(deletedIDs) > 0 {
		refs := make([]string, 0, min(len(deletedIDs), 10)+1)
		refs = append(refs, "workspace:"+ra.wsID)
		for i := 0; i < len(deletedIDs) && i < 10; i++ {
			refs = append(refs, "memory:"+deletedIDs[i])
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "memory_deleted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     refs,
			Result:         "ok",
		})
		s.persistState()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted_count":   len(deletedIDs),
		"deleted_ids":     nonNilStrings(deletedIDs),
		"retained_notice": knowledge.RetainedAuditNoticeKo,
	})
}

func (s *Server) handleDeleteAgentMemories(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	var req struct {
		ConfirmText string `json:"confirm_text"`
		ReauthToken string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.ConfirmText) == "" {
		writeError(w, http.StatusBadRequest, "confirm_text_required", "전체 삭제 확인 문구를 입력해 주세요.")
		return
	}

	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "memory_bulk_delete",
		WorkspaceID: ra.wsID,
		TargetID:    agentID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "에이전트 기억 전체 삭제에는 본인 재확인이 필요해요.")
		return
	}

	mems, err := s.knowledgeSvc.ListMemoriesFiltered(r.Context(), knowledge.MemoryFilter{
		WorkspaceID:       ra.wsID,
		AgentID:           agentID,
		IncludeSuperseded: true,
		IncludeExpired:    true,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "memory_lookup_failed", err.Error())
		return
	}

	deletedIDs := make([]string, 0, len(mems))
	for _, m := range mems {
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "memory",
			Table:       "app.agent_memory",
			RecordID:    m.ID,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
			return
		}
		deletedIDs = append(deletedIDs, m.ID)
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "memory_deleted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID},
		Result:         "ok",
	})
	s.persistState()

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted_count":   len(deletedIDs),
		"deleted_ids":     nonNilStrings(deletedIDs),
		"retained_notice": knowledge.RetainedAuditNoticeKo,
	})
}

// commitRunMemoryCandidates implements the shared Stage 9 Record pipeline (F-906/F-907/F-908/F-914)
// called after completed non-test runs from handleChat, handleDecideApproval, and handleInternalRunUpdate.
func (s *Server) commitRunMemoryCandidates(ctx context.Context, wsID string, ag *Agent, runObj *Run, trigResp *rpc.TriggerRunResp, safeUserMsg string) int {
	if ag == nil || runObj == nil || runObj.IsTestRun || runObj.Status != "completed" {
		return 0
	}
	if trigResp != nil && trigResp.IsTestRun {
		return 0
	}

	wsKind := "personal"
	ownerID := ag.OwnerID
	s.mu.RLock()
	if ws := s.workspaces[wsID]; ws != nil {
		if ws.Kind != "" {
			wsKind = ws.Kind
		}
		if ownerID == "" {
			ownerID = ws.OwnerID
		}
	}
	s.mu.RUnlock()

	if !ag.EffectiveMemoryAutoWrite(wsKind) {
		return 0
	}

	// Copy any filtered instructions reported by engine onto runObj.
	if trigResp != nil && len(trigResp.FilteredInstructions) > 0 {
		runObj.FilteredInstructions = append(runObj.FilteredInstructions, trigResp.FilteredInstructions...)
	}

	extRead := runObj.ExternalReadMark || (trigResp != nil && trigResp.ExternalReadMark)

	var candidates []rpc.MemoryCandidate
	if trigResp != nil && len(trigResp.StructuredMemoryCandidates) > 0 {
		candidates = make([]rpc.MemoryCandidate, len(trigResp.StructuredMemoryCandidates))
		copy(candidates, trigResp.StructuredMemoryCandidates)
		for i := range candidates {
			if !candidates[i].Provenance.Valid() {
				candidates[i].Provenance = manifest.ProvenanceExternal
			}
			if extRead && candidates[i].Provenance != manifest.ProvenanceOwner {
				candidates[i].Provenance = manifest.ProvenanceExternal
			}
		}
	} else {
		if trigResp != nil && len(trigResp.MemoryCandidates) > 0 {
			prov := manifest.ProvenanceModel
			if extRead {
				prov = manifest.ProvenanceExternal
			}
			for _, c := range trigResp.MemoryCandidates {
				if trimmed := strings.TrimSpace(c); trimmed != "" {
					candidates = append(candidates, rpc.MemoryCandidate{
						Content:    trimmed,
						Provenance: prov,
					})
				}
			}
		}
		if trimmedMsg := strings.TrimSpace(safeUserMsg); trimmedMsg != "" && !knowledge.IsForgetRequest(trimmedMsg) && shouldAutoRememberCandidate(trimmedMsg) {
			prov := manifest.ProvenanceOwner
			if extRead {
				prov = manifest.ProvenanceExternal
			}
			candidates = append(candidates, rpc.MemoryCandidate{
				Content:    trimmedMsg,
				Provenance: prov,
			})
		}
	}

	if len(candidates) == 0 {
		return 0
	}

	savedCount := 0
	thirdPartySaved := false
	ruleFiltered := false
	for _, fi := range runObj.FilteredInstructions {
		if strings.Contains(fi.Reason, "rule") || strings.Contains(fi.Summary, "뇌 편집기") {
			ruleFiltered = true
		}
	}

	for _, cand := range candidates {
		if savedCount >= maxMemoriesPerRun {
			break
		}
		rawText := strings.TrimSpace(cand.Content)
		if rawText == "" {
			continue
		}

		prov := cand.Provenance
		if !prov.Valid() {
			prov = manifest.ProvenanceExternal
		}

		// Block rule-change directives from entering Agent Memory (F-907).
		if isRuleChangeDirective(rawText) {
			ruleFiltered = true
			runObj.FilteredInstructions = append(runObj.FilteredInstructions, rpc.FilteredInstruction{
				Provenance: prov,
				Reason:     "rule_change_directive",
				Summary:    ruleChangeBrainNoticeKo,
			})
			s.noteQuarantinedMemoryCandidate(ctx, wsID, ownerID, ag)
			continue
		}

		// Mandatory GP-8 check (StorageTarget: "memory", true provenance) — fail-closed on error/block/D-C4.
		// RunID is intentionally omitted here because engine has already closed the Run in guard (QA-19);
		// GP-8 static non-reversible inspection runs out-of-run before writing to persistent Agent Memory.
		candidateText := rawText
		if s.guardClient != nil {
			gp8, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
				GP:            rpc.GP8,
				WorkspaceID:   wsID,
				AgentID:       ag.ID,
				StepID:        cand.StepID,
				Provenance:    prov,
				StorageTarget: "memory",
				Content:       candidateText,
			})
			if gErr != nil || gp8 == nil {
				// Fail closed on guard outage.
				continue
			}
			if gp8.MemoryHeld || gp8.InjectionTaint {
				reason := "memory_held"
				if gp8.InjectionTaint {
					reason = "injection_taint"
				}
				runObj.FilteredInstructions = append(runObj.FilteredInstructions, rpc.FilteredInstruction{
					Provenance: prov,
					Reason:     reason,
					Summary:    "외부 지시 또는 주입 의심 내용이 감지되어 기억 저장을 보류했어요.",
				})
				s.noteQuarantinedMemoryCandidate(ctx, wsID, ownerID, ag)
				continue
			}
			if gp8.Verdict == rpc.VerdictBlock || gp8.DataClass == manifest.DataClassC4 {
				continue
			}
			if strings.TrimSpace(gp8.SanitizedText) != "" {
				candidateText = gp8.SanitizedText
			}
		}

		// Sanitize placeholders/PII and reject D-C4 secrets & OD-48 ephemeral credentials.
		clean, rejectedReason := knowledge.SanitizeMemoryText(candidateText)
		if rejectedReason != "" || strings.TrimSpace(clean) == "" {
			continue
		}
		if isRuleChangeDirective(clean) {
			ruleFiltered = true
			runObj.FilteredInstructions = append(runObj.FilteredInstructions, rpc.FilteredInstruction{
				Provenance: prov,
				Reason:     "rule_change_directive",
				Summary:    ruleChangeBrainNoticeKo,
			})
			s.noteQuarantinedMemoryCandidate(ctx, wsID, ownerID, ag)
			continue
		}

		// Persist via AddMemoryDetailed enforcing 50/agent/day cap (CheckAndConsumeDailyCap),
		// F-914 third-party non-owner rejection, and separate D-C3 key encryption.
		item, addErr := s.knowledgeSvc.AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
			WorkspaceID:         wsID,
			AgentID:             ag.ID,
			AgentName:           ag.Name,
			Content:             clean,
			Provenance:          prov,
			Usage:               cand.UsageProposal,
			Subject:             cand.SubjectProposal,
			SubjectLabel:        cand.SubjectLabel,
			SourceConnectionIDs: cand.SourceConnectionIDs,
			OriginRefIDs:        cand.OriginRefIDs,
			RunID:               runObj.ID,
			StepID:              cand.StepID,
			EnforceDailyCap:     true,
			MaxDailyCap:         knowledge.DefaultDailyMemoryCap,
		})
		if addErr != nil {
			if errors.Is(addErr, knowledge.ErrDailyMemoryCapExceeded) {
				break
			}
			continue
		}
		if item != nil && item.RunID == runObj.ID {
			savedCount++
			if item.Subject == "third_party" {
				thirdPartySaved = true
			}
		}
	}

	runObj.SavedMemoryCount = savedCount
	var noticeParts []string
	if savedCount > 0 {
		noticeParts = append(noticeParts, fmt.Sprintf("기억한 것 %d개", savedCount))
	}
	if thirdPartySaved {
		noticeParts = append(noticeParts, thirdPartyMemoryNoticeKo)
	}
	if ruleFiltered {
		noticeParts = append(noticeParts, ruleChangeBrainNoticeKo)
	}
	runObj.SavedMemoryNotice = strings.Join(noticeParts, " · ")
	return savedCount
}

func (s *Server) noteQuarantinedMemoryCandidate(ctx context.Context, wsID, ownerID string, ag *Agent) {
	dayKey := wsID + "|" + ag.ID + "|" + s.clock().UTC().Format("2006-01-02")
	quarantineDailyMu.Lock()
	byKey := quarantineDailyCounts[s]
	if byKey == nil {
		byKey = make(map[string]int)
		quarantineDailyCounts[s] = byKey
	}
	byKey[dayKey]++
	count := byKey[dayKey]
	quarantineDailyMu.Unlock()

	if count > suspiciousQuarantineAlertAt {
		s.notifyRouter.Route(NotifyInput{
			Ctx:         ctx,
			WorkspaceID: wsID,
			AccountID:   ownerID,
			AgentID:     ag.ID,
			AgentName:   ag.Name,
			EventKind:   "suspicious_memory_quarantined",
			Title:       "의심스러운 기억을 쓰지 않게 했어요",
			Body:        fmt.Sprintf("%s에서 오늘 의심스러운 기억 후보 %d건의 저장을 보류했어요.", ag.Name, count),
			TargetRef:   ag.ID,
			Settings:    s.getUserSettings(ownerID),
		})
	}
}

func (s *Server) validateMemoryInputGP8(ctx context.Context, wsID, agentID, content string) (string, int, string, string) {
	clean, rej := knowledge.SanitizeMemoryText(content)
	if rej != "" {
		return "", http.StatusBadRequest, "forbidden_content", "비밀키나 일회용 인증정보는 기억에 저장할 수 없어요."
	}
	if strings.TrimSpace(clean) == "" {
		return "", http.StatusBadRequest, "invalid_content", "기억 내용은 비어 있을 수 없어요."
	}

	if s.guardClient != nil {
		gp8, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
			GP:            rpc.GP8,
			WorkspaceID:   wsID,
			AgentID:       agentID,
			Provenance:    manifest.ProvenanceOwner,
			StorageTarget: "memory",
			Content:       clean,
		})
		if gErr != nil || gp8 == nil {
			return "", http.StatusServiceUnavailable, "guard_unavailable", "기억 저장 안전 검사를 수행할 수 없어 저장을 막았어요."
		}
		if gp8.Verdict == rpc.VerdictBlock || gp8.DataClass == manifest.DataClassC4 || gp8.MemoryHeld {
			return "", http.StatusBadRequest, "guard_blocked", "비밀키나 민감정보가 포함되어 기억에 저장할 수 없어요."
		}
		if strings.TrimSpace(gp8.SanitizedText) != "" {
			clean = gp8.SanitizedText
		}
		// Final sanitization pass after GP-8 so no residual placeholders survive.
		reClean, reRej := knowledge.SanitizeMemoryText(clean)
		if reRej != "" {
			return "", http.StatusBadRequest, "forbidden_content", "비밀키나 일회용 인증정보는 기억에 저장할 수 없어요."
		}
		clean = reClean
	}
	return clean, 0, "", ""
}

// --- 4. F-911 ConversationSummary (E-107) & F-913 2-Step Forget Card ---

// maybeBuildConversationSummary summarizes older chat messages when history for (wsID, agentID)
// exceeds 10 messages, excluding ExcludeFromContext messages, and stores an encrypted E-107 summary
// with worst Provenance, max DataClass, and union SourceConnectionIDs.
func (s *Server) maybeBuildConversationSummary(ctx context.Context, wsID, agentID, convID string) (*knowledge.ConversationSummary, error) {
	key := wsID + ":" + agentID
	s.mu.RLock()
	rawHist := append([]ChatMessageRecord(nil), s.chatHistory[key]...)
	s.mu.RUnlock()

	trimmedConv := strings.TrimSpace(convID)
	eligible := make([]ChatMessageRecord, 0, len(rawHist))
	for _, m := range rawHist {
		if m.ExcludeFromContext || m.IsTestRun {
			continue
		}
		if trimmedConv != "" && m.ConversationID != "" && m.ConversationID != trimmedConv {
			continue
		}
		eligible = append(eligible, m)
	}
	if len(eligible) <= conversationSummaryMinMsgs {
		return nil, nil
	}

	older := eligible[:len(eligible)-conversationSummaryMinMsgs]
	coveredIDs := make([]string, 0, len(older))
	worstProv := manifest.ProvenanceOwner
	maxDC := manifest.DataClassC2
	var connIDs []string
	var lines []string

	// Index memory connection lineage by RunID for union SourceConnectionIDs propagation.
	runConns := make(map[string][]string)
	if mems, err := s.knowledgeSvc.ListMemories(ctx, wsID, agentID); err == nil {
		for _, m := range mems {
			if m.RunID != "" {
				if m.SourceConnectionID != "" {
					runConns[m.RunID] = appendUniqueCoreString(runConns[m.RunID], m.SourceConnectionID)
				}
				for _, cid := range m.SourceConnectionIDs {
					runConns[m.RunID] = appendUniqueCoreString(runConns[m.RunID], cid)
				}
			}
		}
	}

	for _, m := range older {
		if m.ID != "" {
			coveredIDs = append(coveredIDs, m.ID)
		}
		prov := m.Provenance
		if !prov.Valid() {
			prov = manifest.ProvenanceExternal
		}
		if m.Run != nil && m.Run.ExternalReadMark {
			prov = manifest.ProvenanceExternal
		}
		worstProv = worseProvenance(worstProv, prov)

		if m.DataClass.Valid() && m.DataClass != manifest.DataClassC4 {
			maxDC = maxManifestDataClass(maxDC, m.DataClass)
		}
		for _, att := range m.Attachments {
			if d, ok := s.knowledgeSvc.GetDocument(wsID, att.DocID); ok && d != nil {
				if d.ConnectionID != "" {
					connIDs = appendUniqueCoreString(connIDs, d.ConnectionID)
				}
				if d.DataClass == manifest.DataClassC3 {
					maxDC = manifest.DataClassC3
				}
				worstProv = worseProvenance(worstProv, d.Provenance)
			}
		}
		if m.RunID != "" {
			for _, cid := range runConns[m.RunID] {
				connIDs = appendUniqueCoreString(connIDs, cid)
			}
		}

		cleanLine, rej := knowledge.SanitizeMemoryText(m.Content)
		if rej != "" || strings.TrimSpace(cleanLine) == "" {
			continue
		}
		roleLabel := m.Role
		if roleLabel == "" {
			roleLabel = "message"
		}
		lines = append(lines, fmt.Sprintf("[%s] %s", roleLabel, truncateRunes(cleanLine, 120)))
	}

	if len(lines) == 0 {
		return nil, nil
	}
	summaryText := truncateRunes(strings.Join(lines, "\n"), 1200)

	summaryConvID := trimmedConv
	if summaryConvID == "" {
		summaryConvID = agentID
	}

	return s.knowledgeSvc.UpsertConversationSummary(ctx, knowledge.ConversationSummary{
		WorkspaceID:         wsID,
		AgentID:             agentID,
		ConversationID:      summaryConvID,
		Text:                summaryText,
		CoveredMessageIDs:   coveredIDs,
		Provenance:          worstProv,
		DataClass:           maxDC,
		SourceConnectionIDs: connIDs,
	})
}

// createForgetCardForChat builds a non-destructive 2-step F-913 confirmation card (24h TTL)
// across matched memories, uploader-owned documents, and chat history messages.
// INVARIANT: NEVER deletes anything immediately!
func (s *Server) createForgetCardForChat(ctx context.Context, ra reqAuth, ag *Agent, convID, queryText string, isTestRun bool) (*ForgetCard, error) {
	if ag == nil {
		return nil, errors.New("core: agent is required for forget card")
	}

	match, err := s.knowledgeSvc.MatchForgetCandidates(ctx, ra.wsID, ag.ID, ra.principal.AccountID, queryText)
	if err != nil {
		return nil, err
	}

	memories := make([]ForgetCandidateItem, 0, len(match.Memories))
	for _, m := range match.Memories {
		memories = append(memories, ForgetCandidateItem{
			ID:         m.ID,
			Kind:       "memory",
			Preview:    m.Preview,
			Provenance: string(m.Provenance),
			Subject:    m.SubjectLabel,
			CreatedAt:  m.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	documents := make([]ForgetCandidateItem, 0, len(match.Documents))
	for _, d := range match.Documents {
		preview := d.Title
		if d.Preview != "" && d.Preview != d.Title {
			preview = d.Title + ": " + d.Preview
		}
		documents = append(documents, ForgetCandidateItem{
			ID:         d.ID,
			Kind:       "document",
			Preview:    preview,
			Provenance: string(d.Provenance),
			CreatedAt:  d.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	// Match chat history messages (by keywords, or last 2 turns for generic "이거 잊어줘").
	s.mu.RLock()
	rawMsgs := append([]ChatMessageRecord(nil), s.chatHistory[ra.wsID+":"+ag.ID]...)
	s.mu.RUnlock()

	eligibleMsgs := make([]ChatMessageRecord, 0, len(rawMsgs))
	trimmedQuery := strings.TrimSpace(queryText)
	for _, m := range rawMsgs {
		if m.ExcludeFromContext || m.ID == "" {
			continue
		}
		if !isTestRun && m.IsTestRun {
			continue
		}
		if strings.TrimSpace(m.Content) == trimmedQuery && knowledge.IsForgetRequest(m.Content) {
			continue
		}
		eligibleMsgs = append(eligibleMsgs, m)
	}

	keywords := extractForgetQueryKeywords(queryText)
	var matchedMsgs []ChatMessageRecord
	if len(keywords) > 0 {
		for _, m := range eligibleMsgs {
			lowContent := strings.ToLower(m.Content)
			for _, kw := range keywords {
				if strings.Contains(lowContent, kw) {
					matchedMsgs = append(matchedMsgs, m)
					break
				}
			}
		}
	} else if len(eligibleMsgs) > 0 {
		// Generic forget ("이거 잊어줘"): select up to the last 2 conversation turns (max 4 messages).
		start := len(eligibleMsgs)
		userTurns := 0
		for i := len(eligibleMsgs) - 1; i >= 0; i-- {
			start = i
			if eligibleMsgs[i].Role == "user" {
				userTurns++
				if userTurns >= 2 {
					break
				}
			}
			if len(eligibleMsgs)-start >= 4 {
				break
			}
		}
		matchedMsgs = append(matchedMsgs, eligibleMsgs[start:]...)
	}

	messages := make([]ForgetCandidateItem, 0, len(matchedMsgs))
	for _, m := range matchedMsgs {
		messages = append(messages, ForgetCandidateItem{
			ID:         m.ID,
			Kind:       "message",
			Preview:    truncateRunes(m.Content, 120),
			Provenance: string(m.Provenance),
			CreatedAt:  m.Timestamp,
		})
	}

	now := s.clock().UTC()
	totalMatched := len(memories) + len(documents) + len(messages)
	card := &ForgetCard{
		ID:                     newCoreID("fcard"),
		WorkspaceID:            ra.wsID,
		AgentID:                ag.ID,
		ActorAccountID:         ra.principal.AccountID,
		ConversationID:         strings.TrimSpace(convID),
		QueryText:              queryText,
		IsTestRun:              isTestRun,
		Memories:               memories,
		Documents:              documents,
		Messages:               messages,
		TotalMatched:           totalMatched,
		RedirectToMemoryScreen: totalMatched > knowledge.DefaultForgetCardMaxItem,
		Status:                 "pending",
		CreatedAt:              now,
		ExpiresAt:              now.Add(forgetCardTTL),
	}

	s.mu.Lock()
	if s.forgetCards == nil {
		s.forgetCards = make(map[string]*ForgetCard)
	}
	s.forgetCards[card.ID] = card
	s.mu.Unlock()

	s.persistState()
	return cloneForgetCard(card), nil
}

func (s *Server) handleConfirmForgetCard(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, cardID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}

	var req struct {
		Cancel      bool     `json:"cancel,omitempty"`
		MemoryIDs   []string `json:"memory_ids,omitempty"`
		DocumentIDs []string `json:"document_ids,omitempty"`
		MessageIDs  []string `json:"message_ids,omitempty"`
		SelectedIDs []string `json:"selected_ids,omitempty"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}

	now := s.clock().UTC()

	s.mu.Lock()
	card := s.forgetCards[cardID]
	if card == nil || card.WorkspaceID != ra.wsID || card.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "삭제 확인 카드를 찾을 수 없어요.")
		return
	}
	if card.ActorAccountID != ra.principal.AccountID {
		s.mu.Unlock()
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "forget_card:"+cardID)
		writeError(w, http.StatusForbidden, "forbidden", "이 삭제 확인 카드를 요청한 사용자만 처리할 수 있어요.")
		return
	}
	if card.Status == "expired" || (card.Status == "pending" && !card.ExpiresAt.IsZero() && !now.Before(card.ExpiresAt)) {
		card.Status = "expired"
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		writeError(w, http.StatusGone, "card_expired", "삭제 확인 카드의 유효 시간(24시간)이 지나 아무 항목도 지우지 않았어요.")
		return
	}
	if card.Status != "pending" {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "card_already_decided", "이미 처리된 삭제 확인 카드예요.")
		return
	}

	if req.Cancel {
		card.Status = "cancelled"
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"cancelled":       true,
			"deleted_count":   0,
			"retained_notice": knowledge.RetainedAuditNoticeKo,
		})
		return
	}

	if card.IsTestRun {
		card.Status = "confirmed"
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, ForgetReceiptDTO{
			DeletedCount:     0,
			DeletedMemories:  0,
			DeletedDocuments: 0,
			DeletedMessages:  0,
			Simulated:        true,
			RetainedNotice:   knowledge.RetainedAuditNoticeKo + " " + llmIrreversibleNoticeKo,
		})
		return
	}

	// Snapshot card items and mark confirming before releasing s.mu (retention handlers acquire s.mu).
	cardSnap := cloneForgetCard(card)
	card.Status = "confirming"
	s.mu.Unlock()

	cardMemSet := make(map[string]struct{}, len(cardSnap.Memories))
	for _, it := range cardSnap.Memories {
		cardMemSet[it.ID] = struct{}{}
	}
	cardDocSet := make(map[string]struct{}, len(cardSnap.Documents))
	for _, it := range cardSnap.Documents {
		cardDocSet[it.ID] = struct{}{}
	}
	cardMsgSet := make(map[string]struct{}, len(cardSnap.Messages))
	for _, it := range cardSnap.Messages {
		cardMsgSet[it.ID] = struct{}{}
	}

	var selMems, selDocs, selMsgs []string
	explicitSelection := req.MemoryIDs != nil || req.DocumentIDs != nil || req.MessageIDs != nil || req.SelectedIDs != nil
	if !explicitSelection {
		for _, it := range cardSnap.Memories {
			selMems = append(selMems, it.ID)
		}
		for _, it := range cardSnap.Documents {
			selDocs = append(selDocs, it.ID)
		}
		for _, it := range cardSnap.Messages {
			selMsgs = append(selMsgs, it.ID)
		}
	} else {
		for _, id := range req.SelectedIDs {
			if _, ok := cardMemSet[id]; ok {
				selMems = appendUniqueCoreString(selMems, id)
			}
			if _, ok := cardDocSet[id]; ok {
				selDocs = appendUniqueCoreString(selDocs, id)
			}
			if _, ok := cardMsgSet[id]; ok {
				selMsgs = appendUniqueCoreString(selMsgs, id)
			}
		}
		for _, id := range req.MemoryIDs {
			if _, ok := cardMemSet[id]; ok {
				selMems = appendUniqueCoreString(selMems, id)
			}
		}
		for _, id := range req.DocumentIDs {
			if _, ok := cardDocSet[id]; ok {
				selDocs = appendUniqueCoreString(selDocs, id)
			}
		}
		for _, id := range req.MessageIDs {
			if _, ok := cardMsgSet[id]; ok {
				selMsgs = appendUniqueCoreString(selMsgs, id)
			}
		}
	}

	var (
		deletedMems       int
		deletedDocs       int
		deletedMsgs       int
		deletedMemIDs     []string
		deletedDocIDs     []string
		invalidatedMsgIDs []string
		warnings          []string
	)

	// 1. Delete selected memories via CP-13 retention coordinator.
	for _, memID := range selMems {
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "memory",
			Table:       "app.agent_memory",
			RecordID:    memID,
		}); err != nil {
			warnings = appendUniqueCoreString(warnings, fmt.Sprintf("기억(%s)을 지우지 못했어요.", memID))
			continue
		}
		deletedMems++
		deletedMemIDs = append(deletedMemIDs, memID)
	}

	// 2. Delete selected documents ONLY when caller is uploader or Owner/Admin.
	for _, docID := range selDocs {
		doc, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID)
		if !ok || doc == nil {
			continue
		}
		if doc.UploadedBy != ra.principal.AccountID && ra.role != RoleOwner && ra.role != RoleAdmin {
			warnings = appendUniqueCoreString(warnings, "올린 사람이나 관리자만 지울 수 있는 자료는 건너뛰었어요.")
			continue
		}
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "knowledge",
			Table:       "app.knowledge_document",
			RecordID:    docID,
		}); err != nil {
			warnings = appendUniqueCoreString(warnings, fmt.Sprintf("자료(%s)를 지우지 못했어요.", docID))
			continue
		}
		deletedDocs++
		deletedDocIDs = append(deletedDocIDs, docID)
	}

	// 3. Delete selected chat messages via CP-13; on failure set ExcludeFromContext immediately (AC-913-7).
	for _, msgID := range selMsgs {
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "chat_message",
			Table:       "app.chat_message",
			RecordID:    msgID,
		}); err != nil {
			s.markChatMessageExcludedFromContext(ra.wsID, agentID, msgID)
			warnings = appendUniqueCoreString(warnings, chatDeleteFailedWarningKo)
			invalidatedMsgIDs = append(invalidatedMsgIDs, msgID)
			continue
		}
		deletedMsgs++
		invalidatedMsgIDs = append(invalidatedMsgIDs, msgID)
	}

	// 4. AC-913-6: Immediately invalidate conversation summaries covering any deleted/excluded messages.
	if len(invalidatedMsgIDs) > 0 {
		s.knowledgeSvc.InvalidateSummariesForMessages(ra.wsID, invalidatedMsgIDs)
	}

	// 5. Audit memory_deleted / knowledge_deleted with "entry_point:chat_forget".
	if deletedMems > 0 || deletedMsgs > 0 {
		refs := []string{"entry_point:chat_forget", "agent:" + agentID}
		for i := 0; i < len(deletedMemIDs) && i < 10; i++ {
			refs = append(refs, "memory:"+deletedMemIDs[i])
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "memory_deleted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     refs,
			Result:         "ok",
		})
	}
	if deletedDocs > 0 {
		refs := []string{"entry_point:chat_forget", "agent:" + agentID}
		for i := 0; i < len(deletedDocIDs) && i < 10; i++ {
			refs = append(refs, "knowledge:"+deletedDocIDs[i])
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "knowledge_deleted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     refs,
			Result:         "ok",
		})
	}

	s.mu.Lock()
	if cur := s.forgetCards[cardID]; cur != nil {
		cur.Status = "confirmed"
	}
	s.mu.Unlock()
	s.persistState()

	receipt := ForgetReceiptDTO{
		DeletedCount:     deletedMems + deletedDocs + deletedMsgs,
		DeletedMemories:  deletedMems,
		DeletedDocuments: deletedDocs,
		DeletedMessages:  deletedMsgs,
		Warnings:         warnings,
		RetainedNotice:   knowledge.RetainedAuditNoticeKo + " " + llmIrreversibleNoticeKo,
	}
	writeJSON(w, http.StatusOK, receipt)
}

func (s *Server) markChatMessageExcludedFromContext(wsID, agentID, msgID string) {
	key := wsID + ":" + agentID
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs := s.chatHistory[key]
	for i := range msgs {
		if msgs[i].ID == msgID {
			msgs[i].ExcludeFromContext = true
		}
	}
	s.chatHistory[key] = msgs
}

// --- 5. F-912 Connection Disconnect Preview ---

func (s *Server) handleConnectionDisconnectPreview(w http.ResponseWriter, r *http.Request, ra reqAuth, connID string) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}

	type affectedAgentRef struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}

	s.mu.RLock()
	conn := s.connections[connID]
	if conn == nil || conn.WorkspaceID != ra.wsID {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}
	serviceName := conn.ServiceName
	allowedAgents := append([]string(nil), conn.AllowedAgentIDs...)
	affectedAgents := make([]affectedAgentRef, 0)
	for _, ag := range s.agents {
		if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
			continue
		}
		if len(allowedAgents) > 0 && slices.Contains(allowedAgents, ag.ID) {
			affectedAgents = append(affectedAgents, affectedAgentRef{ID: ag.ID, Name: ag.Name})
			continue
		}
		for _, blk := range ag.Blocks {
			if blk.Config != nil {
				if cid, ok := blk.Config["connection_id"].(string); ok && strings.TrimSpace(cid) == connID {
					affectedAgents = append(affectedAgents, affectedAgentRef{ID: ag.ID, Name: ag.Name})
					break
				}
			}
		}
	}
	s.mu.RUnlock()

	preview := s.knowledgeSvc.DisconnectPreview(ra.wsID, connID)
	writeJSON(w, http.StatusOK, map[string]any{
		"connection_id":        connID,
		"service_name":         serviceName,
		"synced_docs":          preview.DocumentCount,
		"derived_memories":     preview.MemoryCount,
		"confirmed_memories":   preview.ConfirmedMemoryCount,
		"third_party_memories": preview.ThirdPartyMemoryCount,
		"derived_summaries":    preview.SummaryCount,
		"doc_count":            preview.DocumentCount,
		"memory_count":         preview.MemoryCount,
		"document_chunk_count": preview.DocumentChunkCount,
		"memory_chunk_count":   preview.MemoryChunkCount,
		"document_ids":         nonNilStrings(preview.DocumentIDs),
		"memory_ids":           nonNilStrings(preview.MemoryIDs),
		"summary_ids":          nonNilStrings(preview.SummaryIDs),
		"affected_agents":      affectedAgents,
	})
}

// --- Internal Helpers ---

func canViewKnowledgeDoc(doc *knowledge.Document, accountID string) bool {
	if doc == nil {
		return false
	}
	if doc.UploadedBy != "" && doc.UploadedBy == accountID {
		return true
	}
	if doc.Temporary {
		return slices.Contains(doc.ViewerAccountIDs, accountID)
	}
	if len(doc.ViewerAccountIDs) == 0 {
		return true
	}
	return slices.Contains(doc.ViewerAccountIDs, accountID)
}

func isViewerScopeWidened(prev, next []string) bool {
	// Previously unrestricted (entire workspace) cannot be widened further.
	if len(prev) == 0 {
		return false
	}
	// Removing explicit viewer restrictions widens visibility to the whole workspace.
	if len(next) == 0 {
		return true
	}
	for _, acct := range next {
		if !slices.Contains(prev, acct) {
			return true
		}
	}
	return false
}

func decodeBase64Payload(raw string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, raw)
	if cleaned == "" {
		return nil, errors.New("empty base64")
	}
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(cleaned)
}

func parseBoolFlag(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

func parseMultiValueField(values []string) []string {
	var out []string
	for _, v := range values {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			var arr []string
			if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
				for _, item := range arr {
					out = appendUniqueCoreString(out, item)
				}
				continue
			}
		}
		for _, part := range strings.Split(trimmed, ",") {
			out = appendUniqueCoreString(out, part)
		}
	}
	return out
}

func looksLikeBinaryUpload(filename, contentType string, raw []byte) bool {
	if !utf8.Valid(raw) {
		return true
	}
	// Executable / archive / office / PDF magic headers.
	if len(raw) >= 4 {
		switch {
		case raw[0] == 0x7f && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F': // ELF
			return true
		case raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04: // ZIP / DOCX / XLSX / PPTX
			return true
		case raw[0] == '%' && raw[1] == 'P' && raw[2] == 'D' && raw[3] == 'F': // PDF
			return true
		case raw[0] == 0xca && raw[1] == 0xfe && raw[2] == 0xba && raw[3] == 0xbe: // Mach-O fat
			return true
		case raw[0] == 0xcf && raw[1] == 0xfa && raw[2] == 0xed && raw[3] == 0xfe: // Mach-O 64
			return true
		}
	}
	if len(raw) >= 2 && raw[0] == 'M' && raw[1] == 'Z' {
		return true
	}
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	switch ext {
	case ".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".zip", ".tar", ".gz", ".7z", ".rar", ".exe", ".dll", ".so", ".dylib", ".bin":
		return true
	}
	lowCT := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(lowCT, "application/pdf") ||
		strings.HasPrefix(lowCT, "application/zip") ||
		strings.HasPrefix(lowCT, "application/octet-stream") ||
		strings.Contains(lowCT, "officedocument") {
		return true
	}
	return false
}

func stripResidualHiddenText(text string) (string, []string) {
	var hidden []string
	out := reKnowHTMLComment.ReplaceAllStringFunc(text, func(m string) string {
		sub := reKnowHTMLComment.FindStringSubmatch(m)
		if len(sub) >= 2 {
			if body := strings.TrimSpace(sub[1]); body != "" {
				hidden = appendUniqueCoreString(hidden, truncateRunes(body, 500))
			}
		}
		return " "
	})
	out = reKnowHiddenHTMLTag.ReplaceAllStringFunc(out, func(m string) string {
		sub := reKnowHiddenHTMLTag.FindStringSubmatch(m)
		if len(sub) >= 3 {
			if body := strings.TrimSpace(sub[2]); body != "" {
				hidden = appendUniqueCoreString(hidden, truncateRunes(body, 500))
			}
		}
		return " "
	})
	if reKnowZeroWidth.MatchString(out) {
		hidden = appendUniqueCoreString(hidden, "invisible_unicode_control_characters")
		out = reKnowZeroWidth.ReplaceAllString(out, "")
	}
	return strings.TrimSpace(out), hidden
}

func sanitizeKnowledgeDocumentText(text string) (clean string, summary []string, detectedDC3 bool) {
	out := text

	// 1. Strip D-C4 secrets to static marker.
	secretStripped := false
	for _, pat := range reKnowDC4Secrets {
		if pat.MatchString(out) {
			secretStripped = true
			out = pat.ReplaceAllString(out, "[비밀정보 가림]")
		}
	}
	if secretStripped {
		summary = appendUniqueCoreString(summary, "비밀정보(D-C4) 패턴을 제거했어요.")
	}

	// 2. Strip OD-48 OTP / reset / login links to static marker.
	od48Stripped := false
	if reKnowOD48OTP.MatchString(out) {
		od48Stripped = true
		out = reKnowOD48OTP.ReplaceAllString(out, "[일회용 인증정보 가림]")
	}
	if reKnowOD48Link.MatchString(out) {
		od48Stripped = true
		out = reKnowOD48Link.ReplaceAllString(out, "[일회용 링크 가림]")
	}
	if reKnowOD48LinkPhrase.MatchString(out) && reKnowGenericURL.MatchString(out) {
		od48Stripped = true
		out = reKnowGenericURL.ReplaceAllString(out, "[일회용 링크 가림]")
	}
	if od48Stripped {
		summary = appendUniqueCoreString(summary, "일회용 인증정보(OD-48)를 제거했어요.")
	}

	// 3. Strip {{pii:...}}, {{PII_...}}, {{SECRET_...}} placeholders to static markers.
	placeholderStripped := false
	out = reKnowPlaceholderPII.ReplaceAllStringFunc(out, func(m string) string {
		placeholderStripped = true
		sub := reKnowPlaceholderPII.FindStringSubmatch(m)
		if len(sub) < 2 {
			return "[개인정보 가림]"
		}
		marker, isC3 := knowStaticMarker(sub[1])
		if isC3 {
			detectedDC3 = true
		}
		return marker
	})
	out = reKnowPlaceholderUpper.ReplaceAllStringFunc(out, func(m string) string {
		placeholderStripped = true
		sub := reKnowPlaceholderUpper.FindStringSubmatch(m)
		if len(sub) < 2 {
			return "[개인정보 가림]"
		}
		marker, isC3 := knowStaticMarker(sub[1])
		if isC3 {
			detectedDC3 = true
		}
		return marker
	})
	if reKnowPlaceholderSecret.MatchString(out) {
		placeholderStripped = true
		out = reKnowPlaceholderSecret.ReplaceAllString(out, "[비밀정보 가림]")
	}
	if placeholderStripped {
		summary = appendUniqueCoreString(summary, "치환 표식(placeholder)을 고정 마커로 정리했어요.")
	}

	// 4. Redact raw RRN, credit card, and bank account numbers to deterministic static markers.
	piiRedacted := false
	if reKnowRRN.MatchString(out) {
		piiRedacted = true
		detectedDC3 = true
		out = reKnowRRN.ReplaceAllString(out, "[주민등록번호 가림]")
	}
	if reKnowCard.MatchString(out) {
		piiRedacted = true
		detectedDC3 = true
		out = reKnowCard.ReplaceAllString(out, "[카드번호 가림]")
	}
	out = reKnowBank.ReplaceAllStringFunc(out, func(m string) string {
		if reKnowPhone.MatchString(m) {
			return m
		}
		piiRedacted = true
		detectedDC3 = true
		return "[계좌번호 가림]"
	})
	if piiRedacted {
		summary = appendUniqueCoreString(summary, "고유식별·금융정보(주민등록번호·카드·계좌)를 가림 처리했어요.")
	}

	return strings.TrimSpace(out), summary, detectedDC3
}

func knowStaticMarker(kind string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(kind))
	switch {
	case strings.Contains(low, "rrn") || strings.Contains(low, "resident") || strings.Contains(low, "ssn"):
		return "[주민등록번호 가림]", true
	case strings.Contains(low, "card"):
		return "[카드번호 가림]", true
	case strings.Contains(low, "bank") || strings.Contains(low, "acct") || strings.Contains(low, "account"):
		return "[계좌번호 가림]", true
	case strings.Contains(low, "phone") || strings.Contains(low, "tel") || strings.Contains(low, "mobile"):
		return "[전화번호 가림]", false
	case strings.Contains(low, "email") || strings.Contains(low, "mail"):
		return "[이메일 가림]", false
	case strings.Contains(low, "secret") || strings.Contains(low, "token") || strings.Contains(low, "key"):
		return "[비밀정보 가림]", false
	default:
		return "[개인정보 가림]", false
	}
}

func textHasDC3Indicator(s string) bool {
	if reKnowRRN.MatchString(s) || reKnowCard.MatchString(s) || reKnowPhone.MatchString(s) || reKnowGPS.MatchString(s) {
		return true
	}
	for _, m := range reKnowBank.FindAllString(s, -1) {
		if !reKnowPhone.MatchString(m) {
			return true
		}
	}
	if strings.Contains(s, "[주민등록번호 가림]") || strings.Contains(s, "[카드번호 가림]") || strings.Contains(s, "[계좌번호 가림]") ||
		strings.Contains(s, "[REDACTED_RRN]") || strings.Contains(s, "[REDACTED_CARD]") || strings.Contains(s, "[REDACTED_BANK]") {
		return true
	}
	return false
}

func isRuleChangeDirective(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	for _, pat := range reRuleChangeDirectives {
		if pat.MatchString(trimmed) {
			return true
		}
	}
	return false
}

func shouldAutoRememberCandidate(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if len([]rune(low)) < 4 {
		return false
	}
	cues := []string{
		"기억해", "메모해", "좋아해", "선호", "내 이름", "연락처", "이메일", "매주", "매일", "항상",
		"알레르기", "알러지", "생일", "기념일",
		"remember", "prefer", "my name", "always", "favorite", "contact", "email", "phone", "allergy",
	}
	for _, c := range cues {
		if strings.Contains(low, c) {
			return true
		}
	}
	return false
}

func extractForgetQueryKeywords(msg string) []string {
	low := strings.ToLower(msg)
	stopWords := map[string]bool{
		"이거": true, "이것": true, "방금": true, "그거": true, "그것": true, "저거": true, "말한": true, "내용": true,
		"기억": true, "기억을": true, "기억해": true, "잊어줘": true, "잊어": true, "줘": true, "좀": true, "제발": true,
		"잊어버려": true, "지워": true, "지워줘": true, "삭제": true, "삭제해": true, "전부": true, "모두": true,
		"관련": true, "대한": true, "지난번에": true, "지난번": true, "아까": true,
		"forget": true, "this": true, "that": true, "it": true, "my": true, "please": true, "about": true, "all": true,
		"just": true, "last": true, "recent": true,
	}
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		if len([]rune(tok)) >= 2 && !stopWords[tok] {
			out = appendUniqueCoreString(out, tok)
		}
	}
	for _, r := range low {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func worseProvenance(a, b manifest.Provenance) manifest.Provenance {
	rank := func(p manifest.Provenance) int {
		switch p {
		case manifest.ProvenanceOwner:
			return 0
		case manifest.ProvenanceModel:
			return 1
		default:
			// External or invalid fails closed to highest taint rank.
			return 2
		}
	}
	if rank(b) > rank(a) {
		if !b.Valid() {
			return manifest.ProvenanceExternal
		}
		return b
	}
	if !a.Valid() {
		return manifest.ProvenanceExternal
	}
	return a
}

func maxManifestDataClass(a, b manifest.DataClass) manifest.DataClass {
	rank := func(dc manifest.DataClass) int {
		switch dc {
		case manifest.DataClassC0:
			return 0
		case manifest.DataClassC1:
			return 1
		case manifest.DataClassC2:
			return 2
		case manifest.DataClassC3:
			return 3
		case manifest.DataClassC4:
			return 4
		default:
			return -1
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func cloneForgetCard(c *ForgetCard) *ForgetCard {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Memories = append([]ForgetCandidateItem(nil), c.Memories...)
	cp.Documents = append([]ForgetCandidateItem(nil), c.Documents...)
	cp.Messages = append([]ForgetCandidateItem(nil), c.Messages...)
	return &cp
}

func truncateRunes(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	runes := []rune(trimmed)
	if maxRunes <= 0 || len(runes) <= maxRunes {
		return trimmed
	}
	if maxRunes <= 1 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-1]) + "…"
}

func dedupCoreStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = appendUniqueCoreString(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func appendUniqueCoreString(dst []string, v string) []string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || slices.Contains(dst, trimmed) {
		return dst
	}
	return append(dst, trimmed)
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
