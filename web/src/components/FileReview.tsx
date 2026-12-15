import { useState } from "react";
import type { ScanReview } from "../api/types";
import Tabs from "./Tabs";
import "../styles/review.css";

const groups = [
  ["integrity", "무결성", ["hash", "verified"]],
  ["inventory", "SBOM 대조", ["version_diff", "file_only", "sbom_only"]],
  ["secrets", "비밀정보", ["secret", "certificate"]],
  ["permissions", "권한·실행", ["permission", "runtime"]],
  ["hosts", "통신 주소", ["network", "internal"]],
  ["licenses", "라이선스", ["license_review", "license", "license_text"]],
  ["artifacts", "실행 파일·확장", ["binary", "library", "artifact", "plugin"]],
  ["packages", "구성 요소", ["package"]],
  ["gaps", "검사 범위", ["gap", "excluded"]],
  ["files", "파일 경로", ["file"]],
] as const;
const labels: Record<string, string> = {
  version_diff: "버전 차이",
  file_only: "파일에만",
  sbom_only: "SBOM에만",
  hash: "정책 실패",
  verified: "일치",
  secret: "비밀값 검토",
  certificate: "인증서",
  permission: "검토",
  runtime: "실행 설정",
  network: "미등록",
  internal: "내부",
  license: "선언",
  license_text: "본문 추정",
  license_review: "검토 대상",
  artifact: "메타데이터",
  binary: "실행 형식",
  library: "라이브러리",
  plugin: "확장",
  package: "패키지",
  gap: "미확인",
  excluded: "설정 제외",
  file: "SHA-256",
};

const scopes: Record<string, string> = {
  checked: "분석 완료",
  partial: "부분 분석",
  unsupported: "미지원",
  excluded: "제외",
  failed: "실패",
};
const confidence: Record<string, string> = {
  secret: "탐지 단서",
  network: "패턴 일치",
  permission: "검토 단서",
  license_text: "본문 추정",
  hash: "해시 대조",
  binary: "헤더 식별",
};

export default function FileReview({ review: r }: { review: ScanReview }) {
  const tabs = groups
    .map(([id, label, kinds]) => ({
      id: "review-" + id,
      label,
      kinds: kinds as readonly string[],
      count: kinds.reduce((n, k) => n + (r.counts[k] || 0), 0),
    }))
    .filter((t) => t.count);
  const [tab, select] = useState(tabs[0]?.id);
  const [query, search] = useState("");
  const [limit, show] = useState(10);
  const [status, setStatus] = useState("");
  const current = tabs.find((t) => t.id === tab);
  const q = query.trim().toLowerCase();
  const rows =
    current?.kinds.flatMap((k) =>
      r.items.filter(
        (i) =>
          i.kind === k &&
          (k !== "file" || !status || status === i.detail) &&
          [i.path, i.detail, i.value, labels[k]].some((v) => v?.toLowerCase().includes(q)),
      ),
    ) ?? [];
  return (
    <section className="panel file-review" aria-label="파일 분석">
      <header>
        <h2>파일 분석</h2>
        <span>
          {r.files ? (
            <>
              파일 {r.files.toLocaleString()}개 · 추가 텍스트 검사 {r.text.toLocaleString()}개 · 검사 누락 {r.skipped}건 ·
              의존성 미확정 {r.unknown}건
            </>
          ) : (
            "원본 이미지 해시와 Trivy 분석 결과"
          )}
        </span>
      </header>
      {r.file_coverage && r.files > 0 && (
        <div className="scope-box">
          <div className="scope-top">
            <strong>파일별 분석 범위</strong>
            <span>내용 분석 기준 · 취약점 판정과 별개</span>
          </div>
          <div className="scope-bar" aria-hidden="true">
            {Object.keys(scopes).map((k) => (
              <span
                key={k}
                className={"scope-" + k}
                style={{ width: (100 * (r.file_coverage?.[k] || 0)) / r.files + "%" }}
              />
            ))}
          </div>
          <div className="scope-legend">
            {Object.entries(scopes).map(([k, label]) => {
              const count = r.file_coverage?.[k] || 0;
              return (
                <button
                  key={k}
                  type="button"
                  disabled={!count}
                  aria-pressed={tab === "review-files" && status === k}
                  onClick={() => {
                    select("review-files");
                    setStatus(k === status ? "" : k);
                    show(10);
                    search("");
                  }}
                >
                  <i className={"scope-" + k} />
                  {label} <b>{count.toLocaleString()}</b> <small>{((100 * count) / r.files).toFixed(1)}%</small>
                </button>
              );
            })}
          </div>
        </div>
      )}
      {r.inventory && (
        <div className="inventory-note">
          <strong>SBOM 교차 검증</strong>
          <span>
            일치 {r.inventory.matched} · 버전 차이 {r.inventory.different} · 파일에만 {r.inventory.file_only} · SBOM에만{" "}
            {r.inventory.declared_only} · 미확인 {r.inventory.unknown}
          </span>
          <p>
            동봉한 목록과 경로가 확인된 파일의 패키지 이름·버전을 비교합니다. 단독 SBOM은 설치 여부를 확인할 수 없습니다.
          </p>
        </div>
      )}
      <div className="review-digest">
        <b>원본 SHA-256</b>
        <code>{r.sha256}</code>
      </div>
      {!!r.counts.hash && (
        <p className="review-block">파일 무결성 정책 위반 {r.counts.hash}건 · 무결성 항목에서 파일명을 확인하세요.</p>
      )}
      {!!r.hidden && (
        <p>저장 한도로 상세 항목 {r.hidden.toLocaleString()}건을 생략했습니다. 검색은 저장된 항목에 적용됩니다.</p>
      )}
      {current && (
        <>
          <Tabs
            tabs={tabs}
            value={current.id}
            onChange={(id) => {
              select(id);
              setStatus("");
              search("");
              show(10);
            }}
            label="파일 분석 유형"
          />
          <div role="tabpanel" id={"tabpanel-" + current.id} aria-labelledby={"tab-" + current.id}>
            <div className="review-search">
              <input
                type="search"
                className="input"
                aria-label="분석 항목 검색"
                placeholder="파일 경로 또는 내용 검색"
                value={query}
                onChange={(e) => {
                  search(e.target.value);
                  show(10);
                }}
              />
              {status && (
                <button className="btn btn-secondary btn-sm" onClick={() => setStatus("")}>
                  {scopes[status]} 필터 해제 ×
                </button>
              )}
              <span>{rows.length.toLocaleString()}건 검색 결과</span>
            </div>
            {current.id === "review-hosts" && (
              <p>코드와 설정에서 참조한 주소입니다. 실제 요청 여부는 확인하지 않았습니다.</p>
            )}
            {current.id === "review-licenses" && (
              <p>선언과 본문에서 찾은 단서입니다. 복수 라이선스의 선택 조건은 원문을 확인하세요.</p>
            )}
            {rows.slice(0, limit).map((i, n) => (
              <div className="review-row" key={n}>
                <span className={"review-type review-" + i.kind}>
                  {i.kind === "file" ? scopes[i.detail || ""] || labels.file : labels[i.kind]}
                </span>
                <div>
                  <strong>{i.value}</strong>
                  {confidence[i.kind] && <small className="confidence">{confidence[i.kind]}</small>}
                  {i.detail && i.kind !== "file" && <p>{i.detail}</p>}
                </div>
                <code dir="auto">
                  {i.path || "경로 정보 없음"}
                  {i.line ? " · " + i.line + "행" : ""}
                </code>
              </div>
            ))}
            {!rows.length && <p>일치하는 항목이 없습니다.</p>}
            {rows.length > limit && (
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => show(limit + 30)}>
                더 보기 · {rows.length - limit}건 남음
              </button>
            )}
          </div>
        </>
      )}
    </section>
  );
}
