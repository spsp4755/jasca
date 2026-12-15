import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation } from "@tanstack/react-query";
import { API_BASE, api } from "../api/client";
import { useApi } from "../api/hooks";
import type { ScanDetail, ScanPage, IntelStatus, TrivyStatus } from "../api/types";
import { fmtDateTime, fmtDate } from "../lib/format";
import "../styles/assurance.css";

const changeNames = { added: "신규", retained: "잔존", absent: "이번에 미검출" };
type Change = keyof typeof changeNames;
type Comparison = {
  partial: boolean;
  counts: Partial<Record<Change, number>>;
  items: { change: Change; rule: string; package: string; path: string; before: string; after: string; fix: string }[];
};

export function ScanTools({ s, project }: { s: ScanDetail; project?: string }) {
  const [base, setBase] = useState("");
  const [open, toggle] = useState(false);
  const [filter, setFilter] = useState<Change | null>(null);
  const path = "/scans/" + s.id;
  const choices = useApi<ScanPage>(
    open && project ? "/projects/" + project + "/scans?target_id=" + s.target_id + "&limit=200" : null,
  );
  const earlier =
    choices.data?.items?.filter(
      (t) =>
        !t.summary.details_expired &&
        t.id !== s.id &&
        t.status === "done" &&
        t.format === s.format &&
        t.source !== "recheck" &&
        t.finished_at &&
        s.finished_at &&
        Date.parse(t.finished_at) < Date.parse(s.finished_at),
    ) || [];
  const q = useApi<Comparison>(open && base ? path + "/compare?base=" + base : null);
  const exportURL = API_BASE + path + "/export?format=";
  const results = q.data;
  const active = filter ?? (Object.keys(changeNames) as Change[]).find((k) => results?.counts[k]) ?? "added";
  return (
    <section className="panel scan-tools" aria-label="검사 활용">
      <div className="tool-line">
        <strong>검사 자료</strong>
        {!!s.summary.packages && (
          <a className="btn btn-secondary btn-sm" href={exportURL + "sbom"} download>
            SBOM · CycloneDX
          </a>
        )}
        <a className="btn btn-secondary btn-sm" href={exportURL + "vex"} download>
          VEX · 영향 판단
        </a>
        <a className="btn btn-secondary btn-sm" href={exportURL + "xlsx"} download>
          Excel
        </a>
        <a className="btn btn-secondary btn-sm" href={exportURL + "print"} target="_blank" rel="noopener">
          인쇄 · PDF 저장
        </a>
        {project && (
          <Link className="btn btn-secondary btn-sm" to={"/projects/" + project + "/fixes?target_id=" + s.target_id}>
            현재 조치 권장 버전
          </Link>
        )}
        {project && (
          <button className="btn btn-secondary btn-sm compare-toggle" aria-expanded={open} onClick={() => toggle(!open)}>
            {open ? "비교 닫기" : "버전 비교"}
          </button>
        )}
      </div>
      {open && (
        <div className="compare-box">
          <label>
            비교 기준{" "}
            <select
              aria-label="비교 기준"
              className="input"
              value={base}
              onChange={(e) => {
                setBase(e.target.value);
                setFilter(null);
              }}
            >
              <option value="">
                {choices.isLoading
                  ? "기록 조회 중"
                  : earlier.length
                    ? "이전 검사를 선택하세요"
                    : "비교할 이전 검사가 없습니다"}
              </option>
              {earlier.map((t) => (
                <option key={t.id} value={t.id}>
                  #{t.id} · {t.ref || "버전 미지정"} · {fmtDateTime(t.finished_at)}
                </option>
              ))}
            </select>
          </label>
          {choices.data?.next_before && <small>최근 200개 기록에서 같은 형식의 이전 검사를 표시합니다.</small>}
          {(choices.error || q.error) && <p role="alert">{(choices.error || q.error)?.message}</p>}
          {q.isLoading && <p role="status">두 검사 결과를 비교하고 있습니다.</p>}
          {results && (
            <>
              <div className="change-strip">
                {(Object.keys(changeNames) as Change[]).map((key) => (
                  <button key={key} aria-pressed={active === key} onClick={() => setFilter(key)}>
                    {changeNames[key]} <b>{results.counts[key] || 0}</b>
                  </button>
                ))}
              </div>
              <p className="muted">
                {results.partial && "검사 범위가 제한된 기록이 있습니다. "}미검출은 해결 여부를 보장하지 않습니다. 비교
                기준과 현재 검사의 DB, 설정을 함께 확인하세요.
              </p>
              {results.items
                .filter((x) => x.change === active)
                .map((x, i) => (
                  <div className="compare-item" key={i}>
                    <b>{x.rule}</b>
                    <span>
                      {x.package} {x.before || "—"} → {x.after || "—"}
                      {x.fix && <small>수정 버전 {x.fix}</small>}
                    </span>
                    <code>{x.path}</code>
                  </div>
                ))}
              {!results.counts[active] && <p>해당 항목이 없습니다.</p>}
              {(results.counts[active] || 0) > 200 && <p>유형별 최대 200건까지 표시합니다.</p>}
            </>
          )}
        </div>
      )}
    </section>
  );
}

const states: Record<string, string> = {
  in_triage: "검토 중",
  exploitable: "영향 있음",
  not_affected: "영향 없음",
  false_positive: "오탐 판단",
  resolved: "해결 확인",
};
type Entry = { state: string; reason: string; author: string; created_at: string };
export function Impact({ scan, finding, edit }: { scan: number; finding: number; edit: boolean }) {
  const path = "/scans/" + scan + "/impact";
  const q = useApi<Entry[]>(path + "?finding=" + finding, { staleTime: 0 });
  const [reason, write] = useState("");
  const [state, choose] = useState("in_triage");
  const save = useMutation({
    mutationFn: () => api.post(path, { finding, state, reason }),
    onSuccess: () => {
      write("");
      void q.refetch();
    },
  });
  return (
    <details className="impact-box">
      <summary>영향 판단 · VEX　{states[q.data?.[0]?.state || "in_triage"]}</summary>
      <p className="muted">검사 #{scan}의 판단입니다. 오탐 제외는 별도 예외 승인이 필요합니다.</p>
      {edit && (
        <>
          <select className="input" aria-label="영향 상태" value={state} onChange={(e) => choose(e.target.value)}>
            {Object.entries(states).map(([key, label]) => (
              <option value={key} key={key}>
                {label}
              </option>
            ))}
          </select>
          <textarea
            className="input"
            aria-label="판단 근거"
            placeholder="검토한 코드 경로나 영향 여부의 근거를 입력하세요. 비밀값은 제외하세요."
            rows={3}
            maxLength={2000}
            value={reason}
            onChange={(e) => write(e.target.value)}
          />
          <button
            className="btn btn-primary btn-sm"
            disabled={!reason.trim() || save.isPending}
            onClick={() => save.mutate()}
          >
            판단 기록
          </button>
        </>
      )}
      {(q.error || save.error) && <p role="alert">{(q.error || save.error)?.message}</p>}
      {q.data?.map((e, i) => (
        <div className="impact-event" key={i}>
          <b>{states[e.state]}</b> · {e.author} · {fmtDateTime(e.created_at)}
          <p>{e.reason}</p>
        </div>
      ))}
      {q.data?.length === 50 && <small>최근 50건을 표시합니다.</small>}
    </details>
  );
}

export function EngineStatus() {
  const db = useApi<TrivyStatus>("/admin/trivy", { refetchInterval: 60000 });
  const intel = useApi<IntelStatus>("/admin/intel", { refetchInterval: 60000 });
  const d = db.data;
  if (db.error || intel.error)
    return (
      <p role="alert">
        검사 데이터 상태를 불러오지 못했습니다. <Link to="/admin/trivy">관리 화면</Link>
      </p>
    );
  if (!d || !intel.data) return null;
  const items: [string, string | null, boolean][] = [
    ["취약점 DB", d.updated_at, !!d.next_update && Date.parse(d.next_update) < Date.now()],
    ["Java DB", d.java_db?.updated_at ?? null, false],
    ["KEV", intel.data.kev.date, false],
    ["EPSS", intel.data.epss.date, false],
  ];
  return (
    <section className="panel engine-strip" aria-label="검사 엔진 및 데이터 기준일">
      <Link to="/admin/trivy">
        <b>Trivy {d.trivy_version || "상태 확인"}</b>
        <small>{d.scanners.join(" · ") || "검사 설정 확인"} ↗</small>
      </Link>
      {items.map(([title, date, due]) => (
        <div key={title}>
          <span>{title}</span>
          <b className={!date || due ? "late" : ""}>
            {date ? fmtDate(date) : "미등록"}
            {due ? " · 갱신 예정일 경과" : ""}
          </b>
        </div>
      ))}
    </section>
  );
}
