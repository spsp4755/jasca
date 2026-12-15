import { ScanTools } from "../components/ScanTools";
import FileReview from "../components/FileReview";
import FileHints, { TrivyResult } from "../components/FileHints";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { API_BASE, api, qs, type ApiError } from "../api/client";
import { useApi, useMe } from "../api/hooks";
import { SEVERITIES, type Counts, type Finding, type FindingPage, type Project, type ScanDetail } from "../api/types";
import Button from "../components/Button";
import Empty from "../components/Empty";
import Icon from "../components/Icon";
import PageHeader from "../components/PageHeader";
import SeverityBadge from "../components/SeverityBadge";
import StatusBadge from "../components/StatusBadge";
import Table from "../components/Table";
import Tabs from "../components/Tabs";
import { useToast } from "../components/Toast";
import { SEVERITY_LABEL, SOURCE_LABEL, TARGET_KIND_LABEL, fmtDate, fmtDateTime, fmtNumber } from "../lib/format";
import FindingDrawer from "./FindingDrawer";
import { PkgCell } from "./Home";

const MAX_ROWS = 5000;

/** A scan's findings, page by page (the API caps a page at 200): all it saw, or only what it found new or resolved. */
async function scanFindings(id: number, change: string, signal: AbortSignal) {
  const out: Finding[] = [];
  let cursor: string | undefined;
  do {
    const p = await api.get<FindingPage>(`/scans/${id}/findings${qs({ limit: 200, cursor, change })}`, { signal });
    out.push(...(p.items ?? []));
    cursor = p.next_cursor ?? undefined;
  } while (cursor && out.length < MAX_ROWS);
  return { items: out, truncated: !!cursor };
}

const live = (s?: string) => s === "queued" || s === "running";

export default function Scan() {
  const { id = "" } = useParams();
  const toast = useToast();
  const qc = useQueryClient();
  const q = useApi<ScanDetail>(`/scans/${id}`, { refetchInterval: (query) => (live(query.state.data?.status) ? 3000 : false) });
  const projects = useApi<Project[]>("/projects");
  const s = q.data;
  const project = projects.data?.find((p) => p.id === s?.project_id);
  const me = useMe().data;
  // POST /scans/{id}/cancel: whoever started it, an owner of the project, or an admin (an owner everywhere)
  const canCancel = !!s && !!me && (s.created_by_user === me.id || project?.my_role === "owner");
  const done = s?.status === "done"; // below, source "recheck" is special: a re-evaluation keeps no report and its ref is an internal run marker
  const prevId = s?.diff.previous_scan_id ?? null;
  const [tab, setTab] = useState("new");
  // the server decides what is new and what is gone (the same records its counts come from); nothing to compare with: all
  const change = prevId && tab !== "all" ? tab : "";
  const list = useQuery({ queryKey: ["scan-findings", s?.id, change], enabled: done, queryFn: ({ signal }) => scanFindings(s!.id, change, signal) });
  const [open, setOpen] = useState<Finding | null>(null);
  const cancel = useMutation<unknown, ApiError>({
    mutationFn: () => api.post(`/scans/${id}/cancel`),
    onSuccess: () => { toast("스캔을 취소했습니다.", "ok"); qc.invalidateQueries({ queryKey: [`/scans/${id}`] }); },
    onError: (e) => toast(e.message, "error"),
  });

  if (q.isError) {
    return (
      <>
        <PageHeader title={`스캔 #${id}`} crumbs={[{ label: "프로젝트", to: "/projects" }, { label: `스캔 #${id}` }]} />
        <div className="panel"><Empty icon="alert" title={q.error.status === 404 ? "스캔을 찾을 수 없습니다" : "스캔을 불러오지 못했습니다"}
          description={q.error.status === 404 ? "없는 스캔이거나 이 프로젝트에 접근 권한이 없습니다." : q.error.message} /></div>
      </>
    );
  }

  return (
    <>
      <PageHeader title={s ? s.target_name : `스캔 #${id}`}
        crumbs={[{ label: "프로젝트", to: "/projects" }, ...(project ? [{ label: project.name, to: `/projects/${project.key}/scans` }] : []), { label: `스캔 #${id}` }]}
        description={s && <span className="scan-target"><span className="tag tag-quiet">{TARGET_KIND_LABEL[s.target_kind] ?? s.target_kind}</span><span>스캔 #{s.id} · {SOURCE_LABEL[s.source] ?? s.source} · {fmtDateTime(s.created_at)}</span>{s.ref && s.source !== "recheck" && <span className="mono muted">@ {s.ref}</span>}</span>}
        actions={s && (
          <>
            {live(s.status) && canCancel && <Button variant="danger" loading={cancel.isPending} onClick={() => confirm("이 스캔을 취소할까요?") && cancel.mutate()}>스캔 취소</Button>}
            {s.has_raw && <a className="btn btn-secondary" href={`${API_BASE}/scans/${s.id}/raw`} download><Icon name="fileText" />원본 보고서</a>}
          </>
        )} />

      {s && <TrivyResult summary={s.summary} />}
      {s && <PolicyBanner s={s} />}
      {s?.summary.warnings?.map((w) => <div key={w} className="alert alert-warn" role="status"><Icon name="alert" /><span>{w}</span></div>)}
      {s?.summary.details_expired && <p className="alert alert-warn">보존 기간이 지나 상세 근거와 비교 기록이 삭제됐습니다. 요약만 확인할 수 있습니다.</p>}
      {s && done && !s.summary.details_expired && s.source!=="recheck" && <ScanTools key={"tools-"+s.id} s={s} project={project?.key} />}
      {s?.review && <FileReview key={s.id} review={s.review} />}
      <FileHints hints={s?.summary.file_hints} />
      {s?.summary.notes?.map((n) => <div key={n} className="alert alert-info" role="status"><Icon name="info" /><span>{n}</span></div>)}

      <div className="detail-grid">
        <div className="detail-main">
          <section className="panel" aria-labelledby="h-sum">
            <div className="panel-head"><h2 id="h-sum">요약</h2><span className="panel-meta">스캔이 끝났을 때 이 대상에 열려 있던 결과 전체입니다. 같은 대상의 다른 스캔에서 찾은 것도 셉니다.</span></div>
            <SevTiles c={s?.summary} />
          </section>

          {done && !s?.summary.details_expired && (
            <section className="panel" aria-labelledby="h-diff">
              <div className="panel-head">
                <h2 id="h-diff">{prevId ? "이전 스캔 대비" : "이 스캔의 결과"}</h2>
                <span className="panel-meta">{prevId ? <>같은 대상·형식의 <Link to={`/scans/${prevId}`}>스캔 #{prevId}</Link>과 비교</> : <>{fmtNumber(s.diff.new + s.diff.unchanged)}건 · 같은 대상·형식의 이전 스캔이 없습니다</>}</span>
              </div>
              {prevId && (
                <>
                  <div className="diff-stats">
                    <Stat n={s.diff.new} label="새로 발견" tone={s.diff.new ? "danger" : undefined} />
                    <Stat n={s.diff.fixed} label="이번에 사라짐" tone={s.diff.fixed ? "ok" : undefined} />
                    <Stat n={s.diff.unchanged} label="그대로" />
                  </div>
                  {s.diff.not_covered > 0 && <p className="side-note" style={{ padding: "0 18px 10px" }}>이전 스캔에 있던 {fmtNumber(s.diff.not_covered)}건은 이번 스캔이 검사하지 않은 종류라 그대로 열려 있습니다.</p>}
                  <div className="panel-tabs">
                    <Tabs label="비교 목록" value={tab} onChange={setTab} tabs={[
                      { id: "new", label: "새로 발견", count: s.diff.new },
                      { id: "fixed", label: "사라짐", count: s.diff.fixed },
                      { id: "all", label: "이 스캔의 전체 결과", count: s.diff.new + s.diff.unchanged },
                    ]} />
                  </div>
                </>
              )}
              <div {...(prevId ? { role: "tabpanel", id: `tabpanel-${tab}`, "aria-labelledby": `tab-${tab}` } : {})}>
                {list.data?.truncated && <p className="side-note" style={{ padding: "0 18px 10px" }}>결과가 많아 앞의 {fmtNumber(MAX_ROWS)}건만 보여 줍니다.</p>}
                <Table<Finding> caption="결과" rows={list.data?.items ?? []} rowKey={(f) => f.id} loading={list.isPending} dense onRowClick={setOpen} maxHeight={560}
                  empty={<Empty compact icon={!prevId || tab === "new" ? "shieldCheck" : "inbox"} title={!prevId || tab === "all" ? "이 스캔에는 결과가 없습니다" : tab === "new" ? "새로 발견된 결과가 없습니다" : "사라진 결과가 없습니다"} />}
                  columns={[
                    { key: "sev", header: "심각도", width: 108, render: (f) => <SeverityBadge severity={f.severity} /> },
                    { key: "rule", header: "취약점", render: (f) => (
                      <span className="rule">
                        {f.kind === "vuln" ? <Link to={`/vulns/${encodeURIComponent(f.rule_id)}`} className="mono nw">{f.rule_id}</Link> : <span className="mono">{f.rule_id}</span>}
                        {f.title && <span className="rule-title" title={f.title}>{f.title}</span>}
                      </span>) },
                    { key: "pkg", header: "패키지 · 조치 버전", width: "30%", render: (f) => (f.pkg_name ? <PkgCell name={f.pkg_name} version={f.pkg_version} fixed={f.fixed_version} /> : <span className="mono muted break">{f.location || "—"}</span>) },
                    { key: "status", header: "현재 상태", width: 100, render: (f) => <StatusBadge status={f.status} /> },
                  ]} />
              </div>
            </section>
          )}
        </div>

        <aside className="detail-side">
          <section className="panel" aria-labelledby="h-info">
            <div className="panel-head"><h2 id="h-info">정보</h2></div>
            <div className="panel-body">
              {!s ? <span className="skeleton skeleton-block" style={{ height: 160 }} /> : (
                <dl className="kv kv-tight">
                  <div className="kv-row"><dt>상태</dt><dd><StatusBadge status={s.status} /></dd></div>
                  {project && <div className="kv-row"><dt>프로젝트</dt><dd><Link to={`/projects/${project.key}`}>{project.name}</Link></dd></div>}
                  <div className="kv-row"><dt>방식</dt><dd>{SOURCE_LABEL[s.source] ?? s.source}</dd></div>
                  <div className="kv-row"><dt>형식</dt><dd className="mono">{s.format}</dd></div>
                  {s.summary.os?.name && <div className="kv-row"><dt>OS</dt><dd>{s.summary.os.family} {s.summary.os.name}</dd></div>}
                  {done && !!s.summary.packages && <div className="kv-row"><dt>검사한 패키지</dt><dd className="num">{fmtNumber(s.summary.packages)}개</dd></div>}
                  {done && s.summary.db_updated_at && <div className="kv-row"><dt>검사 기준 DB</dt><dd title="이 스캔을 대조한 취약점 DB가 만들어진 날입니다. 그 뒤에 알려진 취약점은 들어 있지 않습니다.">{fmtDate(s.summary.db_updated_at)} 생성</dd></div>}
                  <div className="kv-row"><dt>올린 주체</dt><dd>{s.created_by || "시스템"}</dd></div>
                  <div className="kv-row"><dt>시작</dt><dd>{fmtDateTime(s.created_at)}</dd></div>
                  <div className="kv-row"><dt>완료</dt><dd>{fmtDateTime(s.finished_at)}</dd></div>
                  {!s.has_raw && done && s.source !== "recheck" && <div className="kv-row"><dt>원본</dt><dd className="muted">{s.summary.raw_withheld ? "비밀값 보호를 위해 저장하지 않음" : "미저장 또는 보존 기간 만료"}</dd></div>}
                </dl>
              )}
            </div>
          </section>
        </aside>
      </div>
      <FindingDrawer scan={change==="fixed"?undefined:s?.id} finding={open} onClose={() => setOpen(null)} />
    </>
  );
}

function PolicyBanner({ s }: { s: ScanDetail }) {
  if (s.status === "failed") return <div className="alert alert-danger" role="alert"><Icon name="alert" /><span><b>스캔 실패</b> · {s.error || "원인을 알 수 없습니다."}</span></div>;
  if (s.status === "canceled") return <div className="alert alert-warn"><Icon name="info" />취소된 스캔입니다.</div>;
  if (live(s.status)) return <div className="alert alert-info" role="status"><span className="spinner" aria-hidden="true" />{s.status === "queued" ? "스캔 대기 중입니다." : "스캔 중입니다."} 끝나면 자동으로 갱신됩니다.</div>;
  if (!s.policy) return null; // nothing was judged (re-evaluations): no banner beats an empty one
  if (s.policy.disabled) return <div className="alert alert-info"><Icon name="info" /><span><b>정책 사용 안 함</b> · 이 프로젝트는 정책을 쓰지 않아 이 스캔을 판정하지 않았습니다.</span></div>;
  return s.policy.passed ? (
    <div className="policy-banner policy-banner-pass"><Icon name="shieldCheck" size={20} /><div><b>정책 통과</b><p>프로젝트 정책의 기준을 넘는 결과가 없습니다.</p></div></div>
  ) : (
    <div className="policy-banner policy-banner-fail" role="alert">
      <Icon name="alert" size={20} />
      <div>
        <b>정책 실패</b>
        <ul>{(s.policy.reasons?.length ? s.policy.reasons : [s.policy.error || "사유가 기록되지 않았습니다."]).map((r, i) => <li key={i}>{r}</li>)}</ul>
      </div>
    </div>
  );
}

function SevTiles({ c }: { c?: Partial<Counts> }) {
  return (
    <ul className="sev-tiles">
      {SEVERITIES.map((sev) => {
        const n = c ? c[sev.toLowerCase() as keyof Counts] ?? 0 : undefined;
        return (
          <li key={sev} className={n === 0 ? "is-zero" : undefined}>
            <span className="risk-label"><span className={`sev-dot dot-${sev.toLowerCase()}`} aria-hidden="true" />{SEVERITY_LABEL[sev]}</span>
            <span className="risk-n num">{n === undefined ? "–" : fmtNumber(n)}</span>
          </li>
        );
      })}
    </ul>
  );
}

function Stat({ n, label, tone }: { n: number; label: string; tone?: "danger" | "ok" }) {
  return <div className={`stat${tone ? ` stat-${tone}` : ""}`}><span className="stat-n num">{fmtNumber(n)}</span><span className="stat-label">{label}</span></div>;
}
