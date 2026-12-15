import type { ScanDetail } from "../api/types";

export function TrivyResult({ summary }: { summary: ScanDetail["summary"] }) {
  const n = summary.trivy_vulns;
  if (summary.coverage === "disabled") return <strong>취약점 검사가 꺼져 있습니다.</strong>;
  if (summary.coverage === "unknown") return <strong>분석 불가 · 취약점과 대조할 패키지를 식별하지 못했습니다.</strong>;
  if (n == null) return null;
  if (summary.coverage === "partial") return <strong>부분 검사 · 확인한 범위의 Trivy 취약점 {n.toLocaleString()}건</strong>;
  return <strong>이번 파일에서 Trivy가 {n > 0 ? `취약점 ${n.toLocaleString()}건을 탐지했습니다.` : "검사한 범위에서 알려진 취약점을 찾지 못했습니다."}</strong>;
}

export default function FileHints({ hints }: { hints: ScanDetail["summary"]["file_hints"] }) {
  if (!hints?.length) return null;
  return (
    <details className="panel" open={hints.length <= 3} style={{ padding: "1rem", overflowWrap: "anywhere" }}>
      <summary style={{ cursor: "pointer" }}><strong>코드 검토 {hints.length}건</strong></summary>
      <p className="muted">패턴 일치로 찾은 구문입니다. 실제 통신이나 실행 여부는 확인하지 않았으며 취약점 수와 정책 판정에서 제외됩니다.</p>
      <ul>
        {hints.map((h, i) => <li key={i}><code>{h.path}{h.line ? `:${h.line}` : ""}</code> {h.message}</li>)}
      </ul>
    </details>
  );
}
