-- Finding IDs are stable across versions. Keep per-scan observations for reports.
alter table scan_findings add column observed_version text, add column observed_fix text, add column observed_severity text;
create table scan_assessments (
 id bigserial primary key, scan_id bigint not null, finding_id bigint not null,
 state text not null check (state in ('in_triage','exploitable','not_affected','false_positive','resolved')),
 reason text not null, author_id bigint references users on delete set null,
 created_at timestamptz not null default now(),
 foreign key(scan_id,finding_id) references scan_findings on delete cascade
);
create index scan_assessments_latest on scan_assessments(scan_id,finding_id,id desc);
