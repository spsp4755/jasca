-- Keep bounded evidence out of the scan list and dashboard queries.
alter table scans add column file_review jsonb;
