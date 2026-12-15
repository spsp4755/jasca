-- Distinguish scanner evidence from supplied declarations in exported inventories.
alter table packages add column evidence_source text not null default 'unknown';
