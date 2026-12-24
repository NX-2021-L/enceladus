ENC-TSK-B90 Neo4j Migrations

Cypher migration files for the Enceladus governed graph on Neo4j AuraDB.

Migrations are numbered sequentially (`NNN-description.cypher`). Each file is
idempotent (`IF NOT EXISTS` / `MERGE`) so re-running is safe.

There are two AuraDB instances, not one: `enceladus-prod` (2447873d, us-east-1) behind the prod Lambdas, which resolve
`NEO4J_SECRET_NAME=enceladus/neo4j/auradb-credentials`, and `enceladus-gamma` (47125c8e) behind the gamma Lambdas, which resolve
`enceladus/neo4j/auradb-credentials-gamma`. (An earlier version of this file said one shared instance backed both; that was true
once and is not any more.) Check which secret a migration run uses before you run it: the secret decides which instance changes.
Apply migrations with care and confirm a recent `enceladus-neo4j-backup` S3 snapshot of that instance's plane exists before running.

## Running a migration

Two supported paths:

1. Via the `backfill_graph.py` helper (recommended; reuses the existing
   Secrets Manager and Neo4j driver plumbing):

   ```bash
   AWS_PROFILE=product-lead \
   NEO4J_SECRET_NAME=enceladus/neo4j/auradb-credentials \
   python3 tools/backfill_graph.py --region us-west-2 \
     --run-migration tools/neo4j-migrations/001-hnsw-vector-indexes-governed-records.cypher
   ```

2. Directly via `cypher-shell` / Aura Browser by pasting the file contents.

After running a migration, capture the `SHOW VECTOR INDEXES` (or equivalent)
introspection output and attach it to the originating tracker task's
`live_validation_evidence` field.

## 003 - fulltext over title, intent, description (ENC-TSK-S05 / ENC-TSK-S06)

`003-fulltext-governed-records-fields.cypher` creates the sibling fulltext index
`governed_record_text_ft` (`IF NOT EXISTS`) over `title`, `intent` and
`description` on the same labels as 002. It does not drop or replace the
title-only `governed_record_title_ft`. Prerequisite: `graph_sync` projects
`intent`/`description` (ENC-TSK-S05) and the node backfill has run. Run:

```bash
AWS_PROFILE=product-lead \
NEO4J_SECRET_NAME=enceladus/neo4j/auradb-credentials \
python3 tools/backfill_graph.py --region us-west-2 \
  --run-migration tools/neo4j-migrations/003-fulltext-governed-records-fields.cypher
```

## Governance

This directory is not under a registered component in the component registry
(ENC-FTR-041). Tasks that author or execute migrations should tag
`comp-neo4j-backup` as the semantic Neo4j-schema steward, or `comp-graph-sync`
when the migration is paired with a `graph_sync` Lambda change.
