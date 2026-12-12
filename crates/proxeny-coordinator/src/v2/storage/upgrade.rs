//! Upgrade the pre-sidecar v2 schema under the deployment lock and boot transaction.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::v2) enum SchemaUpgrade {
    Current,
    RebuildCheckpointWitnesses,
}

fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)",
        [table, column],
        |r| r.get(0),
    )?)
}

pub(in crate::v2) fn upgrade(db: &Connection) -> Result<SchemaUpgrade> {
    if !has_column(db, "v2_polls", "persona_pk_hash")? {
        db.execute_batch(
            "ALTER TABLE v2_polls ADD COLUMN persona_pk_hash TEXT;
            CREATE INDEX v2_poll_author ON v2_polls(epoch, persona_pk_hash);",
        )?;
    }
    if !has_column(db, "v2_checkpoints", "created_at")? {
        if !has_column(db, "v2_meta", "last_seal_at")? {
            db.execute("ALTER TABLE v2_meta ADD COLUMN last_seal_at INTEGER", [])?;
        }
        if !has_column(db, "v2_meta", "last_signed_at")? {
            db.execute("ALTER TABLE v2_meta ADD COLUMN last_signed_at INTEGER", [])?;
        }
        if !has_column(db, "v2_meta", "control_seq")? {
            db.execute_batch("ALTER TABLE v2_meta ADD COLUMN control_seq INTEGER NOT NULL DEFAULT 0 CHECK(control_seq >= 0);
                UPDATE v2_meta SET last_signed_at=last_signed_at-last_signed_at%60;
                ALTER TABLE v2_direct_admits RENAME TO prior_direct_admits;")?;
            db.execute_batch(SCHEMA)?;
            db.execute_batch(
                "INSERT INTO v2_direct_admits SELECT handoff_key_hash, epoch, wrapped_board_key,
                expires_at + (60 - expires_at % 60) % 60 FROM prior_direct_admits;
                DROP TABLE prior_direct_admits;",
            )?;
        }
        relax_poll_author(db)?;
        // Ensure newer additive v2 tables & columns exist on existing databases.
        db.execute_batch(SCHEMA)?;
        ensure_additive_columns(db)?;
        return Ok(SchemaUpgrade::Current);
    }

    // Only public columns are copied out of the old metadata row.
    db.execute_batch(include_str!("upgrade_prepare.sql"))?;
    db.execute_batch(SCHEMA)?;
    db.execute_batch(include_str!("upgrade_copy.sql"))?;
    relax_poll_author(db)?;
    ensure_additive_columns(db)?;
    Ok(SchemaUpgrade::RebuildCheckpointWitnesses)
}

fn ensure_additive_columns(db: &Connection) -> Result<()> {
    // Drop transient per-claim counter table if present so no durable per-persona activity log remains.
    db.execute("DROP TABLE IF EXISTS v2_claim_writes", [])?;
    if !has_column(db, "v2_intros", "req_key_wrap")? {
        db.execute_batch(
            "ALTER TABLE v2_intros ADD COLUMN req_key_wrap BLOB;
             ALTER TABLE v2_intros ADD COLUMN resp_key_wrap BLOB;",
        )?;
    }
    if !has_column(db, "v2_board_posts", "submission_route")? {
        // Leave pre-upgrade rows NULL (unlabeled legacy rows) so existing anonymous content stays readable.
        db.execute(
            "ALTER TABLE v2_board_posts ADD COLUMN submission_route TEXT CHECK(submission_route IS NULL OR submission_route IN ('named', 'anonymous'))",
            [],
        )?;
    }
    if !has_column(db, "v2_responses", "submission_route")? {
        db.execute(
            "ALTER TABLE v2_responses ADD COLUMN submission_route TEXT CHECK(submission_route IS NULL OR submission_route IN ('named', 'anonymous'))",
            [],
        )?;
    }
    relax_submission_route(db, "v2_board_posts")?;
    relax_submission_route(db, "v2_responses")?;
    Ok(())
}

fn relax_submission_route(db: &Connection, table: &str) -> Result<()> {
    let required: bool = db.query_row(
        "SELECT [notnull] FROM pragma_table_info(?) WHERE name='submission_route'",
        [table],
        |row| row.get(0),
    )?;
    if required {
        let prior = format!("prior_{table}");
        db.execute(&format!("ALTER TABLE {table} RENAME TO {prior}"), [])?;
        db.execute_batch(SCHEMA)?;
        // Backfilled pre-upgrade rows under NOT NULL DEFAULT 'named' are indistinguishable from
        // rows written during that window, so clear 'named' to NULL while preserving 'anonymous'.
        db.execute(
            &format!(
                "INSERT INTO {table}(epoch, object_id, target_hash, ciphertext, created_at, submission_route)
                 SELECT epoch, object_id, target_hash, ciphertext, created_at,
                        CASE WHEN submission_route='anonymous' THEN 'anonymous' ELSE NULL END
                 FROM {prior}"
            ),
            [],
        )?;
        db.execute(&format!("DROP TABLE {prior}"), [])?;
    }
    Ok(())
}

fn relax_poll_author(db: &Connection) -> Result<()> {
    let required: bool = db.query_row(
        "SELECT [notnull] FROM pragma_table_info('v2_polls') WHERE name='persona_pk_hash'",
        [],
        |row| row.get(0),
    )?;
    if required {
        // Rebuild the dependent table too, keeping foreign-key enforcement on throughout.
        db.execute_batch(
            "ALTER TABLE v2_poll_votes RENAME TO prior_poll_votes;
            ALTER TABLE v2_polls RENAME TO prior_polls;
            DROP INDEX v2_poll_author;
            DROP INDEX v2_poll_id;",
        )?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(
            "INSERT INTO v2_polls SELECT * FROM prior_polls;
            INSERT INTO v2_poll_votes SELECT * FROM prior_poll_votes;
            DROP TABLE prior_poll_votes;
            DROP TABLE prior_polls;",
        )?;
    }
    Ok(())
}
