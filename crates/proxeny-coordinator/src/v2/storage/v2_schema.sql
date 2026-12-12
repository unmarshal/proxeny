CREATE TABLE IF NOT EXISTS v2_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    deployment_id TEXT NOT NULL, origin TEXT NOT NULL,
    genesis_json TEXT NOT NULL,
    append_freeze_reason TEXT NOT NULL CHECK (append_freeze_reason IN ('active','backup_restore','witness_transition')),
    highest_signed_tree_size INTEGER NOT NULL DEFAULT 0,
    control_seq INTEGER NOT NULL DEFAULT 0 CHECK(control_seq >= 0),
    frozen_tree_size INTEGER,
    last_seal_at INTEGER,
    last_signed_at INTEGER,
    restore_mode TEXT NOT NULL DEFAULT 'reseed' CHECK(restore_mode IN ('reseed','migration_import'))
) STRICT;
CREATE TABLE IF NOT EXISTS v2_restore_floors (tree_size TEXT NOT NULL, root_hash TEXT NOT NULL, PRIMARY KEY(tree_size, root_hash)) STRICT;
CREATE TABLE IF NOT EXISTS v2_blobs (digest TEXT PRIMARY KEY, body BLOB NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS v2_state_log (
    log_seq INTEGER PRIMARY KEY, leaf_class INTEGER NOT NULL, leaf_hash TEXT NOT NULL,
    raw_leaf BLOB NOT NULL, aux_json TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS v2_checkpoints (
    tree_size INTEGER PRIMARY KEY, root_hash TEXT NOT NULL, signed_note TEXT NOT NULL,
    cosign_count INTEGER NOT NULL, witnesses_json TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS v2_witnessed ON v2_checkpoints(tree_size)
    WHERE cosign_count >= CAST(json_extract(witnesses_json,'$.threshold_k') AS INTEGER);
CREATE TABLE IF NOT EXISTS v2_seen_pow (pow_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS v2_pow_expiry ON v2_seen_pow(expires_at);
CREATE TABLE IF NOT EXISTS v2_pending_joins (
    epoch INTEGER NOT NULL, link_tag_l TEXT NOT NULL, commitment_c TEXT NOT NULL, record_json TEXT NOT NULL,
    PRIMARY KEY(epoch,link_tag_l), UNIQUE(epoch,commitment_c)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_wraps (
    epoch INTEGER NOT NULL, claim_seq INTEGER NOT NULL,
    wrapper_role TEXT NOT NULL CHECK (wrapper_role IN ('admin','member')),
    record_json TEXT NOT NULL, record_digest TEXT NOT NULL,
    PRIMARY KEY(epoch,claim_seq)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_wrap_nullifiers (epoch INTEGER NOT NULL,nullifier TEXT NOT NULL,PRIMARY KEY(epoch,nullifier)) STRICT;
CREATE TABLE IF NOT EXISTS v2_wrap_admin_nonces (epoch INTEGER NOT NULL,nonce_hex TEXT NOT NULL,PRIMARY KEY(epoch,nonce_hex)) STRICT;
CREATE TABLE IF NOT EXISTS v2_invites (
    code_hash TEXT PRIMARY KEY, e_mint INTEGER NOT NULL, valid_epochs INTEGER NOT NULL, wrapped_board_key BLOB,
    claim_state TEXT NOT NULL DEFAULT 'unclaimed' CHECK(claim_state IN ('unclaimed','claimed','erased')),
    claimed_directory_id TEXT, claimed_cert_digest TEXT,
    expires_at INTEGER CHECK(expires_at % 60 = 0),
    CHECK ((claim_state = 'erased') = (wrapped_board_key IS NULL)),
    CHECK (claim_state != 'claimed' OR
        (expires_at IS NOT NULL AND claimed_directory_id IS NOT NULL AND claimed_cert_digest IS NOT NULL))
) STRICT;
CREATE TABLE IF NOT EXISTS v2_direct_admits (
    handoff_key_hash TEXT PRIMARY KEY, epoch INTEGER NOT NULL, wrapped_board_key BLOB NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at % 60 = 0)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_migration_wraps (
    epoch INTEGER NOT NULL, handoff_key_hash TEXT NOT NULL, wrapped_board_key BLOB NOT NULL,
    expires_at INTEGER NOT NULL, PRIMARY KEY(epoch,handoff_key_hash)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_board_posts (
    epoch INTEGER NOT NULL, object_id TEXT NOT NULL, target_hash TEXT,
    ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    submission_route TEXT NOT NULL DEFAULT 'named' CHECK(submission_route IN ('named', 'anonymous')),
    PRIMARY KEY(epoch,object_id)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_board_comments (
    epoch INTEGER NOT NULL, object_id TEXT NOT NULL, target_hash TEXT,
    ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    PRIMARY KEY(epoch,object_id)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_responses (
    epoch INTEGER NOT NULL, object_id TEXT NOT NULL, target_hash TEXT,
    ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    submission_route TEXT NOT NULL DEFAULT 'named' CHECK(submission_route IN ('named', 'anonymous')),
    PRIMARY KEY(epoch,object_id)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_mailbox (
    epoch INTEGER NOT NULL, object_id TEXT NOT NULL, target_hash TEXT,
    ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    PRIMARY KEY(epoch,object_id)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_polls (
    epoch INTEGER NOT NULL, object_id TEXT NOT NULL, target_hash TEXT,
    ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    persona_pk_hash TEXT,
    PRIMARY KEY(epoch,object_id)
) STRICT;
CREATE INDEX IF NOT EXISTS v2_poll_author ON v2_polls(epoch, persona_pk_hash);
CREATE UNIQUE INDEX IF NOT EXISTS v2_poll_id ON v2_polls(object_id);
CREATE TABLE IF NOT EXISTS v2_poll_votes (
    epoch INTEGER NOT NULL, poll_id TEXT NOT NULL, nullifier TEXT NOT NULL,
    record_json TEXT NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    PRIMARY KEY(epoch,poll_id,nullifier),
    FOREIGN KEY(epoch,poll_id) REFERENCES v2_polls(epoch,object_id)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_content_nullifiers (
    epoch INTEGER NOT NULL, scope TEXT NOT NULL, nullifier TEXT NOT NULL, created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    PRIMARY KEY(epoch,scope,nullifier)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_claim_writes (
    epoch INTEGER NOT NULL,
    kind TEXT NOT NULL,
    claim_seq INTEGER NOT NULL,
    write_count INTEGER NOT NULL CHECK(write_count >= 0),
    PRIMARY KEY(epoch, kind, claim_seq)
) STRICT;
CREATE TABLE IF NOT EXISTS v2_intros (
    epoch INTEGER NOT NULL,
    hid TEXT NOT NULL,
    req_pk TEXT NOT NULL,
    resp_pk TEXT NOT NULL,
    req_pkg_hash TEXT,
    resp_pkg_hash TEXT,
    req_ciphertext BLOB,
    resp_ciphertext BLOB,
    req_key_wrap BLOB,
    resp_key_wrap BLOB,
    req_accepted INTEGER NOT NULL DEFAULT 0 CHECK(req_accepted IN (0, 1)),
    resp_accepted INTEGER NOT NULL DEFAULT 0 CHECK(resp_accepted IN (0, 1)),
    committed INTEGER NOT NULL DEFAULT 0 CHECK(committed IN (0, 1)),
    req_acked INTEGER NOT NULL DEFAULT 0 CHECK(req_acked IN (0, 1)),
    resp_acked INTEGER NOT NULL DEFAULT 0 CHECK(resp_acked IN (0, 1)),
    created_at INTEGER NOT NULL CHECK(created_at % 60 = 0),
    PRIMARY KEY(epoch,hid)
) STRICT;
CREATE INDEX IF NOT EXISTS v2_intros_req ON v2_intros(epoch, req_pk);
CREATE INDEX IF NOT EXISTS v2_intros_resp ON v2_intros(epoch, resp_pk);
