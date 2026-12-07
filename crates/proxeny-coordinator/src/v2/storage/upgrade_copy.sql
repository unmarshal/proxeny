INSERT INTO v2_meta(id, deployment_id, origin, genesis_json, append_freeze_reason,
                    highest_signed_tree_size, frozen_tree_size)
SELECT id, deployment_id, origin, genesis_json, append_freeze_reason, highest_signed_tree_size,
       CASE WHEN append_freeze_reason='witness_transition' THEN highest_signed_tree_size END
FROM prior_meta;

-- Boot replay replaces each provisional roster with the verified historical roster.
INSERT INTO v2_checkpoints
SELECT tree_size, root_hash, signed_note, cosign_count, json_extract(genesis_json,'$.witnesses')
FROM prior_checkpoints CROSS JOIN prior_meta
WHERE tree_size <= (SELECT count(*) FROM v2_state_log);

INSERT INTO v2_restore_floors
SELECT tree_size, root_hash FROM prior_checkpoints
WHERE tree_size > (SELECT count(*) FROM v2_state_log);

INSERT INTO v2_pending_joins SELECT epoch, link_tag_l, commitment_c, record_json FROM prior_pending_joins;
INSERT INTO v2_wraps SELECT epoch, claim_seq, wrapper_role, record_json, record_digest FROM prior_wraps;
INSERT INTO v2_direct_admits SELECT handoff_key_hash, epoch, wrapped_board_key, expires_at + (60 - expires_at % 60) % 60 FROM prior_direct_admits;

INSERT INTO v2_invites(code_hash, e_mint, valid_epochs, wrapped_board_key, claim_state,
                       claimed_directory_id, claimed_cert_digest, expires_at)
SELECT code_hash, e_mint, valid_epochs,
       CASE WHEN length(wrapped_board_key)>0 THEN wrapped_board_key END,
       CASE WHEN length(wrapped_board_key)=0 THEN 'erased'
            WHEN claimed_at IS NULL THEN 'unclaimed' ELSE 'claimed' END,
       claimed_directory_id, claimed_cert_digest,
       CASE WHEN length(wrapped_board_key)>0 THEN expires_at + (60 - expires_at % 60) % 60 END
FROM prior_invites;

DROP TABLE prior_checkpoints;
DROP TABLE prior_pending_joins;
DROP TABLE prior_wraps;
DROP TABLE prior_invites;
DROP TABLE prior_direct_admits;
