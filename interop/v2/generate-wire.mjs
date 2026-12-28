import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import * as v from '../../sdk/v2/index.mjs';

const leanImtRoot = members => new LeanIMT((a, b) => poseidon2([a, b]), members.map(BigInt)).root ?? 0n;

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../..');
const vectors = JSON.parse(await readFile(path.join(here, 'vectors.json'), 'utf8'));
const proofs = JSON.parse(await readFile(path.join(root, 'crates/proxeny-coordinator/src/v2/service/tests/proofs.json'), 'utf8'));
const { inputs, keys } = vectors;
const d = inputs.deployment;
const e = BigInt(inputs.epoch);
const fill = (size, value) => new Uint8Array(size).fill(value);
const coordSeed = v.wireHex(inputs.coordinatorSeed, 32);
const coordPk = ed25519.getPublicKey(coordSeed);
const signEd = (seed, value) => ed25519.sign(v.canonical(value), seed);
const padRepeat = (prefixStr, fillByte, totalLen, suffixStr = '') => ({
  prefixHex: hex(new TextEncoder().encode(prefixStr)),
  fillByte,
  fillCount: totalLen - new TextEncoder().encode(prefixStr).length - new TextEncoder().encode(suffixStr).length,
  suffixHex: hex(new TextEncoder().encode(suffixStr)),
});

function signingKeys(byte) {
  const seed = fill(32, byte);
  const pq = ml_dsa65.keygen(seed);
  return {
    secret: { ed25519: seed, mldsa65: pq.secretKey },
    public: { ed25519: hex(ed25519.getPublicKey(seed)), mldsa65: hex(pq.publicKey) },
  };
}

function buildJsonPageVectors() {
  const items = ['alpha', 'beta-2', 'gamma/3', 'delta_4'];
  const pages = v.packPaddedJsonPages(items);
  const empty = v.packPaddedJsonPages([]);
  return {
    items,
    pages: pages.map((bytes, pageIndex) => ({
      pageIndex,
      totalPages: pages.length,
      sha256: v.digest(bytes),
    })),
    emptySha256: v.digest(empty[0]),
  };
}

function buildMultiJsonPageVectors() {
  // Construct 10 items that exercise separator accounting and the 9 -> 10 page counter width transition.
  const exactItemLen = 524000;
  const spec = { itemCount: 10, char: 'k', length: exactItemLen };
  const items = Array.from({ length: spec.itemCount }, () => spec.char.repeat(spec.length));
  const pages = v.packPaddedJsonPages(items);
  if (pages.length !== 10) {
    throw new Error('Expected 10 pages, got ' + pages.length);
  }
  // Exact 1-byte page capacity boundary: two items packing to 524288 bytes (0 trailing pad spaces),
  // versus +1 byte (524289 bytes) overflowing onto 2 pages.
  const envelopeOverhead = v.canonical({ items: ['', ''], page_index: '0', total_pages: '1' }).length;
  const halfA = Math.floor((v.WRAP_PAGE_BYTES - envelopeOverhead) / 2);
  const exactB = v.WRAP_PAGE_BYTES - envelopeOverhead - halfA;
  const fitItems = ['a'.repeat(halfA), 'b'.repeat(exactB)];
  const splitItems = ['a'.repeat(halfA), 'b'.repeat(exactB + 1)];
  if (v.canonical({ items: fitItems, page_index: '0', total_pages: '1' }).length !== v.WRAP_PAGE_BYTES) {
    throw new Error('Expected exact 524288-byte boundary item pair');
  }
  const fitPages = v.packPaddedJsonPages(fitItems);
  const splitPages = v.packPaddedJsonPages(splitItems);
  return {
    tenPageSpec: spec,
    tenPageSha256s: pages.map(v.digest),
    boundary: {
      halfA,
      exactB,
      fitSha256: v.digest(fitPages[0]),
      fitPageCount: fitPages.length,
      splitB: exactB + 1,
      splitSha256s: splitPages.map(v.digest),
    },
  };
}

function buildWrapPageVectors() {
  const baseRecord = vectors.blobDigests.wrapRecord.value;
  const epochStr = baseRecord.epoch;
  const records = [
    { ...baseRecord, claim_seq: '10' },
    { ...baseRecord, claim_seq: '11', wrapper_role: 'admin' },
  ];
  const pages = v.packPaddedWrapPages(epochStr, records);
  const empty = v.packPaddedWrapPages(epochStr, []);

  // Multi-page wrap split (700 records -> 3 pages).
  const multiCount = 700;
  const multiRecords = Array.from({ length: multiCount }, (_, idx) => ({
    ...baseRecord,
    claim_seq: String(1000 + idx),
  }));
  const multiPages = v.packPaddedWrapPages(epochStr, multiRecords);
  if (multiPages.length < 3) {
    throw new Error('Expected >= 3 wrap pages, got ' + multiPages.length);
  }

  return {
    epoch: epochStr,
    records,
    pages: pages.map((bytes, pageIndex) => ({
      pageIndex,
      totalPages: pages.length,
      sha256: v.digest(bytes),
    })),
    emptySha256: v.digest(empty[0]),
    multi: {
      epoch: epochStr,
      baseRecord,
      startSeq: 1000,
      count: multiCount,
      pageSha256s: multiPages.map(v.digest),
    },
  };
}

function buildBitmapVectors() {
  const specs = [
    { epoch: String(e), slotCount: 0, bitmap: Uint8Array.of() },
    { epoch: String(e), slotCount: 1, bitmap: Uint8Array.of(0x01) },
    { epoch: String(e), slotCount: 8, bitmap: Uint8Array.of(0xff) },
    { epoch: String(e), slotCount: 9, bitmap: Uint8Array.of(0xaa, 0x01) },
    { epoch: '10', slotCount: 7992, bitmap: fill(Math.ceil(7992 / 8), 0x00) },
    { epoch: String(e), slotCount: 16384, bitmap: fill(2048, 0x5a) },
    { epoch: String(e), slotCount: 32769, bitmap: Uint8Array.from({ length: 4097 }, (_, idx) => (idx === 4096 ? 0x01 : 0x3c)) },
    { epoch: String(e), slotCount: 65536, bitmap: fill(8192, 0xff) },
  ];
  return specs.map(({ epoch, slotCount, bitmap }) => {
    const packed = v.packPaddedBitmapBucket(epoch, bitmap, slotCount);
    return {
      epoch,
      slotCount,
      bitmapHex: hex(bitmap),
      expectedSize: packed.length,
      sha256: v.digest(packed),
    };
  });
}

function buildTileVectors() {
  const hashesHex = [1, 2, 3, 4].map(n => hex(fill(32, n)));
  const hashTile = new Uint8Array(hashesHex.length * 32);
  for (const [i, h] of hashesHex.entries()) {
    hashTile.set(v.wireHex(h, 32), i * 32);
  }
  const leavesHex = vectors.leaves.map(l => l.wire);
  const rawLeaves = leavesHex.map(w => v.wireHex(w));
  const dataTile = new Uint8Array(rawLeaves.reduce((acc, buf) => acc + buf.length, 0));
  let offset = 0;
  for (const leaf of rawLeaves) {
    dataTile.set(leaf, offset);
    offset += leaf.length;
  }

  // Exact 256-leaf full tile positive & 257-leaf oversized tile negative.
  const leaf0 = rawLeaves[0];
  const full256 = new Uint8Array(256 * leaf0.length);
  for (let i = 0; i < 256; i++) full256.set(leaf0, i * leaf0.length);
  const full257 = new Uint8Array(257 * leaf0.length);
  full257.set(full256);
  full257.set(leaf0, 256 * leaf0.length);

  return {
    hashTile: {
      hashesHex,
      tileHex: hex(hashTile),
      sha256: v.digest(hashTile),
    },
    dataTile: {
      leavesHex,
      tileHex: hex(dataTile),
      sha256: v.digest(dataTile),
      leaf0Hex: leavesHex[0],
      full256Sha256: v.digest(full256),
    },
  };
}

function buildRejectVectors() {
  const wrapRec = vectors.blobDigests.wrapRecord.value;
  const wrapEpoch = wrapRec.epoch;
  const okJsonStr = '{"items":[],"page_index":"0","total_pages":"1"}';
  const okWrapStr = new TextDecoder().decode(v.canonical({ epoch: wrapEpoch, page_index: '0', total_pages: '1', records: [wrapRec] }));
  const overScalar = String(v.BN254_R);
  return {
    jsonPages: [
      { name: 'under_padded_524287', bytesSpec: padRepeat(okJsonStr, 32, 524287) },
      { name: 'over_padded_524289', bytesSpec: padRepeat(okJsonStr, 32, 524289) },
      { name: 'nul_pad_byte', bytesSpec: padRepeat(okJsonStr, 32, 524288, '\x00') },
      { name: 'tab_pad_byte', bytesSpec: padRepeat(okJsonStr, 32, 524288, '\t') },
      { name: 'noncanonical_key_order', bytesSpec: padRepeat('{"items":[],"total_pages":"1","page_index":"0"}', 32, 524288) },
      { name: 'page_index_eq_total', bytesSpec: padRepeat('{"items":[],"page_index":"1","total_pages":"1"}', 32, 524288) },
      { name: 'total_pages_zero', bytesSpec: padRepeat('{"items":[],"page_index":"0","total_pages":"0"}', 32, 524288) },
      { name: 'leading_zero_decimal', bytesSpec: padRepeat('{"items":[],"page_index":"01","total_pages":"2"}', 32, 524288) },
      { name: 'extra_field', bytesSpec: padRepeat('{"extra":1,"items":[],"page_index":"0","total_pages":"1"}', 32, 524288) },
    ],
    wrapPages: [
      { name: 'wrap_under_padded_524287', bytesSpec: padRepeat(okWrapStr, 32, 524287) },
      { name: 'wrap_nul_pad_byte', bytesSpec: padRepeat(okWrapStr, 32, 524288, '\x00') },
      {
        name: 'wrap_record_epoch_mismatch',
        bytesSpec: padRepeat(
          new TextDecoder().decode(v.canonical({ epoch: wrapEpoch, page_index: '0', total_pages: '1', records: [{ ...wrapRec, epoch: '999' }] })),
          32,
          524288,
        ),
      },
      {
        name: 'wrap_unknown_role',
        bytesSpec: padRepeat(
          new TextDecoder().decode(v.canonical({ epoch: wrapEpoch, page_index: '0', total_pages: '1', records: [{ ...wrapRec, wrapper_role: 'other' }] })),
          32,
          524288,
        ),
      },
      {
        name: 'wrap_kem_pub_field_gte_r',
        bytesSpec: padRepeat(
          new TextDecoder().decode(v.canonical({ epoch: wrapEpoch, page_index: '0', total_pages: '1', records: [{ ...wrapRec, kem_pub_field: overScalar }] })),
          32,
          524288,
        ),
      },
    ],
    bitmaps: [
      { name: 'bitmap_65537_slots', bytesSpec: padRepeat(new TextDecoder().decode(v.canonical({ bitmap_hex: '00'.repeat(8193), epoch: '1', slot_count: '65537' })), 32, 32768) },
      { name: 'bitmap_uppercase_hex', bytesSpec: padRepeat('{"bitmap_hex":"FF","epoch":"1","slot_count":"8"}', 32, 2048) },
      { name: 'bitmap_nonzero_spare_bit', bytesSpec: padRepeat('{"bitmap_hex":"81","epoch":"1","slot_count":"1"}', 32, 2048) },
      { name: 'bitmap_wrong_size_2047', bytesSpec: padRepeat('{"bitmap_hex":"01","epoch":"1","slot_count":"1"}', 32, 2047) },
      { name: 'bitmap_wrong_size_2049', bytesSpec: padRepeat('{"bitmap_hex":"01","epoch":"1","slot_count":"1"}', 32, 2049) },
    ],
    dataTiles: [
      { name: 'data_tile_empty', rawHex: '' },
      { name: 'data_tile_truncated', rawHex: vectors.leaves[0].wire.slice(0, -2) },
      { name: 'data_tile_trailing_byte', rawHex: vectors.leaves[0].wire + 'ff' },
      { name: 'data_tile_257_leaves', repeatHex: vectors.leaves[0].wire, repeatCount: 257 },
    ],
  };
}

function buildHybridSigVector() {
  const signer = signingKeys(7);
  const value = { kind: 'interop-hybrid', seq: '42', ok: true };
  const signature = v.signHybridValue(signer.secret, value, new Uint8Array(32));
  return {
    signerSeed: hex(fill(32, 7)),
    publicKeys: signer.public,
    value,
    signature,
  };
}

function buildOperatorControlVectors() {
  const treeSize = '42';
  const rootHash = hex(fill(32, 0xab));
  const actions = [
    ['freeze', 'witness_transition', '7'],
    ['unfreeze', 'witness_transition', '8'],
    ['seal', String(e)],
    ['activate', String(e)],
    ['gateway-config', { key_id: '0102030405060708', hpke_config: v.encodeBase64(fill(48, 7)), valid_from_seq: '9' }],
  ];
  return {
    coordSeed: inputs.coordinatorSeed,
    coordPk: hex(coordPk),
    deployment: d,
    treeSize,
    rootHash,
    cases: actions.map(action => {
      const statement = ['proxeny-operator-control-v2', d, treeSize, rootHash, action];
      return {
        action,
        statementHash: v.hashValue(statement),
        signature: v.signOperatorControl(coordSeed, d, treeSize, rootHash, action),
      };
    }),
  };
}

function serializeCompanions(companions) {
  const blobs = {};
  for (const [k, bytes] of (companions.blobs ?? new Map()).entries()) {
    blobs[k] = hex(bytes);
  }
  return {
    blobs,
    aux_json: companions.aux_json ?? null,
  };
}

function buildReplayVectors() {
  const admin = signingKeys(1);
  const moderator = signingKeys(12);
  const coord2Seed = fill(32, 0x22);
  const coord2Pk = ed25519.getPublicKey(coord2Seed);
  const witness1Seed = fill(32, 0x31);
  const personaSeed = v.wireHex(inputs.personaSeed, 32);
  const personaPk = ed25519.getPublicKey(personaSeed);

  const genesis = {
    deployment_id: d,
    origin: 'interop-wire-log-v1',
    proof_system: v.ProofSystem.Bn254Groth16,
    coord_checkpoint_pk: hex(coordPk),
    admin_set: {
      members: [{ signing: admin.public, admin_kem_pub: keys.adminKemPub }],
      threshold_m: '1',
      admin_notes_key_version: '1',
      admin_notes_key_hash: '00'.repeat(32),
    },
    witnesses: { threshold_k: '0', witnesses: [] },
    transport_mode: 'Direct',
    recovery_root_pk: null,
    policy: {
      mod_ban_cap: '2',
      mod_hide_cap: '2',
      mod_mute_cap: '2',
      mod_badge_cap: '2',
      pow_bits_default: '18',
      recovery_lock_secs: '86400',
      open_epoch_lead_secs_min: '0',
      open_epoch_lead_secs_max: '3600',
    },
    initial_epoch: String(e),
    directory: keys.directoryMembers,
    bans: vectors.bans[2].entries,
    verifying_key_digests: ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'].map(name => vectors.vkeyDigests[name]),
  };

  let state = v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
  const validSteps = [];

  function pushStep(name, built) {
    const raw = v.encodeStateLeaf(built.leaf);
    state = state.applyLeaf(built.leaf, raw, { ...built.companions, verifyingKeys: vectors.vkeys });
    validSteps.push({
      name,
      leafClass: built.leaf.class,
      leafWireHex: hex(raw),
      companions: serializeCompanions(built.companions),
    });
  }

  function makeLeaf(type, fields, payload, aux_json) {
    const leaf = {
      class: v.StateLeafClass[type],
      header: new v.LeafHeader(state.treeSize, state.typeHeads),
      ...fields,
    };
    const blobs = new Map();
    for (const [field, value] of Object.entries(payload ?? {})) {
      const raw = value instanceof Uint8Array ? value : v.canonical(value);
      const digestHex = v.digest(raw);
      leaf[field] = v.wireHex(digestHex, 32);
      blobs.set(digestHex, raw);
    }
    return { leaf, companions: { blobs, aux_json } };
  }

  function makeGov(payload, { expected = state.authSeq, nonce, auditNote, newOrigin } = {}) {
    const n = nonce ?? v.wireHex(state.treeSize.toString(16).padStart(32, '0'), 16);
    const record = { expected_auth_seq: String(expected), nonce: hex(n), payload };
    const kind = v.AuthorityGovKind[payload.kind];
    const authSeq = state.authSeq + 1n;
    const built = makeLeaf('AuthorityGov', { kind, authSeq, nonce: n }, { payloadDigest: record });
    const value = v.authorityGovSigPreimage(d, kind, authSeq, state.authSeq, built.leaf.payloadDigest);
    const quorum = msg => ({ signatures: [{ signer_index: '0', signature: v.signHybridValue(admin.secret, msg, new Uint8Array(32)) }] });
    let aux = ['quorum', quorum(value)];
    if (auditNote) aux = ['open', quorum(value), ...auditNote];
    if (newOrigin) aux = ['migration', quorum(value), newOrigin, quorum(v.migrationOriginPreimage(value, newOrigin))];
    built.companions.aux_json = aux;
    return built;
  }

  function makeOpen(epochNum, opensAtSecs, prevKeyWrap = null) {
    const ep = BigInt(epochNum);
    const base = leanImtRoot(state.admissionRoster(ep));
    const heads = state.typeHeads;
    const deadline = opensAtSecs + 86400;
    const auditNote = [heads.map(h => [String(h.count), String(h.lastSeq), hex(h.chainHash)]), String(base), String(deadline), 'normal'];
    const boardKey = v.wireHex(inputs.boardKey, 32);
    const payload = {
      kind: 'OpenEpoch',
      epoch: String(ep),
      opens_at_secs: String(opensAtSecs),
      audit_checkpoint_size: String(state.treeSize),
      audit_checkpoint_root: hex(state.rootHash),
      audit_note_digest: v.epochAuditNoteDigest(heads, base, deadline, 'normal'),
      ban_list_digest: v.banListDigest(state.globalBans),
      ban_entries: state.globalBans.map(pair => pair.map(String)),
      read_token_hash: keys.readTokenHash,
      epoch_key_commit: v.epochKeyCommitE(d, ep, boardKey),
      prev_key_wrap: prevKeyWrap,
      admission_cutoff_seq: String(state.treeSize),
      admin_key_wraps: [{
        member_index: '0',
        xwing_ct: v.encodeBase64(fill(1120, Number(ep))),
        aead_nonce: '00'.repeat(12),
        wrapped_board_key: '00'.repeat(48),
      }],
    };
    return makeGov(payload, { auditNote });
  }

  // 1. AuthorityGov (SetPolicy) & OpenEpoch(e) & EpochActivate(e)
  pushStep('set_policy', makeGov({
    kind: 'SetPolicy',
    mod_ban_cap: '3',
    mod_hide_cap: '3',
    mod_mute_cap: '3',
    mod_badge_cap: '3',
    pow_bits_default: '18',
    recovery_lock_secs: '86400',
    open_epoch_lead_secs_min: '0',
    open_epoch_lead_secs_max: '3600',
  }));
  pushStep('open_epoch_first', makeOpen(e, 100, null));
  pushStep('activate_epoch_first', makeLeaf('EpochActivate', {
    epoch: e,
    coordSig: signEd(coordSeed, v.epochActivateSigPreimage(d, state.treeSize, e)),
  }));

  // 2. EnrollmentSeal(e) sequence using golden join_gate fixtures so merkle_root_e matches primaryClaim
  const standardJoin = vectors.blobDigests.enrollmentSeal.value[0];
  const extraJoin = ({ c, r, l, proof, chunk }) => ({
    ...standardJoin,
    commitment_c: c,
    r_root: r,
    link_tag_l: l,
    proof,
    ban_chunks: [{ ...standardJoin.ban_chunks[0], proof: chunk }],
  });
  const joins = proofs.extra.map(extraJoin);
  joins.splice(3, 0, standardJoin);
  let enrollMembers = [];
  for (const [idx, join] of joins.entries()) {
    enrollMembers = [...enrollMembers, BigInt(join.commitment_c)];
    const merkleRootE = leanImtRoot(enrollMembers);
    const sealLeaf = makeLeaf('EnrollmentSeal', { epoch: e, batchCount: 1, merkleRootE }, { batchDigest: [join] });
    sealLeaf.leaf.coordSig = signEd(coordSeed, v.enrollmentSealSigPreimage(d, state.treeSize, e, 1, sealLeaf.leaf.batchDigest, merkleRootE));
    pushStep(`enrollment_seal_${idx}`, sealLeaf);
  }

  // 3. PersonaClaim(e) using golden claim_gate fixture
  const primaryClaim = vectors.blobDigests.personaClaimProof.value;
  const ci = primaryClaim.claim_gate_inputs;
  const claimSeq = state.treeSize;
  pushStep('persona_claim', makeLeaf('PersonaClaim', {
    epoch: e,
    slot: Number(ci.slot),
    personaPk,
    tagNonce: BigInt(ci.tag_nonce),
    personaTag: BigInt(ci.persona_tag),
    kemPubField: BigInt(ci.kem_pub_field),
    nullifier: BigInt(ci.nullifier),
    linkTagL: BigInt(ci.link_tag_l),
    merkleRootE: BigInt(ci.merkle_root_e),
    personaSig: signEd(personaSeed, v.personaClaimSigPreimage(
      d, e, Number(ci.slot), BigInt(ci.link_tag_l), BigInt(ci.nullifier),
      BigInt(ci.persona_tag), BigInt(ci.tag_nonce), BigInt(ci.persona_pk_field), BigInt(ci.kem_pub_field), BigInt(ci.merkle_root_e),
    )),
  }, { claimProofDigest: primaryClaim }));

  // 4. PersonaName
  const nameCipher = fill(36, 0x44);
  pushStep('persona_name', makeLeaf('PersonaName', {
    claimSeq,
    claimEpoch: e,
    personaPk,
    personaSig: signEd(personaSeed, v.personaNameSigPreimage(d, v.wireHex(v.digest(personaPk), 32), claimSeq, e, v.wireHex(v.digest(nameCipher), 32))),
  }, { ciphertextDigest: nameCipher }));

  // 5. ModAccept
  const personaPkHash = v.wireHex(v.digest(personaPk), 32);
  const modAcceptKeysHash = v.wireHex(v.hashValue(moderator.public), 32);
  const modAcceptMsg = v.modAcceptSigPreimage(d, personaPkHash, modAcceptKeysHash);
  pushStep('mod_accept', makeLeaf('ModAccept', {
    personaPkHash,
    personaSig: signEd(personaSeed, modAcceptMsg),
  }, {
    modSigningPksDigest: moderator.public,
    modSigsDigest: v.signHybridValue(moderator.secret, modAcceptMsg, new Uint8Array(32)),
  }, hex(personaPk)));

  // 6. Admission
  const admittedId = 9001n;
  const zeroHash = fill(32, 0);
  const admitCert = {
    admit_kind: String(v.AdmitKind.DirectQr),
    code_hash_or_zero: hex(zeroHash),
    directory_id_hash: String(admittedId),
    e_mint: String(e),
    valid_epochs: '2',
    admin_pk: admin.public.ed25519,
    admin_sig: hex(signEd(admin.secret.ed25519, v.admissionCertPreimage(d, v.AdmitKind.DirectQr, zeroHash, admittedId, e, 2n))),
  };
  pushStep('admission_direct', makeLeaf('Admission', {
    admitKind: v.AdmitKind.DirectQr,
    directoryId: admittedId,
  }, { certDigest: admitCert }));

  // 7. Moderation (HideObject)
  const modNonce = v.wireHex(state.treeSize.toString(16).padStart(32, '0'), 16);
  const modPayload = {
    kind: 'HideObject',
    epoch: String(e),
    object_kind: 'Post',
    object_id: 'ab'.repeat(32),
    reason: 'wire-parity',
  };
  const modLeaf = makeLeaf('Moderation', { epoch: e, kind: v.ModerationKind.HideObject, nonce: modNonce }, { payloadDigest: modPayload });
  const modMsg = v.moderationSigPreimage(d, e, v.ModerationKind.HideObject, 'admin', modLeaf.leaf.payloadDigest, modNonce);
  modLeaf.companions.aux_json = ['admin', { signer_index: '0', signature: v.signHybridValue(admin.secret, modMsg, new Uint8Array(32)) }];
  pushStep('moderation_hide', modLeaf);

  // 8. GatewayConfig
  const gwKeyId = v.wireHex('0102030405060708', 8);
  const gwValidFrom = state.treeSize;
  const gwPayload = { key_id: '0102030405060708', hpke_config: v.encodeBase64(fill(48, 7)), valid_from_seq: String(gwValidFrom) };
  const gwLeaf = makeLeaf('GatewayConfig', { keyId: gwKeyId, validFromSeq: gwValidFrom }, { hpkeConfigDigest: gwPayload });
  gwLeaf.leaf.coordSig = signEd(coordSeed, v.gatewayConfigSigPreimage(d, state.treeSize, gwKeyId, gwLeaf.leaf.hpkeConfigDigest, gwValidFrom));
  pushStep('gateway_config', gwLeaf);

  // 9. AuthorityGov SetWitnesses + SetCheckpointKey migration + OpenEpoch(e+1) + EpochActivate(e+1)
  pushStep('set_witnesses', makeGov({
    kind: 'SetWitnesses',
    new_witnesses: {
      witnesses: [{ name: 'witness.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) }],
      threshold_k: '1',
    },
    freeze_tree_size: String(state.treeSize),
    prev_checkpoint_root: hex(state.rootHash),
  }));

  const newOrigin = 'interop-wire-log-v2';
  pushStep('set_checkpoint_key', makeGov({
    kind: 'SetCheckpointKey',
    new_coord_checkpoint_pk: hex(coord2Pk),
    audited_prefix_size: String(state.treeSize),
    audited_prefix_root: hex(state.rootHash),
    migration_reason: 'host rotation interop test',
  }, { newOrigin }));

  pushStep('open_epoch_next', makeOpen(e + 1n, 200, '00'.repeat(60)));
  pushStep('activate_epoch_next', makeLeaf('EpochActivate', {
    epoch: e + 1n,
    coordSig: signEd(coord2Seed, v.epochActivateSigPreimage(d, state.treeSize, e + 1n)),
  }));

  // 10. PollSeal(e) immediately after EpochActivate(e+1) closes epoch e!
  const pollId = fill(32, 0x55);
  const pollLeaf = makeLeaf('PollSeal', { epoch: e, pollId, voteCount: 0 }, { sortedVotesDigest: [] });
  pollLeaf.leaf.coordSig = signEd(coord2Seed, v.pollSealSigPreimage(d, state.treeSize, pollId, e, 0, pollLeaf.leaf.sortedVotesDigest));
  pushStep('poll_seal', pollLeaf);

  const expected = {
    treeSize: String(state.treeSize),
    rootHash: hex(state.rootHash),
    liveEpoch: String(state.liveEpoch),
    latestEpoch: String(state.latestEpoch),
    authSeq: String(state.authSeq),
    origin: state.origin,
    coordCheckpointPk: hex(state.coordCheckpointPk),
    witnessThreshold: state.witnesses.threshold_k,
    banCount: String(state.globalBans.length),
    moderationCount: String(state.moderationLog.size),
    sealedPollCount: String(state.sealedPolls.size),
    gatewayConfigCount: String(state.gatewayConfigs.size),
  };

  // Negative mutated leaves failing against final post-replay state.
  const skewedHeads = state.typeHeads.map((h, i) => (i === 0 ? new v.TypeHead(h.count + 1n, state.treeSize, h.chainHash) : h));
  const negStepBadHeader = {
    leaf: {
      class: v.StateLeafClass.EpochActivate,
      header: new v.LeafHeader(state.treeSize + 1n, skewedHeads),
      epoch: e + 2n,
      coordSig: signEd(coord2Seed, v.epochActivateSigPreimage(d, state.treeSize, e + 2n)),
    },
    companions: { blobs: new Map() },
  };
  const negStaleAuth = makeGov({ kind: 'SetPolicy', ...state.policy }, { expected: 0n });
  const negBadEd = makeGov({ kind: 'SetPolicy', ...state.policy });
  negBadEd.companions.aux_json[1].signatures[0].signature.ed25519 =
    (negBadEd.companions.aux_json[1].signatures[0].signature.ed25519.startsWith('00') ? '01' : '00')
    + negBadEd.companions.aux_json[1].signatures[0].signature.ed25519.slice(2);

  const negBadMldsa = makeGov({ kind: 'SetPolicy', ...state.policy }, { nonce: v.wireHex('fe'.repeat(16), 16) });
  negBadMldsa.companions.aux_json[1].signatures[0].signature.mldsa65 =
    (negBadMldsa.companions.aux_json[1].signatures[0].signature.mldsa65.startsWith('00') ? '01' : '00')
    + negBadMldsa.companions.aux_json[1].signatures[0].signature.mldsa65.slice(2);

  const negBadActivateSig = makeLeaf('EpochActivate', {
    epoch: e + 2n,
    coordSig: signEd(coordSeed, v.epochActivateSigPreimage(d, state.treeSize, e + 2n)),
  });

  const negDupClaim = makeLeaf('PersonaClaim', {
    epoch: e,
    slot: Number(ci.slot),
    personaPk,
    tagNonce: BigInt(ci.tag_nonce),
    personaTag: BigInt(ci.persona_tag),
    kemPubField: BigInt(ci.kem_pub_field),
    nullifier: BigInt(ci.nullifier),
    linkTagL: BigInt(ci.link_tag_l),
    merkleRootE: BigInt(ci.merkle_root_e),
    personaSig: signEd(personaSeed, v.personaClaimSigPreimage(
      d, e, Number(ci.slot), BigInt(ci.link_tag_l), BigInt(ci.nullifier),
      BigInt(ci.persona_tag), BigInt(ci.tag_nonce), BigInt(ci.persona_pk_field), BigInt(ci.kem_pub_field), BigInt(ci.merkle_root_e),
    )),
  }, { claimProofDigest: primaryClaim });

  const negatives = [
    {
      name: 'bad_log_seq_alarm',
      expectedClass: 'TypeHeadsStepMismatch',
      expectedMessagePattern: 'Log sequence mismatch',
      leafWireHex: hex(v.encodeStateLeaf(negStepBadHeader.leaf)),
      companions: serializeCompanions(negStepBadHeader.companions),
    },
    {
      name: 'stale_auth_seq_rejected',
      expectedClass: 'Rejected',
      expectedMessagePattern: 'Stale authority sequence',
      expectedRustMessage: 'Stale governance action',
      leafWireHex: hex(v.encodeStateLeaf(negStaleAuth.leaf)),
      companions: serializeCompanions(negStaleAuth.companions),
    },
    {
      name: 'flipped_ed25519_rejected',
      expectedClass: 'Rejected',
      expectedMessagePattern: 'Invalid hybrid signature',
      expectedRustMessage: 'Invalid Ed25519 signature',
      leafWireHex: hex(v.encodeStateLeaf(negBadEd.leaf)),
      companions: serializeCompanions(negBadEd.companions),
    },
    {
      name: 'flipped_mldsa65_rejected',
      expectedClass: 'Rejected',
      expectedMessagePattern: 'Invalid hybrid signature',
      expectedRustMessage: 'Invalid ML-DSA-65 signature',
      leafWireHex: hex(v.encodeStateLeaf(negBadMldsa.leaf)),
      companions: serializeCompanions(negBadMldsa.companions),
    },
    {
      name: 'old_coord_key_activate_alarm',
      expectedClass: 'InvalidEpochActivate',
      expectedMessagePattern: 'Unavailable epoch|Invalid Ed25519 signature',
      leafWireHex: hex(v.encodeStateLeaf(negBadActivateSig.leaf)),
      companions: serializeCompanions(negBadActivateSig.companions),
    },
    {
      name: 'closed_epoch_claim_rejected',
      expectedClass: 'Rejected',
      expectedMessagePattern: 'Closed epoch',
      expectedRustMessage: 'Inactive epoch',
      leafWireHex: hex(v.encodeStateLeaf(negDupClaim.leaf)),
      companions: serializeCompanions(negDupClaim.companions),
    },
  ];

  return { genesis, validSteps, expected, negatives };
}

const wireVectors = {
  jsonPages: buildJsonPageVectors(),
  multiJsonPages: buildMultiJsonPageVectors(),
  wrapPages: buildWrapPageVectors(),
  bitmaps: buildBitmapVectors(),
  tiles: buildTileVectors(),
  reject: buildRejectVectors(),
  hybridSig: buildHybridSigVector(),
  operatorControl: buildOperatorControlVectors(),
  canonicalDepth: { maxAcceptedDepth: 127, rejectedDepth: 128 },
  replay: buildReplayVectors(),
};

const outPath = path.join(here, 'wire-vectors.json');
const tmpPath = path.join(here, `.wire-vectors.${randomUUID()}.tmp`);
await writeFile(tmpPath, JSON.stringify(wireVectors, null, 2) + '\n');
try {
  await rename(tmpPath, outPath);
} catch (err) {
  await rm(tmpPath, { force: true });
  throw err;
}
console.log('Wrote', outPath);
