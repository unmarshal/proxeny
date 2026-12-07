"""TLC harness for hardened epoch-derived-v2 TLA+ specs, witnesses, and mutants."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import time

out = Path(sys.argv[1]).resolve()


def load(rel):
    return (out / rel).read_text()


WRAP_SRC = load("OperatorBlindKeyWrap.tla")
WRAP_CFG = load("OperatorBlindKeyWrap.cfg")
WRAP_LIVE_CFG = load("OperatorBlindKeyWrapLiveness.cfg")
WRAP_ADMIN_CFG = load("OperatorBlindKeyWrapAdmins.cfg")
WRAP_ORDER_CFG = load("OperatorBlindKeyWrapEpochOrder.cfg")
WRAP_RULEC_CFG = load("OperatorBlindKeyWrapRuleC.cfg")
WRAP_RULEC_CHURN_CFG = load("OperatorBlindKeyWrapRuleCChurn.cfg")

BAN_SRC = load("KeyBoundBanning.tla")
BAN_CFG = load("KeyBoundBanning.cfg")

AUDIT_SRC = load("AuditableCoordinator.tla")
AUDIT_CFG = load("AuditableCoordinator.cfg")

REC_SRC = load("RecoveryLock.tla")
REC_CFG = load("RecoveryLock.cfg")

MOD_SRC = load("ModeratorSlots.tla")
MOD_CFG = load("ModeratorSlots.cfg")

POLL_SRC = load("Polls.tla")
POLL_CFG = load("Polls.cfg")

QUORUM_SRC = load("AuthorityQuorum.tla")
QUORUM_HONEST_CFG = load("AuthorityQuorumHonest.cfg")
QUORUM_BYZ_CFG = load("AuthorityQuorumByz.cfg")
QUORUM_N4F1_CFG = load("AuthorityQuorumN4F1.cfg")

# TLC exit codes: 12 = invariant violated, 13 = action/temporal property
# violated. Anything else (parse error, exception, deadlock, timeout) fails.
EXPECT = {
    "invariant": (12, "Invariant {} is violated."),
    "action": (13, "Action property {} is violated."),
    "temporal": (13, "Temporal properties were violated."),
}

DISTINCT_RE = re.compile(r"([\d,]+) distinct states found")
checks = []
seen_names = set()


def header_only(config):
    """SPECIFICATION, CONSTANTS, and optional SYMMETRY without properties."""
    cut = len(config)
    for marker in ("\nINVARIANT", "\nPROPERTY"):
        idx = config.find(marker)
        if idx != -1:
            cut = min(cut, idx)
    return config[:cut] + "\n"


def add_check(name, module, config, expected=None, kind="invariant",
              require=(), exact_states=None, heavy=False):
    if name in seen_names:
        raise ValueError(f"Duplicate check name: {name}")
    seen_names.add(name)
    (out / f"{name}.cfg").write_text(config)
    checks.append((name, module, expected, kind, require, exact_states, heavy))


def add_mutant(name, module_base, source, cfg_base, edits, prop,
               kind="invariant", spec=None, const_override=None, heavy=False):
    if not re.search(rf"(?m)^\s*{re.escape(prop)}\s*$", cfg_base):
        raise ValueError(
            f"{name}: target property {prop!r} not in baseline cfg")
    changed = source.replace(f"MODULE {module_base}", f"MODULE {name}")
    for old, new in edits:
        if old == new or changed.count(old) != 1:
            raise ValueError(
                f"{name}: edit must match once in {module_base} "
                f"(found {changed.count(old)} for {old!r})")
        changed = changed.replace(old, new)
    (out / f"{name}.tla").write_text(changed)
    cfg = header_only(cfg_base)
    if spec:
        cfg = re.sub(r"SPECIFICATION \S+", f"SPECIFICATION {spec}", cfg, count=1)
    if const_override:
        old_c, new_c = const_override
        if old_c not in cfg:
            raise ValueError(f"{name}: constant override {old_c!r} missing")
        cfg = cfg.replace(old_c, new_c)
    kw = "INVARIANT" if kind == "invariant" else "PROPERTY"
    add_check(name, name, cfg + f"{kw} {prop}\n", prop, kind, heavy=heavy)


# ---------------------------------------------------------------------------
# Baseline safety & liveness runs (exact distinct state counts pinned)
# ---------------------------------------------------------------------------
add_check("V2AuditK1Safety", "AuditableCoordinator", AUDIT_CFG,
          exact_states=90957, heavy=True)
add_check("V2AuditK0Safety", "AuditableCoordinator",
          AUDIT_CFG.replace("K = 1", "K = 0"), exact_states=113796, heavy=True)

add_check("V2WrapK1Safety", "OperatorBlindKeyWrap", WRAP_CFG,
          exact_states=94898, heavy=True)
add_check("V2WrapK0Safety", "OperatorBlindKeyWrap",
          WRAP_CFG.replace("K = 1", "K = 0"), exact_states=4074)
add_check("V2WrapK1Liveness", "OperatorBlindKeyWrap", WRAP_LIVE_CFG,
          require=("Finished checking temporal properties",), exact_states=1577)
add_check("V2WrapK0Liveness", "OperatorBlindKeyWrap",
          WRAP_LIVE_CFG.replace("K = 1", "K = 0")
          .replace("  WitnessLossRecovery\n", ""),
          require=("Finished checking temporal properties",), exact_states=157)
add_check("V2WrapAdminsSafety", "OperatorBlindKeyWrap", WRAP_ADMIN_CFG,
          exact_states=2666)
add_check("V2WrapEpochOrderSafety", "OperatorBlindKeyWrap", WRAP_ORDER_CFG,
          exact_states=158)
add_check("V2WrapRuleCLiveness", "OperatorBlindKeyWrap", WRAP_RULEC_CFG,
          require=("Finished checking temporal properties",), exact_states=601)
add_check("V2WrapRuleCChurnLiveness", "OperatorBlindKeyWrap",
          WRAP_RULEC_CHURN_CFG,
          require=("Finished checking temporal properties",),
          exact_states=20427, heavy=True)

add_check("V2BanningSafety", "KeyBoundBanning", BAN_CFG, exact_states=14073)
add_check("V2RecoveryLockSafety", "RecoveryLock", REC_CFG, exact_states=2233)
add_check("V2ModeratorSlotsSafety", "ModeratorSlots", MOD_CFG,
          exact_states=503961, heavy=True)
add_check("V2PollsSafety", "Polls", POLL_CFG, exact_states=4028)
add_check("V2QuorumHonestSafety", "AuthorityQuorum", QUORUM_HONEST_CFG,
          exact_states=9)
add_check("V2QuorumByzSafety", "AuthorityQuorum", QUORUM_BYZ_CFG,
          exact_states=11)
add_check("V2QuorumN4F1Safety", "AuthorityQuorum", QUORUM_N4F1_CFG,
          exact_states=11)

# ---------------------------------------------------------------------------
# Non-vacuous reachability & liveness witnesses
# ---------------------------------------------------------------------------
for w in ("NeverAdminDetectInvalidSeal", "NeverAdminDetectCorruptTypeHead"):
    add_check(w, "AuditableCoordinator",
              header_only(AUDIT_CFG) + f"INVARIANT {w}\n", w)

for w in ("NeverClientDetectInvalidChain", "NeverClientDetectNameOmission"):
    add_check(w, "AuditableCoordinator",
              header_only(AUDIT_CFG).replace("SafetySpec", "NoMigrationSpec")
              + f"INVARIANT {w}\n", w)

add_check("NeverK0BootstrapCatchesFork", "AuditableCoordinator",
          header_only(AUDIT_CFG).replace("K = 1", "K = 0")
          + "INVARIANT NeverK0BootstrapCatchesFork\n",
          "NeverK0BootstrapCatchesFork")
add_check("NeverSplitViewAtK0", "AuditableCoordinator",
          header_only(AUDIT_CFG).replace("K = 1", "K = 0")
          + "INVARIANT NeverSplitViewAtK0\n", "NeverSplitViewAtK0")

for w in ("NeverWrapHonest", "NeverEvictBanned", "NeverRecoverWitnessLoss",
          "NeverBlockGhost", "NeverInviteReadBanned"):
    add_check(w, "OperatorBlindKeyWrap",
              header_only(WRAP_CFG) + f"INVARIANT {w}\n", w)

add_check("NeverWrapMemberAfterAdminRemoval", "OperatorBlindKeyWrap",
          header_only(WRAP_ADMIN_CFG)
          + "INVARIANT NeverWrapMemberAfterAdminRemoval\n",
          "NeverWrapMemberAfterAdminRemoval")

for w in ("NeverSupersedeWhileLive", "NeverRogueActivateAlarm",
          "NeverRollbackLiveEpoch"):
    add_check(w, "OperatorBlindKeyWrap",
              header_only(WRAP_ORDER_CFG) + f"INVARIANT {w}\n", w)

add_check("NeverFinishAllWrapsK1", "OperatorBlindKeyWrap",
          header_only(WRAP_LIVE_CFG) + "PROPERTY NeverFinishAllWraps\n",
          "NeverFinishAllWraps", kind="temporal")
add_check("NeverFinishAllWrapsAfterRecovery", "OperatorBlindKeyWrap",
          header_only(WRAP_LIVE_CFG)
          + "PROPERTY NeverFinishAllWrapsAfterRecovery\n",
          "NeverFinishAllWrapsAfterRecovery", kind="temporal")
add_check("NeverFinishAllWrapsK0", "OperatorBlindKeyWrap",
          header_only(WRAP_LIVE_CFG).replace("K = 1", "K = 0")
          + "PROPERTY NeverFinishAllWraps\n",
          "NeverFinishAllWraps", kind="temporal")
add_check("NeverFinishAllWrapsRuleC", "OperatorBlindKeyWrap",
          header_only(WRAP_RULEC_CFG) + "PROPERTY NeverFinishAllWraps\n",
          "NeverFinishAllWraps", kind="temporal")
add_check("NeverFinishAllWrapsRuleCChurn", "OperatorBlindKeyWrap",
          header_only(WRAP_RULEC_CHURN_CFG) + "PROPERTY NeverFinishAllWraps\n",
          "NeverFinishAllWraps", kind="temporal", heavy=True)

for w in ("NeverLeadWindowRegisterWhileBanned", "NeverTombstoneRevoke",
          "NeverSuspendAndRestoreHandle", "NeverReclaimAfterRevoke"):
    add_check(w, "KeyBoundBanning",
              header_only(BAN_CFG) + f"INVARIANT {w}\n", w)

for w in ("NeverExecuteRecovery", "NeverCancelAndRepropose"):
    add_check(w, "RecoveryLock", header_only(REC_CFG) + f"INVARIANT {w}\n", w)

for w in ("NeverSlot1ModActsInDeferralAndEvicted", "NeverQuorumBanBoundMod"):
    add_check(w, "ModeratorSlots",
              header_only(MOD_CFG) + f"INVARIANT {w}\n", w)

for w in ("NeverSealPoll", "NeverCensoredPollSeal",
          "NeverDetectStuffedPollSeal"):
    add_check(w, "Polls", header_only(POLL_CFG) + f"INVARIANT {w}\n", w)

add_check("NeverEquivocateWithByz", "AuthorityQuorum",
          header_only(QUORUM_BYZ_CFG) + "INVARIANT NeverEquivocateWithByz\n",
          "NeverEquivocateWithByz")

# ---------------------------------------------------------------------------
# Negative mutants: AuditableCoordinator
# ---------------------------------------------------------------------------
add_mutant("V2AuditAcceptBadSeal", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("  /\\ IF ValidChain(coordLog) /\\ (K = 0 \\/ witnessLog = coordLog)",
             "  /\\ IF (K = 0 \\/ witnessLog = coordLog)")],
           "AdminDetection")
add_mutant("V2AdminIgnoresWitness", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("  /\\ IF ValidChain(coordLog) /\\ (K = 0 \\/ witnessLog = coordLog)",
             "  /\\ IF ValidChain(coordLog)")],
           "ClientsAgreeWithAuditedLog")
add_mutant("V2AuditNoAdvanceOnOpen", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("          /\\ auditSize' = Len(coordLog) + 1",
             "          /\\ auditSize' = auditSize")],
           "AuditStrictPerOpen", "action")
add_mutant("V2AuditRegressSize", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("          /\\ auditSize' = Len(coordLog) + 1",
             "          /\\ auditSize' = IF auditSize = 0 THEN Len(coordLog) + 1 ELSE auditSize - 1")],
           "AuditCheckpointContinuity", "action")
add_mutant("V2ClientSkipStepRule", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("       THEN v[i].headPre = startHead\n"
             "       ELSE v[i].headPre = StepHead(v[i - 1].headPre, v[i - 1])",
             "       THEN v[i].headPre = startHead\n"
             "       ELSE TRUE")],
           "ClientViewsValid")
add_mutant("V2ClientSkipSealCheck", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("ValidSuffix(v, startIdx, startHead) ==\n"
             "  \\A i \\in startIdx..Len(v) :\n"
             "    /\\ v[i].sealValid",
             "ValidSuffix(v, startIdx, startHead) ==\n"
             "  \\A i \\in startIdx..Len(v) :\n"
             "    /\\ TRUE")],
           "ClientViewsValid")
add_mutant("V2ClientVerifyHeadOnly", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("ValidSuffix(v, startIdx, startHead) ==\n"
             "  \\A i \\in startIdx..Len(v) :",
             "ValidSuffix(v, startIdx, startHead) ==\n"
             "  \\A i \\in {Len(v)} :")],
           "ClientViewsValid")
add_mutant("V2ClientAcceptInvalidChain", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("     ELSE IF prefixOk /\\ chainOk /\\ auditConsistent",
             "     ELSE IF prefixOk /\\ auditConsistent")],
           "ClientViewsValid")
add_mutant("V2ClientSkipAuditConsistency", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("     ELSE IF prefixOk /\\ chainOk /\\ auditConsistent",
             "     ELSE IF prefixOk /\\ chainOk")],
           "OpenLeafMatchesAdminAudit", const_override=("K = 1", "K = 0"))
add_mutant("V2ClientSkipPrefixCheck", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("     ELSE IF prefixOk /\\ chainOk /\\ auditConsistent",
             "     ELSE IF chainOk /\\ auditConsistent")],
           "ClientAppendOnly", "action", const_override=("K = 1", "K = 0"))
add_mutant("V2ClientSkipWitnessCheck", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("  /\\ LET witnessOk == (K = 0 \\/ v = witnessLog)",
             "  /\\ LET witnessOk == TRUE")],
           "WitnessConsistencyAntiFork")
add_mutant("V2WitnessCosignsNonExtension", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("       /\\ Prefix(witnessLog, wv)\n       /\\ witnessLog' = wv",
             "       /\\ witnessLog' = wv")],
           "WitnessConsistencyAntiFork")
add_mutant("V2MigrateIgnoresWitness", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("         migWitnessOk == (K = 0 \\/ Prefix(pref, witnessLog))",
             "         migWitnessOk == TRUE")],
           "WitnessConsistencyAntiFork")
add_mutant("V2ClientAcceptRollbackMigration", "AuditableCoordinator", AUDIT_SRC, AUDIT_CFG,
           [("     ELSE IF sz >= aSz", "     ELSE IF TRUE")],
           "MigrationKeepsAuditedPrefix")

# ---------------------------------------------------------------------------
# Negative mutants: OperatorBlindKeyWrap
# ---------------------------------------------------------------------------
add_mutant("V2DropWrapperJoinCheck", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ u \\in joined[e] /\\ u \\in claimed[e]",
             "  /\\ u \\in claimed[e]")],
           "ClaimGateAntiLurkerWrap")
add_mutant("V2DropClaimGateCheck", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ u \\in joined[e] /\\ u \\in claimed[e]",
             "  /\\ u \\in joined[e]")],
           "ClaimGateAntiLurkerWrap", const_override=("K = 1", "K = 0"))
add_mutant("V2DropWrapperBanCheck", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ u \\notin bannedAtOpen[e]\n"
             "  /\\ (K = 0 \\/ (witnessUp /\\ witnessedEpoch >= e /\\ u \\in cosClaims[e]))",
             "  /\\ TRUE\n"
             "  /\\ (K = 0 \\/ (witnessUp /\\ witnessedEpoch >= e /\\ u \\in cosClaims[e]))")],
           "OpenEpochBanDigestFloor")
add_mutant("V2DropAdmissionCheck", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ u \\in admitted\n"
             "  /\\ u \\in joined[e] /\\ u \\in claimed[e]",
             "  /\\ TRUE\n"
             "  /\\ u \\in joined[e] /\\ u \\in claimed[e]")],
           "WrapperEvidenceSoundness")
add_mutant("V2AllowIneligibleWrapper", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_ADMIN_CFG,
           [("  /\\ IsEligibleWrapper(w, e)",
             "  /\\ w \\in boardKeyHolders[e]")],
           "WrapperEligibilitySound")
add_mutant("V2PeerSquatOverride", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_RULEC_CFG,
           [("  /\\ (u \\notin squatted[e] \\/ w \\in activeAdmins)",
             "  /\\ (u \\notin squatted[e] \\/ w \\in (Members \\cup Admins))")],
           "SquatOverrideAdminOnly", const_override=("Members = {m1}", "Members = {m1, m2}"))
add_mutant("V2StaleBanFreeze", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = pendingBans]",
             "  /\\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = {}]")],
           "FrozenBanExact")
add_mutant("V2NoBanDeferral", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ banAt' = [banAt EXCEPT ![u] = Cardinality(epochOpened)]\n"
             "  /\\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,\n"
             "                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,\n"
             "                 bannedAtOpen, joined, sealedJ, claimed, cosClaims,",
             "  /\\ banAt' = [banAt EXCEPT ![u] = Cardinality(epochOpened)]\n"
             "  /\\ bannedAtOpen' = IF epochOpened # {}\n"
             "                     THEN [bannedAtOpen EXCEPT ![Cardinality(epochOpened)] = @ \\cup {u}]\n"
             "                     ELSE bannedAtOpen\n"
             "  /\\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,\n"
             "                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,\n"
             "                 joined, sealedJ, claimed, cosClaims,")],
           "FrozenBanExact")
add_mutant("V2BanNotListed", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ pendingBans' = pendingBans \\cup {u}\n"
             "  /\\ banAt' = [banAt EXCEPT ![u] = Cardinality(epochOpened)]\n"
             "  /\\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,\n"
             "                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,\n"
             "                 bannedAtOpen,",
             "  /\\ pendingBans' = pendingBans\n"
             "  /\\ banAt' = [banAt EXCEPT ![u] = Cardinality(epochOpened)]\n"
             "  /\\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,\n"
             "                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,\n"
             "                 bannedAtOpen,")],
           "FrozenBanExact")
add_mutant("V2WrapDuringWitnessLoss", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ (K = 0 \\/ (witnessUp /\\ witnessedEpoch >= e /\\ u \\in cosClaims[e]))",
             "  /\\ (K = 0 \\/ (witnessedEpoch >= e /\\ u \\in cosClaims[e]))")],
           "WrapRequiresLiveWitnessedSTH", "action")
add_mutant("V2WrapWithoutWitnessedSTH", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ (K = 0 \\/ (witnessUp /\\ witnessedEpoch >= e /\\ u \\in cosClaims[e]))",
             "  /\\ (K = 0 \\/ witnessUp)")],
           "WrapRequiresLiveWitnessedSTH", "action")
add_mutant("V2WrapUncosignedClaim", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ (K = 0 \\/ (witnessUp /\\ witnessedEpoch >= e /\\ u \\in cosClaims[e]))",
             "  /\\ (K = 0 \\/ (witnessUp /\\ witnessedEpoch >= e))")],
           "WrapRequiresCosignedClaim", "action")
add_mutant("V2AllowSupersededActivate", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_ORDER_CFG,
           [("  /\\ e \\notin activated\n  /\\ e \\notin superseded\n  /\\ e > liveEpoch",
             "  /\\ e \\notin activated\n  /\\ e > liveEpoch")],
           "ActivateNotSuperseded", "action")
add_mutant("V2WrapRemovedAdminOnOpen", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_ADMIN_CFG,
           [("  /\\ adminKeyWraps' = [adminKeyWraps EXCEPT ![e] = activeAdmins]\n"
             "  /\\ boardKeyHolders' = [boardKeyHolders EXCEPT ![e] = @ \\cup activeAdmins]",
             "  /\\ adminKeyWraps' = [adminKeyWraps EXCEPT ![e] = Admins]\n"
             "  /\\ boardKeyHolders' = [boardKeyHolders EXCEPT ![e] = @ \\cup Admins]")],
           "RemovedAdminNoNewEpochWrap", "action")
add_mutant("V2DropAdminKeyWrapAtOpen", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_ADMIN_CFG,
           [("  /\\ adminKeyWraps' = [adminKeyWraps EXCEPT ![e] = activeAdmins]",
             "  /\\ adminKeyWraps' = [adminKeyWraps EXCEPT ![e] = {}]")],
           "EpochKeyCommitmentMatch")
add_mutant("V2SkipNotesRotationOnAdminRemoval", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_ADMIN_CFG,
           [("  /\\ adminNotesHolders' = nextAdmins",
             "  /\\ adminNotesHolders' = adminNotesHolders")],
           "AdminNotesIsolation")
add_mutant("V2RollbackBelowAuditLiveEpoch", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_ORDER_CFG,
           [("  /\\ targetLive >= maxAuditLive", "  /\\ TRUE")],
           "LiveEpochNeverBelowAudit")
add_mutant("V2BreakBackChain", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_CFG,
           [("  /\\ backChain' = [backChain EXCEPT ![e] = e - 1]",
             "  /\\ backChain' = [backChain EXCEPT ![e] = 0]")],
           "BackChainIntegrity")
add_mutant("V2DropAdminSquatOverride", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_RULEC_CFG,
           [("  /\\ (u \\notin squatted[e] \\/ w \\in activeAdmins)",
             "  /\\ u \\notin squatted[e]")],
           "LiveHonestWrapped", "temporal")
add_mutant("V2DropAdminSquatOverrideChurn", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_RULEC_CHURN_CFG,
           [("  /\\ (u \\notin squatted[e] \\/ w \\in activeAdmins)",
             "  /\\ u \\notin squatted[e]")],
           "LiveHonestWrapped", "temporal", heavy=True)
add_mutant("V2SkipSetAdminEpochWrap", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_RULEC_CHURN_CFG,
           [("  /\\ adminKeyWraps' = [e \\in Epochs |->\n"
             "       IF e \\in epochOpened THEN adminKeyWraps[e] \\cup nextAdmins ELSE adminKeyWraps[e]]\n"
             "  /\\ boardKeyHolders' = [e \\in Epochs |->\n"
             "       IF e \\in epochOpened THEN boardKeyHolders[e] \\cup nextAdmins ELSE boardKeyHolders[e]]\n"
             "  /\\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,\n"
             "                 maxAuditLive, maxActivatedEpoch, admitted, pendingBans,\n"
             "                 bannedAtOpen, banAt, joined, sealedJ, claimed, cosClaims,\n"
             "                 wrapped,",
             "  /\\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,\n"
             "                 maxAuditLive, maxActivatedEpoch, admitted, pendingBans,\n"
             "                 bannedAtOpen, banAt, joined, sealedJ, claimed, cosClaims,\n"
             "                 wrapped, boardKeyHolders, adminKeyWraps,")],
           "LiveHonestWrapped", "temporal", heavy=True)
add_mutant("V2DropOpenEpochFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A e \\in Epochs : WF_vars(OpenEpoch(e))", "  /\\ TRUE")],
           "LiveEveryEpochResolved", "temporal")
add_mutant("V2DropEpochActivateFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A e \\in Epochs : WF_vars(EpochActivate(e))", "  /\\ TRUE")],
           "LiveEveryEpochResolved", "temporal")
add_mutant("V2DropWitnessCosignFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ (IF K >= 1 THEN \\A e \\in Epochs : WF_vars(WitnessCosign(e)) ELSE TRUE)",
             "  /\\ TRUE")],
           "LiveHonestWrapped", "temporal")
add_mutant("V2DropWitnessRecoverFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ WF_vars(WitnessRecoverSetWitnesses)", "  /\\ TRUE")],
           "WitnessLossRecovery", "temporal")
add_mutant("V2DropMemberJoinFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A u \\in Members, e \\in Epochs : WF_vars(MemberJoin(u, e))",
             "  /\\ TRUE")],
           "LiveHonestWrapped", "temporal")
add_mutant("V2DropSealFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A e \\in Epochs : WF_vars(CoordinatorSeal(e))", "  /\\ TRUE")],
           "LiveHonestWrapped", "temporal")
add_mutant("V2DropMemberClaimFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A u \\in Members, e \\in Epochs : WF_vars(MemberClaim(u, e))",
             "  /\\ TRUE")],
           "LiveHonestWrapped", "temporal")
add_mutant("V2DropMemberWrapFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A u \\in Members, e \\in Epochs :\n"
             "       WF_vars(\\E w \\in (Members \\cup Admins) : ActivePeerOrAdminWrap(w, u, e))",
             "  /\\ TRUE")],
           "LiveHonestWrapped", "temporal")
add_mutant("V2DropMemberRetrieveFairness", "OperatorBlindKeyWrap", WRAP_SRC, WRAP_LIVE_CFG,
           [("  /\\ \\A u \\in Members, e \\in Epochs : WF_vars(MemberRetrieveWrap(u, e))",
             "  /\\ TRUE")],
           "LiveHonestWrapped", "temporal")

# ---------------------------------------------------------------------------
# Negative mutants: KeyBoundBanning
# ---------------------------------------------------------------------------
add_mutant("V2DropBanEvictionCheck", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ s \\notin bannedAtOpen[e]", "  /\\ TRUE")],
           "PermanentKeyEviction")
add_mutant("V2BanningStaleFreeze", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = ActiveBannedSecrets]",
             "  /\\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = {}]")],
           "PermanentKeyEviction")
add_mutant("V2ShiftBanArrayOnRevoke", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("     /\\ banArray' = [banArray EXCEPT ![idx] = Tombstone]",
             "     /\\ banArray' = [j \\in 1..(Len(banArray) - 1) |-> "
             "IF j < idx THEN banArray[j] ELSE banArray[j + 1]]")],
           "TombstoneChunkStability", "action")
add_mutant("V2AllowBanRedirection", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ target = c.sec", "  /\\ target # c.sec")],
           "NoBanRedirection")
add_mutant("V2BanDoesNotSuspend", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("     /\\ handleStatus' = [h \\in Handles |->\n"
             "           IF h \\in newlySusp THEN \"suspended\" ELSE handleStatus[h]]",
             "     /\\ handleStatus' = handleStatus")],
           "BanSuspendsExistingActiveHandle", "action")
add_mutant("V2CorruptHandleBanIdx", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("           IF h \\in newlySusp THEN newIdx ELSE handleBanIdx[h]]",
             "           IF h \\in newlySusp THEN 0 ELSE handleBanIdx[h]]")],
           "HandleBanConsistency")
add_mutant("V2RevokeRestoresWrongOwner", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("     /\\ handleStatus' = [h \\in Handles |->\n"
             "           IF handleOwner[h] = s /\\ handleBanIdx[h] = idx /\\ handleStatus[h] = \"suspended\"\n"
             "           THEN \"active\" ELSE handleStatus[h]]\n"
             "     /\\ handleBanIdx' = [h \\in Handles |->\n"
             "           IF handleOwner[h] = s /\\ handleBanIdx[h] = idx /\\ handleStatus[h] = \"suspended\"\n"
             "           THEN 0 ELSE handleBanIdx[h]]",
             "     /\\ handleStatus' = [h \\in Handles |->\n"
             "           IF handleStatus[h] = \"suspended\"\n"
             "           THEN \"active\" ELSE handleStatus[h]]\n"
             "     /\\ handleBanIdx' = [h \\in Handles |-> 0]")],
           "RevokeOnlyRestoresTarget", "action")
add_mutant("V2HijackActiveHandle", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ handleStatus[h] = \"none\"",
             "  /\\ handleStatus[h] \\in {\"none\", \"active\"}")],
           "FirstClaimWinsByPersonaName", "action")
add_mutant("V2AllowHijackSuspendedHandle", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ handleStatus[h] = \"none\"",
             "  /\\ handleStatus[h] \\in {\"none\", \"suspended\"}")],
           "PersonaNameSuspendedOnBan", "action")
add_mutant("V2TwoNamesPerPersona", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ ~\\E h2 \\in Handles : handleOwner[h2] = s /\\ handleStatus[h2] # \"none\"",
             "  /\\ TRUE")],
           "OneNamePerPersona")
add_mutant("V2RegisterNameOldEpoch", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ ce = liveEpoch\n  /\\ [sec |-> s, epoch |-> ce] \\in claims",
             "  /\\ [sec |-> s, epoch |-> ce] \\in claims")],
           "PersonaNameBoundToL", "action")
add_mutant("V2BanTogglesAuthSeq", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ UNCHANGED <<claims, bannedAtOpen, handleOwner,\n"
             "                 epochOpened, liveEpoch, authToggle>>",
             "  /\\ authToggle' = 1 - authToggle\n"
             "  /\\ UNCHANGED <<claims, bannedAtOpen, handleOwner,\n"
             "                 epochOpened, liveEpoch>>")],
           "AuthSeqExact", "action")
add_mutant("V2OpenEpochSkipsAuthSeq", "KeyBoundBanning", BAN_SRC, BAN_CFG,
           [("  /\\ authToggle' = 1 - authToggle\n"
             "  /\\ UNCHANGED <<claims, banArray, handleOwner, handleStatus, handleBanIdx,\n"
             "                 wasSuspended, liveEpoch>>",
             "  /\\ UNCHANGED <<claims, banArray, handleOwner, handleStatus, handleBanIdx,\n"
             "                 wasSuspended, liveEpoch, authToggle>>")],
           "AuthSeqExact", "action")

# ---------------------------------------------------------------------------
# Negative mutants: ModeratorSlots
# ---------------------------------------------------------------------------
add_mutant("V2ModBansBoundModWithoutQuorum", "ModeratorSlots", MOD_SRC, MOD_CFG,
           [("  /\\ actor = \"quorum\"", "  /\\ TRUE")],
           "BoundModBanRequiresQuorum")
add_mutant("V2BypassBoundModViaUnbound", "ModeratorSlots", MOD_SRC, MOD_CFG,
           [("  /\\ (slot = 1 \\/ s \\notin modAccept)", "  /\\ TRUE")],
           "BoundModBanRequiresQuorum")
add_mutant("V2DropBoundModImmediateStrip", "ModeratorSlots", MOD_SRC, MOD_CFG,
           [("  /\\ modRoster' = modRoster \\ {s}",
             "  /\\ modRoster' = modRoster")],
           "BoundModBanImmediatelyStrips")
add_mutant("V2FreezeSlot0OnlyMod", "ModeratorSlots", MOD_SRC, MOD_CFG,
           [("  /\\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = {b.sec : b \\in banned}]",
             "  /\\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = {b.sec : b \\in {x \\in banned : x.slot = 0}}]")],
           "NoModActionAfterEviction")
add_mutant("V2AllowSlot1ModAction", "ModeratorSlots", MOD_SRC, MOD_CFG,
           [("  /\\ s \\in modRoster\n"
             "  /\\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \\in claims\n"
             "  /\\ modActionValid'",
             "  /\\ s \\in modRoster\n"
             "  /\\ \\E sl \\in Slots : [sec |-> s, epoch |-> liveEpoch, slot |-> sl] \\in claims\n"
             "  /\\ modActionValid'")],
           "ModActionRequiresLiveSlot0Claim")
add_mutant("V2DropModRosterCheckMod", "ModeratorSlots", MOD_SRC, MOD_CFG,
           [("ModAction(s) ==\n"
             "  /\\ s \\in modRoster\n"
             "  /\\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \\in claims",
             "ModAction(s) ==\n"
             "  /\\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \\in claims")],
           "ModActionRequiresLiveSlot0Claim")

# ---------------------------------------------------------------------------
# Negative mutants: RecoveryLock
# ---------------------------------------------------------------------------
add_mutant("V2RecoveryExecuteEarly", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ t2 - t1 >= LockTicks", "  /\\ TRUE")],
           "ExecuteRespectsTimeLock", "action")
add_mutant("V2RecoveryNonCoveringT1", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ t1 \\in proposals[p].at..now", "  /\\ t1 \\in 0..now")],
           "ExecuteRespectsTimeLock", "action")
add_mutant("V2RecoveryAllowTwoPending", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ PendingSeqs = {}", "  /\\ TRUE")],
           "OnePending")
add_mutant("V2RecoveryExecuteCanceled", "RecoveryLock", REC_SRC, REC_CFG,
           [("RecoveryExecute(p, t1, t2) ==\n"
             "  /\\ p \\in 1..MaxSeq\n"
             "  /\\ proposals[p].status = \"pending\"",
             "RecoveryExecute(p, t1, t2) ==\n"
             "  /\\ p \\in 1..MaxSeq\n"
             "  /\\ proposals[p].status \\in {\"pending\", \"canceled\"}")],
           "AdminSetChangeOnlyByLockedExecute", "action")
add_mutant("V2RecoveryCancelAppliesTarget", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ UNCHANGED <<now, nextSeq, activeAdmins, authToggle, executedCount>>",
             "  /\\ activeAdmins' = proposals[p].target\n"
             "  /\\ UNCHANGED <<now, nextSeq, authToggle, executedCount>>")],
           "AdminSetChangeOnlyByLockedExecute", "action")
add_mutant("V2RecoverySkipTargetApply", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ proposals' = [proposals EXCEPT ![p].status = \"executed\"]\n"
             "  /\\ activeAdmins' = proposals[p].target",
             "  /\\ proposals' = [proposals EXCEPT ![p].status = \"executed\"]\n"
             "  /\\ activeAdmins' = activeAdmins")],
           "ExecuteAppliesTarget", "action")
add_mutant("V2RecoveryProposeTogglesAuth", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ UNCHANGED <<now, activeAdmins, authToggle, executedCount>>",
             "  /\\ authToggle' = 1 - authToggle\n"
             "  /\\ UNCHANGED <<now, activeAdmins, executedCount>>")],
           "RecoveryAuthSeqExact", "action")
add_mutant("V2RecoveryCancelTogglesAuth", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ UNCHANGED <<now, nextSeq, activeAdmins, authToggle, executedCount>>",
             "  /\\ authToggle' = 1 - authToggle\n"
             "  /\\ UNCHANGED <<now, nextSeq, activeAdmins, executedCount>>")],
           "RecoveryAuthSeqExact", "action")
add_mutant("V2RecoveryExecuteSkipsAuth", "RecoveryLock", REC_SRC, REC_CFG,
           [("  /\\ authToggle' = 1 - authToggle",
             "  /\\ authToggle' = authToggle")],
           "RecoveryAuthSeqExact", "action")

# ---------------------------------------------------------------------------
# Negative mutants: Polls
# ---------------------------------------------------------------------------
add_mutant("V2AllowDuplicateNullifier", "Polls", POLL_SRC, POLL_CFG,
           [("  /\\ voteCount[s] = 0", "  /\\ voteCount[s] < 2")],
           "UniqueNullifier")
add_mutant("V2AllowCrossEpochVote", "Polls", POLL_SRC, POLL_CFG,
           [("  /\\ liveEpoch = 1\n  /\\ ~pollSealed",
             "  /\\ liveEpoch \\in Epochs\n  /\\ ~pollSealed")],
           "NoCrossEpochVote")
add_mutant("V2AcceptStuffedPollSeal", "Polls", POLL_SRC, POLL_CFG,
           [("     IF stuffing \\/ dup", "     IF FALSE")],
           "PollSealNoStuffing")
add_mutant("V2PollSkipEpochCheck", "Polls", POLL_SRC, POLL_CFG,
           [("  /\\ LET stuffing == \\E r \\in S : r.epoch # 1 \\/ ~r.proof",
             "  /\\ LET stuffing == \\E r \\in S : ~r.proof")],
           "PollSealNoStuffing")
add_mutant("V2PollSkipDupCheck", "Polls", POLL_SRC, POLL_CFG,
           [("     IF stuffing \\/ dup", "     IF stuffing")],
           "UniqueSealedVoter")
add_mutant("V2AllowEarlyPollSeal", "Polls", POLL_SRC, POLL_CFG,
           [("CoordinatorPollSeal(S) ==\n  /\\ liveEpoch = 2",
             "CoordinatorPollSeal(S) ==\n  /\\ liveEpoch \\in Epochs")],
           "PollSealOnlyAfterClose")

# ---------------------------------------------------------------------------
# Negative mutants: AuthorityQuorum
# ---------------------------------------------------------------------------
add_mutant("V2SubMajorityQuorum", "AuthorityQuorum", QUORUM_SRC, QUORUM_HONEST_CFG,
           [], "UniqueCertified", const_override=("QuorumSize = 2", "QuorumSize = 1"))
add_mutant("V2HonestDoubleSignHonest", "AuthorityQuorum", QUORUM_SRC, QUORUM_HONEST_CFG,
           [("  /\\ \\A a \\in S \\ Byz : signed[a] = {} \\/ signed[a] = {v}",
             "  /\\ TRUE")],
           "UniqueCertified")
add_mutant("V2HonestDoubleSignByz", "AuthorityQuorum", QUORUM_SRC, QUORUM_BYZ_CFG,
           [("  /\\ \\A a \\in S \\ Byz : signed[a] = {} \\/ signed[a] = {v}",
             "  /\\ TRUE")],
           "ConflictingQuorumsExposeByzantine")
add_mutant("V2ByzSubMajority", "AuthorityQuorum", QUORUM_SRC, QUORUM_BYZ_CFG,
           [], "ConflictingQuorumsExposeByzantine",
           const_override=("QuorumSize = 2", "QuorumSize = 1"))

(out / "sha256-v2.txt").write_text("".join(
    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
    for p in sorted(out.iterdir()) if p.is_file()))

env = dict(os.environ)
env["JAVA_TOOL_OPTIONS"] = (
    env.get("JAVA_TOOL_OPTIONS", "") + " -Xmx" + env.get("TLC_HEAP", "2g"))
timeout = int(env.get("TLC_TIMEOUT", "3600"))
workers = max(1, int(env.get("TLC_WORKERS", "1")))
suite_start = time.monotonic()


def run_one(entry, tlc_workers):
    name, module, expected, kind, require, exact_states, _ = entry
    t0 = time.monotonic()
    job_dir = out / f"job-{name}"
    job_dir.mkdir(exist_ok=True)
    tmp_dir = job_dir / "tmp"
    tmp_dir.mkdir(exist_ok=True)
    tla_copy = job_dir / f"{module}.tla"
    if not tla_copy.exists():
        os.link(out / f"{module}.tla", tla_copy)
    cfg_copy = job_dir / f"{name}.cfg"
    if not cfg_copy.exists():
        os.link(out / f"{name}.cfg", cfg_copy)
    sub_env = dict(env)
    sub_env["TMPDIR"] = str(tmp_dir)
    sub_env["JAVA_TOOL_OPTIONS"] = (
        env["JAVA_TOOL_OPTIONS"] + f" -Djava.io.tmpdir={tmp_dir}")
    logfile = out / f"{name}.log"
    with logfile.open("w") as log:
        try:
            code = subprocess.run(
                ["tlc", "-workers", str(tlc_workers),
                 "-metadir", str(job_dir / "states"),
                 "-config", str(cfg_copy),
                 str(tla_copy)],
                cwd=str(job_dir),
                stdout=log, stderr=subprocess.STDOUT, env=sub_env, check=False,
                timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            code = None
    elapsed = time.monotonic() - t0
    text = logfile.read_text()
    matches = DISTINCT_RE.findall(text)
    distinct = int(matches[-1].replace(",", "")) if matches else None
    if expected:
        want_code, message = EXPECT[kind]
        ok = code == want_code and message.format(expected) in text
    else:
        ok = (code == 0
              and "Model checking completed. No error has been found." in text
              and distinct is not None
              and (exact_states is None or distinct == exact_states))
    ok = ok and all(r in text for r in require)
    states_info = f", {distinct} distinct states" if distinct is not None else ""
    line = f"{'PASS' if ok else 'FAIL'} {name} ({elapsed:.1f}s{states_info})"
    if expected:
        line += f" [expected {kind} {expected}]"
    return ok, name, line, code, text


ordered = [c for c in checks if c[6]] + [c for c in checks if not c[6]]
with ThreadPoolExecutor(max_workers=workers) as pool:
    results = list(pool.map(
        lambda c: run_one(c, 2 if c[6] and workers >= 2 else 1), ordered))

failures = []
with (out / "summary-v2.txt").open("w") as summary:
    for ok, name, line, code, text in results:
        summary.write(line + "\n")
        print(line, flush=True)
        if not ok:
            failures.append((name, code, text))

if failures:
    print(f"\n{len(failures)} check(s) FAILED:", flush=True)
    for name, code, text in failures:
        print(f"=== FAIL {name} (exit={code}) ===\n" + text[-4000:], flush=True)
    sys.exit(1)

total_elapsed = time.monotonic() - suite_start
print(f"All {len(checks)} v2 checks passed in {total_elapsed:.1f}s.", flush=True)
