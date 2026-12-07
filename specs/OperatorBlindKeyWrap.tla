------------------------ MODULE OperatorBlindKeyWrap ------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS K, Members, Admins, MaxEpoch

ASSUME K \in {0, 1} /\ MaxEpoch >= 2 /\ Members # {} /\ Admins # {}
       /\ Members \cap Admins = {}

Epochs == 1..MaxEpoch
Actors == Members \cup Admins \cup {"ghost"}
SymAdmins == Permutations(Admins)

VARIABLES
  epochOpened, activated, superseded, liveEpoch,
  maxAuditLive, maxActivatedEpoch,
  admitted, activeAdmins, pendingBans, bannedAtOpen, banAt,
  joined, sealedJ, claimed, cosClaims, wrapped, boardKeyHolders,
  adminKeyWraps, adminNotesHolders, adminsAtOpen,
  witnessUp, hadOutage, hadRecovery, witnessedEpoch,
  auditSize, migrations, backChain, squatted, inviteReadHolders,
  rogueActivateAlarm, wrapperEligible, squatOverrideValid

vars == <<
  epochOpened, activated, superseded, liveEpoch,
  maxAuditLive, maxActivatedEpoch,
  admitted, activeAdmins, pendingBans, bannedAtOpen, banAt,
  joined, sealedJ, claimed, cosClaims, wrapped, boardKeyHolders,
  adminKeyWraps, adminNotesHolders, adminsAtOpen,
  witnessUp, hadOutage, hadRecovery, witnessedEpoch,
  auditSize, migrations, backChain, squatted, inviteReadHolders,
  rogueActivateAlarm, wrapperEligible, squatOverrideValid
>>

IsEligibleWrapper(w, e) ==
  \/ (w \in activeAdmins /\ w \in boardKeyHolders[e])
  \/ (w \in Members /\ w \in boardKeyHolders[e]
      /\ w \notin bannedAtOpen[e] /\ w \notin inviteReadHolders[e])

Init ==
  /\ epochOpened = {}
  /\ activated = {}
  /\ superseded = {}
  /\ liveEpoch = 0
  /\ maxAuditLive = 0
  /\ maxActivatedEpoch = 0
  /\ admitted = Members \cup Admins
  /\ activeAdmins = Admins
  /\ pendingBans = {}
  /\ bannedAtOpen = [e \in Epochs |-> {}]
  /\ banAt = [u \in Members |-> MaxEpoch + 1]
  /\ joined = [e \in Epochs |-> {}]
  /\ sealedJ = [e \in Epochs |-> {}]
  /\ claimed = [e \in Epochs |-> {}]
  /\ cosClaims = [e \in Epochs |-> {}]
  /\ wrapped = [e \in Epochs |-> {}]
  /\ boardKeyHolders = [e \in Epochs |-> {}]
  /\ adminKeyWraps = [e \in Epochs |-> {}]
  /\ adminNotesHolders = Admins
  /\ adminsAtOpen = [e \in Epochs |-> {}]
  /\ witnessUp = TRUE
  /\ hadOutage = FALSE
  /\ hadRecovery = FALSE
  /\ witnessedEpoch = 0
  /\ auditSize = 0
  /\ migrations = 0
  /\ backChain = [e \in Epochs |-> 0]
  /\ squatted = [e \in Epochs |-> {}]
  /\ inviteReadHolders = [e \in Epochs |-> {}]
  /\ rogueActivateAlarm = FALSE
  /\ wrapperEligible = TRUE
  /\ squatOverrideValid = TRUE

OpenEpoch(e) ==
  /\ e \in Epochs
  /\ e \notin epochOpened
  /\ (e = 1 \/ (e - 1) \in epochOpened)
  /\ epochOpened' = epochOpened \cup {e}
  /\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = pendingBans]
  /\ adminKeyWraps' = [adminKeyWraps EXCEPT ![e] = activeAdmins]
  /\ boardKeyHolders' = [boardKeyHolders EXCEPT ![e] = @ \cup activeAdmins]
  /\ adminsAtOpen' = [adminsAtOpen EXCEPT ![e] = activeAdmins]
  /\ backChain' = [backChain EXCEPT ![e] = e - 1]
  /\ superseded' = IF e >= 2 /\ (e - 1) \notin activated
                   THEN superseded \cup {e - 1} ELSE superseded
  /\ auditSize' = e
  /\ maxAuditLive' = IF liveEpoch > maxAuditLive THEN liveEpoch ELSE maxAuditLive
  /\ UNCHANGED <<activated, liveEpoch, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, banAt, joined, sealedJ, claimed, cosClaims,
                 wrapped, adminNotesHolders, witnessUp, hadOutage, hadRecovery,
                 witnessedEpoch, migrations, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

EpochActivate(e) ==
  /\ e \in epochOpened
  /\ e \notin activated
  /\ e \notin superseded
  /\ e > liveEpoch
  /\ \A p \in 1..(e - 1) : p \in activated \/ p \in superseded
  /\ activated' = activated \cup {e}
  /\ liveEpoch' = e
  /\ maxActivatedEpoch' = IF e > maxActivatedEpoch THEN e ELSE maxActivatedEpoch
  /\ UNCHANGED <<epochOpened, superseded, maxAuditLive, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, boardKeyHolders, adminKeyWraps,
                 adminNotesHolders, adminsAtOpen, witnessUp, hadOutage,
                 hadRecovery, witnessedEpoch, auditSize, migrations, backChain,
                 squatted, inviteReadHolders, rogueActivateAlarm,
                 wrapperEligible, squatOverrideValid>>

\* Malicious Coordinator attempts an out-of-order or superseded EpochActivate;
\* clients validate deterministically from state_log and raise a compromise alarm.
CoordinatorRogueActivate(e) ==
  /\ e \in Epochs
  /\ ~rogueActivateAlarm
  /\ ~( /\ e \in epochOpened
        /\ e \notin activated
        /\ e \notin superseded
        /\ e > liveEpoch
        /\ \A p \in 1..(e - 1) : p \in activated \/ p \in superseded )
  /\ rogueActivateAlarm' = TRUE
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, boardKeyHolders, adminKeyWraps,
                 adminNotesHolders, adminsAtOpen, witnessUp, hadOutage,
                 hadRecovery, witnessedEpoch, auditSize, migrations, backChain,
                 squatted, inviteReadHolders, wrapperEligible, squatOverrideValid>>

WitnessCosign(e) ==
  /\ K >= 1
  /\ witnessUp
  /\ e \in epochOpened
  /\ (witnessedEpoch < e \/ cosClaims[e] # claimed[e])
  /\ witnessedEpoch' = IF e > witnessedEpoch THEN e ELSE witnessedEpoch
  /\ cosClaims' = [ep \in Epochs |->
        IF ep <= e THEN cosClaims[ep] \cup claimed[ep] ELSE cosClaims[ep]]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 wrapped, boardKeyHolders, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, auditSize,
                 migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

WitnessOutage ==
  /\ K >= 1
  /\ witnessUp
  /\ 1 \in epochOpened
  /\ witnessUp' = FALSE
  /\ hadOutage' = TRUE
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, boardKeyHolders, adminKeyWraps,
                 adminNotesHolders, adminsAtOpen, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

WitnessRecoverSetWitnesses ==
  /\ K >= 1
  /\ ~witnessUp
  /\ activeAdmins # {}
  /\ witnessUp' = TRUE
  /\ hadRecovery' = TRUE
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, boardKeyHolders, adminKeyWraps,
                 adminNotesHolders, adminsAtOpen, hadOutage, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

\* Host migration that rolls back to audit_checkpoint may regress liveEpoch
\* no further than the audit-anchored live epoch (maxAuditLive).
HostMigrateRollback(targetLive) ==
  /\ 1 \in epochOpened
  /\ migrations < 2
  /\ targetLive \in 0..liveEpoch
  /\ targetLive >= maxAuditLive
  /\ liveEpoch' = targetLive
  /\ activated' = {e \in activated : e <= targetLive}
  /\ migrations' = migrations + 1
  /\ UNCHANGED <<epochOpened, superseded, maxAuditLive, maxActivatedEpoch,
                 admitted, activeAdmins, pendingBans, bannedAtOpen, banAt,
                 joined, sealedJ, claimed, cosClaims, wrapped, boardKeyHolders,
                 adminKeyWraps, adminNotesHolders, adminsAtOpen, witnessUp,
                 hadOutage, hadRecovery, witnessedEpoch, auditSize, backChain,
                 squatted, inviteReadHolders, rogueActivateAlarm,
                 wrapperEligible, squatOverrideValid>>

\* Option A: SetAdminSet wraps open epoch board_key_e(s) to newly added Admins
\* so they can immediately exercise Rule C overrides, while departing Admins lose them.
SetAdminSet(nextAdmins) ==
  /\ nextAdmins \subseteq Admins
  /\ nextAdmins # {}
  /\ nextAdmins # activeAdmins
  /\ activeAdmins' = nextAdmins
  /\ adminNotesHolders' = nextAdmins
  /\ adminKeyWraps' = [e \in Epochs |->
       IF e \in epochOpened THEN adminKeyWraps[e] \cup nextAdmins ELSE adminKeyWraps[e]]
  /\ boardKeyHolders' = [e \in Epochs |->
       IF e \in epochOpened THEN boardKeyHolders[e] \cup nextAdmins ELSE boardKeyHolders[e]]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, pendingBans,
                 bannedAtOpen, banAt, joined, sealedJ, claimed, cosClaims,
                 wrapped, adminsAtOpen, witnessUp, hadOutage, hadRecovery,
                 witnessedEpoch, auditSize, migrations, backChain, squatted,
                 inviteReadHolders, rogueActivateAlarm,
                 wrapperEligible, squatOverrideValid>>

BanMember(u) ==
  /\ u \in Members
  /\ u \notin pendingBans
  /\ pendingBans' = pendingBans \cup {u}
  /\ banAt' = [banAt EXCEPT ![u] = Cardinality(epochOpened)]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 bannedAtOpen, joined, sealedJ, claimed, cosClaims, wrapped,
                 boardKeyHolders, adminKeyWraps, adminNotesHolders, adminsAtOpen,
                 witnessUp, hadOutage, hadRecovery, witnessedEpoch, auditSize,
                 migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

MemberJoin(u, e) ==
  /\ u \in admitted
  /\ e \in epochOpened
  /\ u \notin bannedAtOpen[e]
  /\ u \notin joined[e]
  /\ joined' = [joined EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, sealedJ, claimed, cosClaims,
                 wrapped, boardKeyHolders, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

CoordinatorSeal(e) ==
  /\ e \in epochOpened
  /\ sealedJ[e] # joined[e]
  /\ sealedJ' = [sealedJ EXCEPT ![e] = joined[e]]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, claimed, cosClaims,
                 wrapped, boardKeyHolders, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

MemberClaim(u, e) ==
  /\ u \in sealedJ[e]
  /\ e \in epochOpened
  /\ u \notin bannedAtOpen[e]
  /\ u \notin claimed[e]
  /\ claimed' = [claimed EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, cosClaims,
                 wrapped, boardKeyHolders, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

ActivePeerOrAdminWrap(w, u, e) ==
  /\ e \in epochOpened
  /\ IsEligibleWrapper(w, e)
  /\ u \in admitted
  /\ u \in joined[e] /\ u \in claimed[e]
  /\ u \notin bannedAtOpen[e]
  /\ (K = 0 \/ (witnessUp /\ witnessedEpoch >= e /\ u \in cosClaims[e]))
  /\ (u \notin squatted[e] \/ w \in activeAdmins)
  /\ u \notin wrapped[e]
  /\ wrapped' = [wrapped EXCEPT ![e] = @ \cup {u}]
  /\ wrapperEligible' = (wrapperEligible /\ IsEligibleWrapper(w, e))
  /\ squatOverrideValid' = (squatOverrideValid /\ (u \in squatted[e] => w \in activeAdmins))
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, boardKeyHolders, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm>>

MemberRetrieveWrap(u, e) ==
  /\ u \in wrapped[e]
  /\ u \notin boardKeyHolders[e]
  /\ boardKeyHolders' = [boardKeyHolders EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

\* Disclosed /claim invite path grants read-only access for e_mint (boardKeyHolders[e])
\* without granting wrap eligibility, peer-wrapper eligibility, or bypassing B_{e+1}.
InviteClaim(u, e) ==
  /\ u \in Members
  /\ e \in epochOpened /\ e < MaxEpoch
  /\ u \in bannedAtOpen[e]
  /\ u \notin inviteReadHolders[e]
  /\ inviteReadHolders' = [inviteReadHolders EXCEPT ![e] = @ \cup {u}]
  /\ boardKeyHolders' = [boardKeyHolders EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

\* Malicious member slot-squats a recipient slot (at most once per epoch);
\* Admin override (Rule C) defeats it.
MaliciousMemberSquat(u, e) ==
  /\ e \in epochOpened
  /\ u \in Members
  /\ squatted[e] = {}
  /\ u \notin wrapped[e]
  /\ squatted' = [squatted EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, claimed,
                 cosClaims, wrapped, boardKeyHolders, adminKeyWraps,
                 adminNotesHolders, adminsAtOpen, witnessUp, hadOutage,
                 hadRecovery, witnessedEpoch, auditSize, migrations, backChain,
                 inviteReadHolders, rogueActivateAlarm,
                 wrapperEligible, squatOverrideValid>>

\* Adversarial Coordinator Rule A/B probes (unfair, guarded against stuttering).
CoordinatorInjectGhost(e) ==
  /\ e \in epochOpened
  /\ "ghost" \notin claimed[e]
  /\ joined' = [joined EXCEPT ![e] = @ \cup {"ghost"}]
  /\ sealedJ' = [sealedJ EXCEPT ![e] = @ \cup {"ghost"}]
  /\ claimed' = [claimed EXCEPT ![e] = @ \cup {"ghost"}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, cosClaims, wrapped,
                 boardKeyHolders, adminKeyWraps, adminNotesHolders, adminsAtOpen,
                 witnessUp, hadOutage, hadRecovery, witnessedEpoch, auditSize,
                 migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

CoordinatorInjectBanned(e, u) ==
  /\ e \in epochOpened
  /\ u \in bannedAtOpen[e]
  /\ u \notin claimed[e]
  /\ joined' = [joined EXCEPT ![e] = @ \cup {u}]
  /\ sealedJ' = [sealedJ EXCEPT ![e] = @ \cup {u}]
  /\ claimed' = [claimed EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, cosClaims, wrapped,
                 boardKeyHolders, adminKeyWraps, adminNotesHolders, adminsAtOpen,
                 witnessUp, hadOutage, hadRecovery, witnessedEpoch, auditSize,
                 migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

CoordinatorInjectClaimNoJoin(e, u) ==
  /\ e \in epochOpened
  /\ u \in Members
  /\ u \notin joined[e]
  /\ u \notin claimed[e]
  /\ claimed' = [claimed EXCEPT ![e] = @ \cup {u}]
  /\ UNCHANGED <<epochOpened, activated, superseded, liveEpoch,
                 maxAuditLive, maxActivatedEpoch, admitted, activeAdmins,
                 pendingBans, bannedAtOpen, banAt, joined, sealedJ, cosClaims,
                 wrapped, boardKeyHolders, adminKeyWraps, adminNotesHolders,
                 adminsAtOpen, witnessUp, hadOutage, hadRecovery, witnessedEpoch,
                 auditSize, migrations, backChain, squatted, inviteReadHolders,
                 rogueActivateAlarm, wrapperEligible, squatOverrideValid>>

Done == UNCHANGED vars

SafetyNext ==
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : EpochActivate(e)
  \/ \E e \in Epochs : WitnessCosign(e)
  \/ WitnessOutage
  \/ WitnessRecoverSetWitnesses
  \/ \E u \in Members : BanMember(u)
  \/ \E u \in Members, e \in Epochs : MemberJoin(u, e)
  \/ \E e \in Epochs : CoordinatorSeal(e)
  \/ \E u \in Members, e \in Epochs : MemberClaim(u, e)
  \/ \E w \in (Members \cup Admins), u \in (Members \cup {"ghost"}), e \in Epochs :
       ActivePeerOrAdminWrap(w, u, e)
  \/ \E u \in (Members \cup {"ghost"}), e \in Epochs : MemberRetrieveWrap(u, e)
  \/ \E u \in Members, e \in Epochs : InviteClaim(u, e)
  \/ \E e \in Epochs : CoordinatorInjectGhost(e)
  \/ \E e \in Epochs, u \in Members : CoordinatorInjectBanned(e, u)
  \/ \E e \in Epochs, u \in Members : CoordinatorInjectClaimNoJoin(e, u)
  \/ Done

LivenessNext ==
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : EpochActivate(e)
  \/ \E e \in Epochs : WitnessCosign(e)
  \/ WitnessOutage
  \/ WitnessRecoverSetWitnesses
  \/ \E u \in Members, e \in Epochs : MemberJoin(u, e)
  \/ \E e \in Epochs : CoordinatorSeal(e)
  \/ \E u \in Members, e \in Epochs : MemberClaim(u, e)
  \/ \E w \in (Members \cup Admins), u \in Members, e \in Epochs :
       ActivePeerOrAdminWrap(w, u, e)
  \/ \E u \in Members, e \in Epochs : MemberRetrieveWrap(u, e)
  \/ Done

AdminNext ==
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : EpochActivate(e)
  \/ \E next \in SUBSET Admins : SetAdminSet(next)
  \/ \E u \in Members, e \in Epochs : MemberJoin(u, e)
  \/ \E e \in Epochs : CoordinatorSeal(e)
  \/ \E u \in Members, e \in Epochs : MemberClaim(u, e)
  \/ \E w \in (Members \cup Admins), u \in Members, e \in Epochs :
       ActivePeerOrAdminWrap(w, u, e)
  \/ \E u \in Members, e \in Epochs : MemberRetrieveWrap(u, e)
  \/ Done

EpochOrderNext ==
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : EpochActivate(e)
  \/ \E e \in Epochs : CoordinatorRogueActivate(e)
  \/ \E tl \in 0..MaxEpoch : HostMigrateRollback(tl)
  \/ Done

RuleCNext ==
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : EpochActivate(e)
  \/ \E u \in Members, e \in Epochs : MemberJoin(u, e)
  \/ \E e \in Epochs : CoordinatorSeal(e)
  \/ \E u \in Members, e \in Epochs : MemberClaim(u, e)
  \/ \E u \in Members, e \in Epochs : MaliciousMemberSquat(u, e)
  \/ \E w \in (Members \cup Admins), u \in Members, e \in Epochs :
       ActivePeerOrAdminWrap(w, u, e)
  \/ \E u \in Members, e \in Epochs : MemberRetrieveWrap(u, e)
  \/ Done

RuleCChurnNext ==
  \/ RuleCNext
  \/ \E next \in SUBSET Admins : SetAdminSet(next)

SafetySpec == Init /\ [][SafetyNext]_vars
AdminSafetySpec == Init /\ [][AdminNext]_vars
EpochOrderSpec == Init /\ [][EpochOrderNext]_vars

Fairness ==
  /\ \A e \in Epochs : WF_vars(OpenEpoch(e))
  /\ \A e \in Epochs : WF_vars(EpochActivate(e))
  /\ (IF K >= 1 THEN \A e \in Epochs : WF_vars(WitnessCosign(e)) ELSE TRUE)
  /\ WF_vars(WitnessRecoverSetWitnesses)
  /\ \A u \in Members, e \in Epochs : WF_vars(MemberJoin(u, e))
  /\ \A e \in Epochs : WF_vars(CoordinatorSeal(e))
  /\ \A u \in Members, e \in Epochs : WF_vars(MemberClaim(u, e))
  /\ \A u \in Members, e \in Epochs :
       WF_vars(\E w \in (Members \cup Admins) : ActivePeerOrAdminWrap(w, u, e))
  /\ \A u \in Members, e \in Epochs : WF_vars(MemberRetrieveWrap(u, e))

LivenessSpec == Init /\ [][LivenessNext]_vars /\ Fairness
RuleCLivenessSpec == Init /\ [][RuleCNext]_vars /\ Fairness
RuleCChurnLivenessSpec == Init /\ [][RuleCChurnNext]_vars /\ Fairness

TypeOK ==
  /\ epochOpened \subseteq Epochs
  /\ activated \subseteq Epochs
  /\ superseded \subseteq Epochs
  /\ liveEpoch \in 0..MaxEpoch
  /\ maxAuditLive \in 0..MaxEpoch
  /\ maxActivatedEpoch \in 0..MaxEpoch
  /\ admitted \subseteq Actors
  /\ activeAdmins \subseteq Admins
  /\ pendingBans \subseteq Members
  /\ auditSize \in 0..MaxEpoch

NodeBlindness ==
  /\ \A e \in Epochs : "ghost" \notin (wrapped[e] \cup boardKeyHolders[e] \cup adminKeyWraps[e])
  /\ "ghost" \notin adminNotesHolders

ClaimGateAntiLurkerWrap ==
  \A e \in Epochs, u \in Members :
    u \in wrapped[e] => (u \in claimed[e] /\ u \in joined[e])

WrapperEvidenceSoundness ==
  \A e \in Epochs, u \in Actors :
    /\ (u \in wrapped[e] =>
         (u \in admitted /\ u \notin bannedAtOpen[e]
          /\ (u \in adminKeyWraps[e] \/ (u \in claimed[e] /\ u \in joined[e]))))
    /\ (u \in boardKeyHolders[e] =>
         (u \in admitted
          /\ (u \in inviteReadHolders[e]
              \/ (u \notin bannedAtOpen[e] /\ (u \in adminKeyWraps[e] \/ (u \in claimed[e] /\ u \in joined[e]))))))

WrapperEligibilitySound == wrapperEligible
SquatOverrideAdminOnly == squatOverrideValid

OpenEpochBanDigestFloor ==
  \A e \in Epochs, u \in Members :
    u \in bannedAtOpen[e] =>
      /\ u \notin wrapped[e]
      /\ u \notin (boardKeyHolders[e] \ inviteReadHolders[e])

\* Ground-truth invariant independent of pendingBans.
FrozenBanExact ==
  \A e \in epochOpened, u \in Members :
    (u \in bannedAtOpen[e]) <=> (banAt[u] < e)

EpochKeyCommitmentMatch ==
  \A e \in epochOpened : adminsAtOpen[e] \subseteq adminKeyWraps[e]

AdminNotesIsolation ==
  adminNotesHolders \subseteq activeAdmins

RemovedAdminNoNewEpochWrap ==
  [][\A e \in (epochOpened' \ epochOpened) :
       /\ adminKeyWraps'[e] \subseteq activeAdmins
       /\ boardKeyHolders'[e] \cap (Admins \ activeAdmins) = {}]_vars

BackChainIntegrity ==
  \A e \in epochOpened : backChain[e] = e - 1

SupersededNeverActivated ==
  activated \cap superseded = {}

ActivateNotSuperseded ==
  [][\A e \in Epochs : e \in (activated' \ activated) => e \notin superseded]_vars

LiveEpochNeverBelowAudit ==
  liveEpoch >= maxAuditLive

AuditCheckpointContinuity == [][auditSize' >= auditSize]_vars
EpochActivateMonotonicWithoutRollback == [][migrations' = migrations => liveEpoch' >= liveEpoch]_vars
WrapRequiresLiveWitnessedSTH ==
  [][\A e \in Epochs : (K >= 1 /\ wrapped'[e] # wrapped[e]) => (witnessUp /\ witnessedEpoch >= e)]_vars
WrapRequiresCosignedClaim ==
  [][\A e \in Epochs, u \in Actors :
       (K >= 1 /\ u \in wrapped'[e] /\ u \notin wrapped[e]) => u \in cosClaims[e]]_vars

EnvStable == (K >= 1) => <>[]witnessUp

EveryEpochResolved ==
  \A e \in Epochs : <>(e \in activated \/ e \in superseded)

HonestMemberWrappedEveryEpoch ==
  \A u \in Members, e \in Epochs :
    ([] (u \notin pendingBans)) => <>(u \in boardKeyHolders[e] \/ e \in superseded)

LiveEveryEpochResolved == EnvStable => EveryEpochResolved
LiveHonestWrapped == EnvStable => HonestMemberWrappedEveryEpoch

WitnessLossRecovery ==
  (K >= 1 /\ ~witnessUp) ~> witnessUp

\* Reachability & liveness non-vacuity witnesses
NeverWrapHonest == \A u \in Members : u \notin boardKeyHolders[MaxEpoch]
NeverEvictBanned == ~\E u \in Members : u \in boardKeyHolders[1] /\ u \in bannedAtOpen[2]
NeverSupersedeWhileLive == ~(liveEpoch >= 1 /\ 2 \in superseded)
NeverRecoverWitnessLoss == ~hadRecovery
NeverBlockGhost ==
  ~(\E e \in Epochs : "ghost" \in claimed[e] /\ \E u \in Members : u \in wrapped[e])
NeverRogueActivateAlarm == ~rogueActivateAlarm
NeverRollbackLiveEpoch == ~(migrations > 0 /\ liveEpoch < maxActivatedEpoch)
NeverInviteReadBanned == \A e \in Epochs : inviteReadHolders[e] = {}
NeverWrapMemberAfterAdminRemoval ==
  ~(\E a \in Admins, e \in epochOpened, u \in Members :
      a \notin activeAdmins /\ a \notin adminsAtOpen[e] /\ u \in wrapped[e])
NeverFinishAllWraps ==
  EnvStable => []<>(MaxEpoch \notin activated \/ \E u \in Members : u \notin boardKeyHolders[MaxEpoch])
NeverFinishAllWrapsAfterRecovery ==
  EnvStable => []<>(~hadRecovery \/ MaxEpoch \notin activated \/ \E u \in Members : u \notin boardKeyHolders[MaxEpoch])
=============================================================================
