---------------------------- MODULE ModeratorSlots ----------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Secrets, Handles, MaxEpoch

ASSUME Secrets # {} /\ Handles # {} /\ MaxEpoch >= 3

Epochs == 1..MaxEpoch
Slots == {0, 1}
SymSecrets == Permutations(Secrets)

VARIABLES
  claims, modAccept, modRoster, banned, bannedAtOpen,
  epochOpened, liveEpoch, modActionValid,
  modActedAfterEviction, slot1BannedModActed

vars == <<
  claims, modAccept, modRoster, banned, bannedAtOpen,
  epochOpened, liveEpoch, modActionValid,
  modActedAfterEviction, slot1BannedModActed
>>

Init ==
  /\ claims = {}
  /\ modAccept = {}
  /\ modRoster = {}
  /\ banned = {}
  /\ bannedAtOpen = [e \in Epochs |-> {}]
  /\ epochOpened = {1}
  /\ liveEpoch = 1
  /\ modActionValid = TRUE
  /\ modActedAfterEviction = FALSE
  /\ slot1BannedModActed = {}

SubmitClaim(s, e, slot) ==
  /\ s \in Secrets /\ e \in epochOpened /\ slot \in Slots
  /\ s \notin bannedAtOpen[e]
  /\ [sec |-> s, epoch |-> e, slot |-> slot] \notin claims
  /\ claims' = claims \cup {[sec |-> s, epoch |-> e, slot |-> slot]}
  /\ UNCHANGED <<modAccept, modRoster, banned, bannedAtOpen,
                 epochOpened, liveEpoch, modActionValid,
                 modActedAfterEviction, slot1BannedModActed>>

ModAccept(s) ==
  /\ s \in Secrets
  /\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \in claims
  /\ s \notin modAccept
  /\ ~\E b \in banned : b.sec = s /\ b.slot = 0
  /\ modAccept' = modAccept \cup {s}
  /\ UNCHANGED <<claims, modRoster, banned, bannedAtOpen,
                 epochOpened, liveEpoch, modActionValid,
                 modActedAfterEviction, slot1BannedModActed>>

SetModeratorRoster(s) ==
  /\ s \in modAccept
  /\ s \notin {b.sec : b \in banned}
  /\ s \notin modRoster
  /\ modRoster' = modRoster \cup {s}
  /\ UNCHANGED <<claims, modAccept, banned, bannedAtOpen,
                 epochOpened, liveEpoch, modActionValid,
                 modActedAfterEviction, slot1BannedModActed>>

\* Banning a moderator's bound slot-0 handle requires Admin quorum and immediately strips modRoster.
BanBoundSlot0(s, actor) ==
  /\ s \in modAccept
  /\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \in claims
  /\ actor \in {"mod", "quorum"}
  /\ actor = "quorum"
  /\ ~\E b \in banned : b.sec = s /\ b.slot = 0
  /\ banned' = banned \cup {[sec |-> s, slot |-> 0, actor |-> actor, openAt |-> Cardinality(epochOpened)]}
  /\ modRoster' = modRoster \ {s}
  /\ UNCHANGED <<claims, modAccept, bannedAtOpen, epochOpened, liveEpoch,
                 modActionValid, modActedAfterEviction, slot1BannedModActed>>

\* Banning a moderator's ZK-unlinkable slot-1 handle never directly modifies modRoster;
\* eviction at the next epoch relies solely on frozen B refusing slot-0 claims.
BanUnbound(s, slot) ==
  /\ s \in Secrets /\ slot \in Slots
  /\ (slot = 1 \/ s \notin modAccept)
  /\ [sec |-> s, epoch |-> liveEpoch, slot |-> slot] \in claims
  /\ ~\E b \in banned : b.sec = s /\ b.slot = slot
  /\ banned' = banned \cup {[sec |-> s, slot |-> slot, actor |-> "mod", openAt |-> Cardinality(epochOpened)]}
  /\ UNCHANGED <<claims, modAccept, modRoster, bannedAtOpen,
                 epochOpened, liveEpoch, modActionValid,
                 modActedAfterEviction, slot1BannedModActed>>

ModAction(s) ==
  /\ s \in modRoster
  /\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \in claims
  /\ modActionValid' = (modActionValid /\ s \in modRoster
                        /\ [sec |-> s, epoch |-> liveEpoch, slot |-> 0] \in claims
                        /\ ~\E b \in banned : b.sec = s /\ b.slot = 0)
  /\ modActedAfterEviction' =
       (modActedAfterEviction \/ \E b \in banned : b.sec = s /\ b.openAt < liveEpoch)
  /\ slot1BannedModActed' =
       IF \E b \in banned : b.sec = s /\ b.slot = 1 /\ b.openAt = liveEpoch
       THEN slot1BannedModActed \cup {s}
       ELSE slot1BannedModActed
  /\ UNCHANGED <<claims, modAccept, modRoster, banned, bannedAtOpen,
                 epochOpened, liveEpoch>>

OpenEpoch(e) ==
  /\ e \in Epochs /\ e > 1 /\ e \notin epochOpened /\ (e - 1) \in epochOpened
  /\ epochOpened' = epochOpened \cup {e}
  /\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = {b.sec : b \in banned}]
  /\ UNCHANGED <<claims, modAccept, modRoster, banned, liveEpoch,
                 modActionValid, modActedAfterEviction, slot1BannedModActed>>

ActivateEpoch(e) ==
  /\ e \in epochOpened /\ e = liveEpoch + 1
  /\ liveEpoch' = e
  /\ UNCHANGED <<claims, modAccept, modRoster, banned, bannedAtOpen,
                 epochOpened, modActionValid, modActedAfterEviction,
                 slot1BannedModActed>>

Done == UNCHANGED vars

Next ==
  \/ \E s \in Secrets, e \in Epochs, slot \in Slots : SubmitClaim(s, e, slot)
  \/ \E s \in Secrets : ModAccept(s)
  \/ \E s \in Secrets : SetModeratorRoster(s)
  \/ \E s \in Secrets, actor \in {"mod", "quorum"} : BanBoundSlot0(s, actor)
  \/ \E s \in Secrets, slot \in Slots : BanUnbound(s, slot)
  \/ \E s \in Secrets : ModAction(s)
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : ActivateEpoch(e)
  \/ Done

SafetySpec == Init /\ [][Next]_vars

TypeOK ==
  /\ liveEpoch \in Epochs
  /\ modRoster \subseteq modAccept

BoundModBanRequiresQuorum ==
  \A b \in banned : (b.slot = 0 /\ b.sec \in modAccept) => b.actor = "quorum"

BoundModBanImmediatelyStrips ==
  \A b \in banned : (b.slot = 0 /\ b.sec \in modAccept) => b.sec \notin modRoster

NoModActionAfterEviction == ~modActedAfterEviction

NoClaimAfterBanEpoch ==
  \A e \in epochOpened, b \in banned :
    b.openAt < e => ~\E sl \in Slots : [sec |-> b.sec, epoch |-> e, slot |-> sl] \in claims

ModActionRequiresLiveSlot0Claim == modActionValid

\* Reachability witnesses
NeverSlot1ModActsInDeferralAndEvicted ==
  ~(\E s \in slot1BannedModActed, b \in banned :
      b.sec = s /\ b.slot = 1 /\ b.openAt < liveEpoch)
NeverQuorumBanBoundMod ==
  ~(\E b \in banned : b.slot = 0 /\ b.sec \in modAccept)
=============================================================================
