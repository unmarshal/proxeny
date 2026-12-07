-------------------------- MODULE KeyBoundBanning --------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS Secrets, Handles, MaxEpoch

ASSUME Secrets # {} /\ Handles # {} /\ MaxEpoch >= 3

Epochs == 1..MaxEpoch
SymBan == Permutations(Secrets) \cup Permutations(Handles)

VARIABLES
  claims, banArray, bannedAtOpen,
  handleOwner, handleStatus, handleBanIdx, wasSuspended,
  epochOpened, liveEpoch, authToggle

vars == <<
  claims, banArray, bannedAtOpen,
  handleOwner, handleStatus, handleBanIdx, wasSuspended,
  epochOpened, liveEpoch, authToggle
>>

Tombstone ==
  [kind |-> "tombstone", sec |-> "none", claimedSec |-> "none", openAt |-> 0]

ActiveBannedSecrets ==
  {banArray[idx].sec : idx \in {k \in 1..Len(banArray) : banArray[k].kind = "ban"}}

Init ==
  /\ claims = {}
  /\ banArray = <<>>
  /\ bannedAtOpen = [e \in Epochs |-> {}]
  /\ handleOwner = [h \in Handles |-> "none"]
  /\ handleStatus = [h \in Handles |-> "none"]
  /\ handleBanIdx = [h \in Handles |-> 0]
  /\ wasSuspended = {}
  /\ epochOpened = {1}
  /\ liveEpoch = 1
  /\ authToggle = 0

SubmitClaim(s, e) ==
  /\ s \in Secrets /\ e \in epochOpened
  /\ s \notin bannedAtOpen[e]
  /\ [sec |-> s, epoch |-> e] \notin claims
  /\ claims' = claims \cup {[sec |-> s, epoch |-> e]}
  /\ UNCHANGED <<banArray, bannedAtOpen, handleOwner, handleStatus, handleBanIdx,
                 wasSuspended, epochOpened, liveEpoch, authToggle>>

\* PersonaName must bind claim_epoch == L(s) and allow deferred-ban lead-window registration.
RegisterName(s, h, ce) ==
  /\ s \in Secrets /\ h \in Handles /\ ce \in Epochs
  /\ handleStatus[h] = "none"
  /\ ce = liveEpoch
  /\ [sec |-> s, epoch |-> ce] \in claims
  /\ ~\E h2 \in Handles : handleOwner[h2] = s /\ handleStatus[h2] # "none"
  /\ handleOwner' = [handleOwner EXCEPT ![h] = s]
  /\ handleStatus' = [handleStatus EXCEPT ![h] = "active"]
  /\ UNCHANGED <<claims, banArray, bannedAtOpen, handleBanIdx, wasSuspended,
                 epochOpened, liveEpoch, authToggle>>

BanHandle(c, target) ==
  /\ c \in claims
  /\ target \in Secrets
  /\ target = c.sec
  /\ target \notin ActiveBannedSecrets
  /\ Len(banArray) < 2
  /\ LET newIdx == Len(banArray) + 1
         curOpen == Cardinality(epochOpened)
         newlySusp == {h \in Handles : handleOwner[h] = target /\ handleStatus[h] = "active"} IN
     /\ banArray' = Append(banArray,
          [kind |-> "ban", sec |-> target, claimedSec |-> c.sec, openAt |-> curOpen])
     /\ handleStatus' = [h \in Handles |->
           IF h \in newlySusp THEN "suspended" ELSE handleStatus[h]]
     /\ handleBanIdx' = [h \in Handles |->
           IF h \in newlySusp THEN newIdx ELSE handleBanIdx[h]]
     /\ wasSuspended' = wasSuspended \cup newlySusp
  /\ UNCHANGED <<claims, bannedAtOpen, handleOwner,
                 epochOpened, liveEpoch, authToggle>>

RevokeBan(idx) ==
  /\ idx \in 1..Len(banArray)
  /\ banArray[idx].kind = "ban"
  /\ LET s == banArray[idx].sec IN
     /\ banArray' = [banArray EXCEPT ![idx] = Tombstone]
     /\ handleStatus' = [h \in Handles |->
           IF handleOwner[h] = s /\ handleBanIdx[h] = idx /\ handleStatus[h] = "suspended"
           THEN "active" ELSE handleStatus[h]]
     /\ handleBanIdx' = [h \in Handles |->
           IF handleOwner[h] = s /\ handleBanIdx[h] = idx /\ handleStatus[h] = "suspended"
           THEN 0 ELSE handleBanIdx[h]]
  /\ authToggle' = 1 - authToggle
  /\ UNCHANGED <<claims, bannedAtOpen, handleOwner, wasSuspended, epochOpened, liveEpoch>>

OpenEpoch(e) ==
  /\ e \in Epochs
  /\ e > 1
  /\ e \notin epochOpened
  /\ (e - 1) \in epochOpened
  /\ epochOpened' = epochOpened \cup {e}
  /\ bannedAtOpen' = [bannedAtOpen EXCEPT ![e] = ActiveBannedSecrets]
  /\ authToggle' = 1 - authToggle
  /\ UNCHANGED <<claims, banArray, handleOwner, handleStatus, handleBanIdx,
                 wasSuspended, liveEpoch>>

ActivateEpoch(e) ==
  /\ e \in epochOpened
  /\ e = liveEpoch + 1
  /\ liveEpoch' = e
  /\ UNCHANGED <<claims, banArray, bannedAtOpen, handleOwner, handleStatus,
                 handleBanIdx, wasSuspended, epochOpened, authToggle>>

Done == UNCHANGED vars

Next ==
  \/ \E s \in Secrets, e \in Epochs : SubmitClaim(s, e)
  \/ \E s \in Secrets, h \in Handles, ce \in Epochs : RegisterName(s, h, ce)
  \/ \E c \in claims, target \in Secrets : BanHandle(c, target)
  \/ \E idx \in 1..Len(banArray) : RevokeBan(idx)
  \/ \E e \in Epochs : OpenEpoch(e)
  \/ \E e \in Epochs : ActivateEpoch(e)
  \/ Done

SafetySpec == Init /\ [][Next]_vars

TypeOK ==
  /\ claims \subseteq [sec: Secrets, epoch: Epochs]
  /\ Len(banArray) <= 2
  /\ liveEpoch \in Epochs

\* Ground truth against banArray.openAt rather than bannedAtOpen.
PermanentKeyEviction ==
  \A c \in claims :
    ~\E k \in 1..Len(banArray) :
      banArray[k].kind = "ban" /\ banArray[k].sec = c.sec /\ banArray[k].openAt < c.epoch

TombstoneChunkStability ==
  [][Len(banArray') >= Len(banArray) /\
     \A idx \in 1..Len(banArray) :
       banArray'[idx] = banArray[idx] \/ banArray'[idx] = Tombstone]_vars

NoBanRedirection ==
  \A idx \in 1..Len(banArray) :
    banArray[idx].kind = "ban" =>
      (banArray[idx].sec = banArray[idx].claimedSec
       /\ \E c \in claims : c.sec = banArray[idx].sec)

HandleBanConsistency ==
  \A h \in Handles :
    /\ (handleStatus[h] = "suspended" =>
         (handleBanIdx[h] \in 1..Len(banArray)
          /\ banArray[handleBanIdx[h]].kind = "ban"
          /\ banArray[handleBanIdx[h]].sec = handleOwner[h]
          /\ handleOwner[h] \in ActiveBannedSecrets))
    /\ (handleStatus[h] = "active" => handleBanIdx[h] = 0)

OneNamePerPersona ==
  \A s \in Secrets :
    Cardinality({h \in Handles : handleOwner[h] = s /\ handleStatus[h] # "none"}) <= 1

PersonaNameBoundToL ==
  [][\A h \in Handles :
       (handleStatus[h] = "none" /\ handleStatus'[h] = "active") =>
         [sec |-> handleOwner'[h], epoch |-> liveEpoch] \in claims]_vars

BanSuspendsExistingActiveHandle ==
  [][\A idx \in (1..Len(banArray')) \ (1..Len(banArray)) :
       banArray'[idx].kind = "ban" =>
         \A h \in Handles :
           (handleOwner[h] = banArray'[idx].sec /\ handleStatus[h] = "active")
           => handleStatus'[h] = "suspended"]_vars

RevokeOnlyRestoresTarget ==
  [][\A idx \in 1..Len(banArray) :
       (banArray[idx].kind = "ban" /\ banArray'[idx] = Tombstone) =>
         \A h \in Handles :
           (handleStatus[h] = "suspended" /\ handleOwner[h] # banArray[idx].sec)
           => handleStatus'[h] = "suspended"]_vars

FirstClaimWinsByPersonaName ==
  [][\A h \in Handles :
       handleStatus[h] = "active" =>
         (handleOwner'[h] = handleOwner[h] /\ handleStatus'[h] \in {"active", "suspended"})]_vars

PersonaNameSuspendedOnBan ==
  [][\A h \in Handles :
       handleStatus[h] = "suspended" =>
         (handleOwner'[h] = handleOwner[h] /\ handleStatus'[h] \in {"suspended", "active"})]_vars

AuthSeqExact ==
  [][(authToggle' # authToggle) <=>
     ( \/ \E idx \in 1..Len(banArray) :
            banArray[idx].kind = "ban" /\ banArray'[idx] = Tombstone
       \/ epochOpened' # epochOpened )]_vars

\* Reachability witnesses
NeverLeadWindowRegisterWhileBanned ==
  ~(\E k \in 1..Len(banArray), h \in Handles :
      /\ banArray[k].kind = "ban"
      /\ handleOwner[h] = banArray[k].sec
      /\ handleStatus[h] = "active"
      /\ liveEpoch < banArray[k].openAt)
NeverTombstoneRevoke == \A idx \in 1..Len(banArray) : banArray[idx].kind = "ban"
NeverSuspendAndRestoreHandle == ~(\E h \in wasSuspended : handleStatus[h] = "active")
NeverReclaimAfterRevoke ==
  ~(\E c \in claims :
      c.epoch >= 3 /\ c.sec \in bannedAtOpen[c.epoch - 1] /\ c.sec \notin bannedAtOpen[c.epoch])
=============================================================================
