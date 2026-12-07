----------------------------- MODULE RecoveryLock -----------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Admins, MaxTick, LockTicks, MaxSeq

ASSUME Admins # {} /\ LockTicks >= 1 /\ MaxTick >= LockTicks /\ MaxSeq >= 2

VARIABLES
  now, proposals, nextSeq, activeAdmins, authToggle, executedCount

vars == <<now, proposals, nextSeq, activeAdmins, authToggle, executedCount>>

PendingSeqs == {p \in 1..MaxSeq : proposals[p].status = "pending"}

Init ==
  /\ now = 0
  /\ proposals = [p \in 1..MaxSeq |-> [status |-> "unused", at |-> 0, target |-> {}]]
  /\ nextSeq = 1
  /\ activeAdmins = Admins
  /\ authToggle = 0
  /\ executedCount = 0

Tick ==
  /\ now < MaxTick
  /\ now' = now + 1
  /\ UNCHANGED <<proposals, nextSeq, activeAdmins, authToggle, executedCount>>

RecoveryPropose(target) ==
  /\ PendingSeqs = {}
  /\ nextSeq <= MaxSeq
  /\ target \subseteq Admins /\ target # {} /\ target # activeAdmins
  /\ proposals' = [proposals EXCEPT ![nextSeq] =
       [status |-> "pending", at |-> now, target |-> target]]
  /\ nextSeq' = nextSeq + 1
  /\ UNCHANGED <<now, activeAdmins, authToggle, executedCount>>

RecoveryCancel(p) ==
  /\ p \in 1..MaxSeq
  /\ proposals[p].status = "pending"
  /\ activeAdmins # {}
  /\ proposals' = [proposals EXCEPT ![p].status = "canceled"]
  /\ UNCHANGED <<now, nextSeq, activeAdmins, authToggle, executedCount>>

\* Embedded witness timestamps t1 (covering RecoveryPropose) and t2 (preceding execute).
RecoveryExecute(p, t1, t2) ==
  /\ p \in 1..MaxSeq
  /\ proposals[p].status = "pending"
  /\ t1 \in proposals[p].at..now
  /\ t2 \in t1..now
  /\ t2 - t1 >= LockTicks
  /\ proposals' = [proposals EXCEPT ![p].status = "executed"]
  /\ activeAdmins' = proposals[p].target
  /\ authToggle' = 1 - authToggle
  /\ executedCount' = executedCount + 1
  /\ UNCHANGED <<now, nextSeq>>

Done == UNCHANGED vars

Next ==
  \/ Tick
  \/ \E target \in SUBSET Admins : RecoveryPropose(target)
  \/ \E p \in 1..MaxSeq : RecoveryCancel(p)
  \/ \E p \in 1..MaxSeq, t1 \in 0..MaxTick, t2 \in 0..MaxTick :
       RecoveryExecute(p, t1, t2)
  \/ Done

SafetySpec == Init /\ [][Next]_vars

TypeOK ==
  /\ now \in 0..MaxTick
  /\ nextSeq \in 1..(MaxSeq + 1)
  /\ activeAdmins \subseteq Admins
  /\ activeAdmins # {}

OnePending == Cardinality(PendingSeqs) <= 1

ExecuteRespectsTimeLock ==
  [][(executedCount' > executedCount) =>
     (\E p \in 1..MaxSeq :
        /\ proposals[p].status = "pending"
        /\ proposals'[p].status = "executed"
        /\ now - proposals[p].at >= LockTicks)]_vars

AdminSetChangeOnlyByLockedExecute ==
  [][(activeAdmins' # activeAdmins) =>
     (\E p \in 1..MaxSeq :
        /\ proposals[p].status = "pending"
        /\ proposals'[p].status = "executed"
        /\ activeAdmins' = proposals[p].target
        /\ now - proposals[p].at >= LockTicks)]_vars

ExecuteAppliesTarget ==
  [][(executedCount' > executedCount) =>
     (\E p \in 1..MaxSeq :
        /\ proposals[p].status = "pending"
        /\ proposals'[p].status = "executed"
        /\ activeAdmins' = proposals[p].target)]_vars

SingleUseProposal ==
  [][\A p \in 1..MaxSeq :
       proposals[p].status \in {"canceled", "executed"} =>
         proposals'[p].status = proposals[p].status]_vars

RecoveryAuthSeqExact ==
  [][(authToggle' # authToggle) <=> (activeAdmins' # activeAdmins)]_vars

\* Reachability witnesses
NeverExecuteRecovery == executedCount = 0
NeverCancelAndRepropose ==
  ~(\E p1, p2 \in 1..MaxSeq :
      p1 < p2 /\ proposals[p1].status = "canceled" /\ proposals[p2].status = "executed")
=============================================================================
