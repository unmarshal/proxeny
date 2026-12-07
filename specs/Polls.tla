-------------------------------- MODULE Polls --------------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Secrets, Epochs

ASSUME Secrets # {} /\ Epochs = 1..2

VARIABLES
  liveEpoch, voteCount, cast, pool, pollSealed, sealedSet, pollAlarm

vars == <<liveEpoch, voteCount, cast, pool, pollSealed, sealedSet, pollAlarm>>

Init ==
  /\ liveEpoch = 1
  /\ voteCount = [s \in Secrets |-> 0]
  /\ cast = [s \in Secrets |-> {}]
  /\ pool = {}
  /\ pollSealed = FALSE
  /\ sealedSet = {}
  /\ pollAlarm = FALSE

Vote(s) ==
  /\ s \in Secrets
  /\ liveEpoch = 1
  /\ ~pollSealed
  /\ voteCount[s] = 0
  /\ voteCount' = [voteCount EXCEPT ![s] = @ + 1]
  /\ cast' = [cast EXCEPT ![s] = @ \cup {liveEpoch}]
  /\ pool' = pool \cup {[sec |-> s, epoch |-> liveEpoch, proof |-> TRUE, choice |-> 1]}
  /\ UNCHANGED <<liveEpoch, pollSealed, sealedSet, pollAlarm>>

\* Malicious Coordinator injects unvoted or cross-epoch records without valid proofs.
CoordinatorStuffPool(s, e) ==
  /\ s \in Secrets /\ e \in Epochs
  /\ ~pollSealed
  /\ [sec |-> s, epoch |-> e, proof |-> FALSE, choice |-> 1] \notin pool
  /\ pool' = pool \cup {[sec |-> s, epoch |-> e, proof |-> FALSE, choice |-> 1]}
  /\ UNCHANGED <<liveEpoch, voteCount, cast, pollSealed, sealedSet, pollAlarm>>

\* A valid proof generated for another poll scope (epoch 2) replayed into this poll.
CoordinatorReplayProof(s) ==
  /\ s \in Secrets /\ ~pollSealed
  /\ pool' = pool \cup {[sec |-> s, epoch |-> 2, proof |-> TRUE, choice |-> 1]}
  /\ UNCHANGED <<liveEpoch, voteCount, cast, pollSealed, sealedSet, pollAlarm>>

\* A voter submits a second valid ballot under the same nullifier.
MemberDoubleSubmit(s) ==
  /\ s \in Secrets /\ ~pollSealed /\ liveEpoch = 1
  /\ 1 \in cast[s]
  /\ pool' = pool \cup {[sec |-> s, epoch |-> 1, proof |-> TRUE, choice |-> 2]}
  /\ UNCHANGED <<liveEpoch, voteCount, cast, pollSealed, sealedSet, pollAlarm>>

ActivateEpoch2 ==
  /\ liveEpoch = 1
  /\ liveEpoch' = 2
  /\ UNCHANGED <<voteCount, cast, pool, pollSealed, sealedSet, pollAlarm>>

\* Client/verifier checks ONLY observable fields (r.epoch = 1, r.proof, unique r.sec)
\* without consulting unobservable ground-truth cast.
CoordinatorPollSeal(S) ==
  /\ liveEpoch = 2
  /\ ~pollSealed /\ ~pollAlarm
  /\ S \subseteq pool
  /\ LET stuffing == \E r \in S : r.epoch # 1 \/ ~r.proof
         dup == \E r1, r2 \in S : r1.sec = r2.sec /\ r1 # r2 IN
     IF stuffing \/ dup
     THEN /\ pollAlarm' = TRUE
          /\ UNCHANGED <<pollSealed, sealedSet>>
     ELSE /\ pollSealed' = TRUE
          /\ sealedSet' = S
          /\ UNCHANGED pollAlarm
  /\ UNCHANGED <<liveEpoch, voteCount, cast, pool>>

Done == UNCHANGED vars

Next ==
  \/ \E s \in Secrets : Vote(s)
  \/ \E s \in Secrets, e \in Epochs : CoordinatorStuffPool(s, e)
  \/ \E s \in Secrets : CoordinatorReplayProof(s) \/ MemberDoubleSubmit(s)
  \/ ActivateEpoch2
  \/ \E S \in SUBSET pool : CoordinatorPollSeal(S)
  \/ Done

SafetySpec == Init /\ [][Next]_vars

TypeOK ==
  /\ liveEpoch \in Epochs
  /\ \A s \in Secrets : voteCount[s] \in 0..2 /\ cast[s] \subseteq Epochs
  /\ pool \subseteq [sec: Secrets, epoch: Epochs, proof: BOOLEAN, choice: {1, 2}]

UniqueNullifier ==
  \A s \in Secrets : voteCount[s] <= 1

NoCrossEpochVote ==
  \A s \in Secrets : cast[s] \subseteq {1}

PollSealNoStuffing ==
  pollSealed => \A r \in sealedSet : r.epoch = 1 /\ r.epoch \in cast[r.sec]

UniqueSealedVoter ==
  pollSealed => \A r1, r2 \in sealedSet : r1.sec = r2.sec => r1 = r2

PollSealOnlyAfterClose ==
  pollSealed => liveEpoch > 1

\* Reachability witnesses
NeverSealPoll == ~(pollSealed /\ sealedSet # {})
NeverCensoredPollSeal ==
  ~(pollSealed /\ \E s \in Secrets :
      1 \in cast[s] /\ ~\E r \in sealedSet : r.sec = s /\ r.epoch = 1)
NeverDetectStuffedPollSeal == ~pollAlarm
=============================================================================
