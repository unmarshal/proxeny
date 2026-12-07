--------------------------- MODULE AuthorityQuorum ---------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Admins, QuorumSize, Values, Byz

ASSUME Admins # {} /\ QuorumSize >= 1 /\ Values # {} /\ Byz \subseteq Admins

VARIABLES signed, certified

vars == <<signed, certified>>

Init ==
  /\ signed = [a \in Admins |-> {}]
  /\ certified = {}

SignAndCertify(S, v) ==
  /\ S \subseteq Admins
  /\ Cardinality(S) >= QuorumSize
  /\ v \in Values
  /\ \A a \in S \ Byz : signed[a] = {} \/ signed[a] = {v}
  /\ signed' = [a \in Admins |-> IF a \in S THEN signed[a] \cup {v} ELSE signed[a]]
  /\ certified' = certified \cup {v}

Done == UNCHANGED vars

Next ==
  \/ \E S \in SUBSET Admins, v \in Values : SignAndCertify(S, v)
  \/ Done

SafetySpec == Init /\ [][Next]_vars

TypeOK ==
  /\ certified \subseteq Values

UniqueCertified == Cardinality(certified) <= 1

ConflictingQuorumsExposeByzantine ==
  Cardinality(certified) > 1 => \E a \in Byz : Cardinality(signed[a]) > 1

\* Reachability witness (at Byz = {a3})
NeverEquivocateWithByz == Cardinality(certified) <= 1
=============================================================================
