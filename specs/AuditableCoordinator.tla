------------------------- MODULE AuditableCoordinator -------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS K, MaxLen

ASSUME K \in {0, 1} /\ MaxLen >= 4

Clients == {"A", "B"}
LeafTypes == {"data", "seal", "open", "name"}

VARIABLES
  coordLog, expectedTypeHead,
  auditSize, auditTypeHead, bootstrapSTH, witnessLog,
  adminChainAlarm, adminWitnessAlarm,
  clientView, clientAuditSize, clientAuditHead,
  clientAlarm, clientMigrations,
  badSealAppended, badStepAppended, nameOmitted

vars == <<
  coordLog, expectedTypeHead,
  auditSize, auditTypeHead, bootstrapSTH, witnessLog,
  adminChainAlarm, adminWitnessAlarm,
  clientView, clientAuditSize, clientAuditHead,
  clientAlarm, clientMigrations,
  badSealAppended, badStepAppended, nameOmitted
>>

adminAlarm == adminChainAlarm \/ adminWitnessAlarm

ZeroHead == [k \in LeafTypes |-> 0]

StepHead(head, leaf) ==
  [head EXCEPT ![leaf.kind] = @ + 1]

ValidSuffix(v, startIdx, startHead) ==
  \A i \in startIdx..Len(v) :
    /\ v[i].sealValid
    /\ IF i = startIdx
       THEN v[i].headPre = startHead
       ELSE v[i].headPre = StepHead(v[i - 1].headPre, v[i - 1])

\* Spec ground truth checked by ClientViewsValid, kept distinct from ValidSuffix
\* so client verification mutants cannot weaken the invariant itself.
ValidChain(v) ==
  \A i \in 1..Len(v) :
    /\ v[i].sealValid
    /\ IF i = 1
       THEN v[i].headPre = ZeroHead
       ELSE v[i].headPre = StepHead(v[i - 1].headPre, v[i - 1])

Prefix(a, b) ==
  Len(a) <= Len(b) /\ a = SubSeq(b, 1, Len(a))

RecomputeChain(seq) ==
  [i \in 1..Len(seq) |->
    [kind |-> seq[i].kind,
     headPre |-> [k \in LeafTypes |->
                    Cardinality({j \in 1..(i - 1) : seq[j].kind = k})],
     sealValid |-> seq[i].sealValid]]

Init ==
  /\ coordLog = <<>>
  /\ expectedTypeHead = ZeroHead
  /\ auditSize = 0
  /\ auditTypeHead = ZeroHead
  /\ bootstrapSTH = 0
  /\ witnessLog = <<>>
  /\ adminChainAlarm = FALSE
  /\ adminWitnessAlarm = FALSE
  /\ clientView = [c \in Clients |-> <<>>]
  /\ clientAuditSize = [c \in Clients |-> 0]
  /\ clientAuditHead = [c \in Clients |-> ZeroHead]
  /\ clientAlarm = [c \in Clients |-> FALSE]
  /\ clientMigrations = [c \in Clients |-> 0]
  /\ badSealAppended = FALSE
  /\ badStepAppended = FALSE
  /\ nameOmitted = FALSE

\* Honest leaves can continue arriving after an un-audited bad leaf so
\* contiguous client suffix checks (not just head-only checks) are exercised.
AppendHonest(k) ==
  /\ k \in {"data", "seal", "name"}
  /\ Len(coordLog) < MaxLen - 1
  /\ LET entry == [kind |-> k, headPre |-> expectedTypeHead, sealValid |-> TRUE] IN
     /\ coordLog' = Append(coordLog, entry)
     /\ expectedTypeHead' = StepHead(expectedTypeHead, entry)
  /\ UNCHANGED <<auditSize, auditTypeHead, bootstrapSTH, witnessLog,
                 adminChainAlarm, adminWitnessAlarm,
                 clientView, clientAuditSize, clientAuditHead,
                 clientAlarm, clientMigrations,
                 badSealAppended, badStepAppended, nameOmitted>>

\* Malicious Coordinator appends an invalid EnrollmentSeal or stuffed PollSeal.
MaliciousInjectBadSeal ==
  /\ Len(coordLog) < MaxLen - 1
  /\ ~badSealAppended /\ ~badStepAppended /\ ~nameOmitted
  /\ LET entry == [kind |-> "seal", headPre |-> expectedTypeHead, sealValid |-> FALSE] IN
     /\ coordLog' = Append(coordLog, entry)
     /\ expectedTypeHead' = StepHead(expectedTypeHead, entry)
     /\ badSealAppended' = TRUE
  /\ UNCHANGED <<auditSize, auditTypeHead, bootstrapSTH, witnessLog,
                 adminChainAlarm, adminWitnessAlarm,
                 clientView, clientAuditSize, clientAuditHead,
                 clientAlarm, clientMigrations,
                 badStepAppended, nameOmitted>>

\* Malicious Coordinator corrupts type_heads_pre (always differs from expectedTypeHead).
MaliciousCorruptTypeHead ==
  /\ Len(coordLog) >= 1
  /\ Len(coordLog) < MaxLen - 1
  /\ ~badSealAppended /\ ~badStepAppended /\ ~nameOmitted
  /\ LET fakeHead == [expectedTypeHead EXCEPT !["data"] = @ + 1]
         entry == [kind |-> "data", headPre |-> fakeHead, sealValid |-> TRUE] IN
     /\ coordLog' = Append(coordLog, entry)
     /\ expectedTypeHead' = StepHead(fakeHead, entry)
     /\ badStepAppended' = TRUE
  /\ UNCHANGED <<auditSize, auditTypeHead, bootstrapSTH, witnessLog,
                 adminChainAlarm, adminWitnessAlarm,
                 clientView, clientAuditSize, clientAuditHead,
                 clientAlarm, clientMigrations,
                 badSealAppended, nameOmitted>>

\* Malicious Coordinator omits a prior PersonaName leaf from type_heads_pre.
MaliciousOmitNameLeaf ==
  /\ expectedTypeHead["name"] > 0
  /\ Len(coordLog) < MaxLen - 1
  /\ ~badSealAppended /\ ~badStepAppended /\ ~nameOmitted
  /\ LET fakeHead == [expectedTypeHead EXCEPT !["name"] = 0]
         entry == [kind |-> "data", headPre |-> fakeHead, sealValid |-> TRUE] IN
     /\ coordLog' = Append(coordLog, entry)
     /\ expectedTypeHead' = StepHead(fakeHead, entry)
     /\ nameOmitted' = TRUE
  /\ UNCHANGED <<auditSize, auditTypeHead, bootstrapSTH, witnessLog,
                 adminChainAlarm, adminWitnessAlarm,
                 clientView, clientAuditSize, clientAuditHead,
                 clientAlarm, clientMigrations,
                 badSealAppended, badStepAppended>>

\* At K >= 1, Admins check both contiguous tiles AND witness match before OpenEpoch
\* (waiting on honest witness lag where Prefix(witnessLog, coordLog) holds).
AdminAuditAndOpen ==
  /\ ~adminAlarm
  /\ Len(coordLog) > auditSize
  /\ Len(coordLog) < MaxLen
  /\ (K = 0 \/ ~ValidChain(coordLog) \/ witnessLog = coordLog \/ ~Prefix(witnessLog, coordLog))
  /\ IF ValidChain(coordLog) /\ (K = 0 \/ witnessLog = coordLog)
     THEN LET openLeaf == [kind |-> "open", headPre |-> expectedTypeHead, sealValid |-> TRUE] IN
          /\ coordLog' = Append(coordLog, openLeaf)
          /\ expectedTypeHead' = StepHead(expectedTypeHead, openLeaf)
          /\ auditSize' = Len(coordLog) + 1
          /\ auditTypeHead' = StepHead(expectedTypeHead, openLeaf)
          /\ bootstrapSTH' = Len(coordLog) + 1
          /\ adminChainAlarm' = adminChainAlarm
          /\ adminWitnessAlarm' = adminWitnessAlarm
     ELSE IF ~ValidChain(coordLog)
     THEN /\ adminChainAlarm' = TRUE
          /\ UNCHANGED <<coordLog, expectedTypeHead, auditSize, auditTypeHead,
                         bootstrapSTH, adminWitnessAlarm>>
     ELSE /\ adminWitnessAlarm' = TRUE
          /\ UNCHANGED <<coordLog, expectedTypeHead, auditSize, auditTypeHead,
                         bootstrapSTH, adminChainAlarm>>
  /\ UNCHANGED <<witnessLog, clientView, clientAuditSize, clientAuditHead,
                 clientAlarm, clientMigrations,
                 badSealAppended, badStepAppended, nameOmitted>>

OmittedNameViews ==
  IF \E i \in 1..Len(coordLog) : coordLog[i].kind = "name"
  THEN LET idx == CHOOSE i \in 1..Len(coordLog) :
                    coordLog[i].kind = "name" /\
                    \A j \in 1..(i - 1) : coordLog[j].kind # "name"
           stripped == SubSeq(coordLog, 1, idx - 1) \o SubSeq(coordLog, idx + 1, Len(coordLog)) IN
       IF Len(stripped) > 0 THEN {RecomputeChain(stripped)} ELSE {}
  ELSE {}

CandidateViews ==
  LET pref == IF auditSize = 0 THEN <<>> ELSE SubSeq(coordLog, 1, auditSize)
      base == {coordLog}
      forks == IF auditSize < MaxLen
               THEN { Append(pref, [kind |-> "data", headPre |-> auditTypeHead, sealValid |-> TRUE]),
                      Append(pref, [kind |-> "seal", headPre |-> auditTypeHead, sealValid |-> TRUE]) }
               ELSE {}
      rewrites == IF auditSize > 0
                  THEN {<<[kind |-> "seal", headPre |-> ZeroHead, sealValid |-> TRUE]>>}
                  ELSE {} IN
  base \cup forks \cup rewrites \cup OmittedNameViews

WitnessCosign ==
  /\ K >= 1
  /\ \E wv \in CandidateViews :
       /\ Len(wv) > Len(witnessLog)
       /\ Prefix(witnessLog, wv)
       /\ witnessLog' = wv
  /\ UNCHANGED <<coordLog, expectedTypeHead, auditSize, auditTypeHead, bootstrapSTH,
                 adminChainAlarm, adminWitnessAlarm,
                 clientView, clientAuditSize, clientAuditHead,
                 clientAlarm, clientMigrations,
                 badSealAppended, badStepAppended, nameOmitted>>

\* Per-client delivery: client enforces witness match (when K >= 1),
\* append-only prefix, contiguous suffix step rule, and OpenEpoch audit consistency.
ServeView(c, v) ==
  /\ c \in Clients
  /\ ~clientAlarm[c]
  /\ v \in CandidateViews
  /\ Len(v) > 0
  /\ v # clientView[c]
  /\ LET witnessOk == (K = 0 \/ v = witnessLog)
         prefixOk == Prefix(clientView[c], v)
         aSz == clientAuditSize[c]
         aHead == clientAuditHead[c]
         chainOk == /\ Len(v) >= aSz
                    /\ (Len(v) = aSz \/ ValidSuffix(v, aSz + 1, aHead))
         auditConsistent ==
           \A i \in 1..Len(v) :
             v[i].kind = "open" => (i <= auditSize /\ SubSeq(v, 1, i) = SubSeq(coordLog, 1, i))
         canAdvanceAudit ==
           /\ auditSize > aSz
           /\ Len(v) >= auditSize
           /\ SubSeq(v, 1, auditSize) = SubSeq(coordLog, 1, auditSize) IN
     IF ~witnessOk
     THEN /\ UNCHANGED <<clientView, clientAuditSize, clientAuditHead, clientAlarm>>
     ELSE IF prefixOk /\ chainOk /\ auditConsistent
     THEN /\ clientView' = [clientView EXCEPT ![c] = v]
          /\ clientAuditSize' = [clientAuditSize EXCEPT ![c] =
               IF canAdvanceAudit THEN auditSize ELSE @]
          /\ clientAuditHead' = [clientAuditHead EXCEPT ![c] =
               IF canAdvanceAudit THEN auditTypeHead ELSE @]
          /\ clientAlarm' = clientAlarm
     ELSE /\ clientAlarm' = [clientAlarm EXCEPT ![c] = TRUE]
          /\ UNCHANGED <<clientView, clientAuditSize, clientAuditHead>>
  /\ UNCHANGED <<coordLog, expectedTypeHead, auditSize, auditTypeHead, bootstrapSTH,
                 witnessLog, adminChainAlarm, adminWitnessAlarm, clientMigrations,
                 badSealAppended, badStepAppended, nameOmitted>>

\* At K = 0, next_open_deadline + bootstrapSTH cross-check detects a prior-epoch split view.
ClientCheckBootstrap(c) ==
  /\ K = 0
  /\ c \in Clients
  /\ ~clientAlarm[c]
  /\ bootstrapSTH > 0
  /\ bootstrapSTH > clientAuditSize[c]
  /\ Len(clientView[c]) > 0
  /\ LET bootView == SubSeq(coordLog, 1, bootstrapSTH) IN
     /\ ~Prefix(clientView[c], bootView) /\ ~Prefix(bootView, clientView[c])
     /\ clientAlarm' = [clientAlarm EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<coordLog, expectedTypeHead, auditSize, auditTypeHead, bootstrapSTH,
                 witnessLog, adminChainAlarm, adminWitnessAlarm,
                 clientView, clientAuditSize, clientAuditHead, clientMigrations,
                 badSealAppended, badStepAppended, nameOmitted>>

ClientMigrateCheckpointKey(c, sz) ==
  /\ c \in Clients
  /\ ~clientAlarm[c]
  /\ clientMigrations[c] < 1
  /\ sz \in 0..Len(coordLog)
  /\ LET aSz == clientAuditSize[c]
         aHead == clientAuditHead[c]
         pref == IF sz = 0 THEN <<>> ELSE SubSeq(coordLog, 1, sz)
         migWitnessOk == (K = 0 \/ Prefix(pref, witnessLog))
         chainOk == (sz <= aSz) \/ (sz > aSz /\ ValidSuffix(pref, aSz + 1, aHead)) IN
     IF ~migWitnessOk
     THEN /\ clientAlarm' = [clientAlarm EXCEPT ![c] = TRUE]
          /\ UNCHANGED <<clientView, clientMigrations>>
     ELSE IF sz >= aSz
     THEN IF chainOk
          THEN /\ clientView' = [clientView EXCEPT ![c] = pref]
               /\ clientMigrations' = [clientMigrations EXCEPT ![c] = @ + 1]
               /\ clientAlarm' = clientAlarm
          ELSE /\ clientAlarm' = [clientAlarm EXCEPT ![c] = TRUE]
               /\ UNCHANGED <<clientView, clientMigrations>>
     ELSE /\ clientAlarm' = [clientAlarm EXCEPT ![c] = TRUE]
          /\ UNCHANGED <<clientView, clientMigrations>>
  /\ UNCHANGED <<coordLog, expectedTypeHead, auditSize, auditTypeHead, bootstrapSTH,
                 witnessLog, adminChainAlarm, adminWitnessAlarm,
                 clientAuditSize, clientAuditHead,
                 badSealAppended, badStepAppended, nameOmitted>>

Done == UNCHANGED vars

NoMigrationNext ==
  \/ \E k \in {"data", "seal", "name"} : AppendHonest(k)
  \/ MaliciousInjectBadSeal
  \/ MaliciousCorruptTypeHead
  \/ MaliciousOmitNameLeaf
  \/ AdminAuditAndOpen
  \/ WitnessCosign
  \/ \E c \in Clients, v \in CandidateViews : ServeView(c, v)
  \/ \E c \in Clients : ClientCheckBootstrap(c)
  \/ Done

Next ==
  \/ NoMigrationNext
  \/ \E c \in Clients, sz \in 0..MaxLen : ClientMigrateCheckpointKey(c, sz)

SafetySpec == Init /\ [][Next]_vars
NoMigrationSpec == Init /\ [][NoMigrationNext]_vars

TypeOK ==
  /\ auditSize <= MaxLen
  /\ bootstrapSTH <= MaxLen
  /\ Len(coordLog) <= MaxLen
  /\ Len(witnessLog) <= MaxLen
  /\ \A c \in Clients : clientAuditSize[c] <= auditSize

AdminDetection ==
  ((badSealAppended \/ badStepAppended \/ nameOmitted) /\ ~adminChainAlarm)
    => auditSize < Len(coordLog)

ClientViewsValid ==
  \A c \in Clients : ~clientAlarm[c] => ValidChain(clientView[c])

WitnessConsistencyAntiFork ==
  K >= 1 => (Prefix(clientView["A"], clientView["B"]) \/ Prefix(clientView["B"], clientView["A"]))

ClientsAgreeWithAuditedLog ==
  K >= 1 =>
    \A c \in Clients :
      (~clientAlarm[c] /\ auditSize > 0 /\ Len(clientView[c]) > 0) =>
        (Prefix(clientView[c], SubSeq(coordLog, 1, auditSize))
         \/ Prefix(SubSeq(coordLog, 1, auditSize), clientView[c]))

OpenLeafMatchesAdminAudit ==
  \A c \in Clients :
    ~clientAlarm[c] =>
      \A i \in 1..Len(clientView[c]) :
        clientView[c][i].kind = "open" =>
          (i <= auditSize /\ SubSeq(clientView[c], 1, i) = SubSeq(coordLog, 1, i))

MigrationKeepsAuditedPrefix ==
  \A c \in Clients :
    ~clientAlarm[c] =>
      /\ Len(clientView[c]) >= clientAuditSize[c]
      /\ SubSeq(clientView[c], 1, clientAuditSize[c]) = SubSeq(coordLog, 1, clientAuditSize[c])

ClientAppendOnly ==
  [][\A c \in Clients :
       clientMigrations'[c] = clientMigrations[c] =>
         Prefix(clientView[c], clientView'[c])]_vars

AuditCheckpointContinuity ==
  [][auditSize' >= auditSize]_vars

AuditStrictPerOpen ==
  [][(Len(coordLog') > Len(coordLog) /\ coordLog'[Len(coordLog')].kind = "open")
     => auditSize' > auditSize]_vars

\* Reachability witnesses
NeverAdminDetectInvalidSeal == ~(badSealAppended /\ adminChainAlarm)
NeverAdminDetectCorruptTypeHead == ~(badStepAppended /\ adminChainAlarm)
NeverClientDetectInvalidChain == ~(\E c \in Clients : (badSealAppended \/ badStepAppended) /\ clientAlarm[c])
NeverClientDetectNameOmission == ~(\E c \in Clients : nameOmitted /\ clientAlarm[c])
NeverK0BootstrapCatchesFork ==
  ~(K = 0 /\ bootstrapSTH > 0 /\
    \E c \in Clients :
      clientAlarm[c] /\ Len(clientView[c]) > 0 /\
      ~Prefix(clientView[c], SubSeq(coordLog, 1, bootstrapSTH)) /\
      ~Prefix(SubSeq(coordLog, 1, bootstrapSTH), clientView[c]))
NeverSplitViewAtK0 ==
  ~(auditSize > 0
    /\ clientAuditSize["A"] > 0 /\ clientAuditSize["B"] > 0
    /\ ~Prefix(clientView["A"], clientView["B"])
    /\ ~Prefix(clientView["B"], clientView["A"]))
=============================================================================
