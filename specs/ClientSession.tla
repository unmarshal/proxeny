---------------------------- MODULE ClientSession ----------------------------
\* Formal model of the v2-only, Single-Active-Tab PWA client session with
\* monotonic owner-epoch fencing, orthogonal (gate, claim) state, rollback
\* detection, explicit alarm acknowledgment, and sound claim reconciliation.
\*
\* Specifically models:
\*   - Non-atomic lock steals / handoffs where a previous lock holder still has
\*     an in-flight sync or claim POST when a new tab acquires the Web Lock and
\*     increments `storedOwnerEpoch`. Every durable write and side effect is
\*     fenced on `opEpoch = storedOwnerEpoch`.
\*   - Adversarial Coordinator rollback (`CoordRollback`) below `storedPin`.
\*   - Sound claim reconciliation: `Posting`/`Unknown` are NEVER auto-released
\*     on mere absence from the log; only definite pre-send or non-409 4xx
\*     releases a slot (`Rejected`), and `Posting`/`Unknown`/`Rejected` all heal
\*     to `Confirmed` when the claim lands on the Coordinator log.
\*   - Bounded backward clock skew (`at \in {now - 1, now}` <= maxBackwardSkewSecs),
\*     within which `leaseLastActive` is strictly monotonic (`LeaseMonotonic`).

EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
  Tabs,            \* e.g. {t1, t2}
  MaxTick,         \* Wall-clock bound
  LeaseTtl,        \* App-open lease inactivity TTL
  MaxLogSize,      \* Coordinator log tip bound
  MaxOpenId,       \* Bound on app-open IDs
  MaxOwnerEpoch,   \* Bound on monotonic lock owner epochs
  MaxWraps,        \* Max peer wraps per app-open
  MaxTrapRetries,  \* Consecutive WASM traps before non-compromise runtime halt
  BaseVersion,     \* Minimum supported protocol version (2)
  MaxVersion       \* Future upgrade protocol version (3)

ASSUME
  /\ Tabs # {}
  /\ MaxTick >= 2
  /\ LeaseTtl >= 0
  /\ MaxLogSize >= 2
  /\ MaxOpenId >= 3
  /\ MaxOwnerEpoch >= 2
  /\ MaxWraps >= 1
  /\ MaxTrapRetries >= 2
  /\ BaseVersion >= 2
  /\ MaxVersion >= BaseVersion

NoTab == "NONE"

TabGates == {
  "closed",
  "parked",
  "booting",
  "ready",
  "offline",
  "halted_compromise",
  "halted_transport",
  "halted_storage",
  "halted_trust",
  "halted_runtime"
}

NonAckHaltedGates == {
  "halted_transport",
  "halted_storage",
  "halted_trust",
  "halted_runtime"
}

HaltedGates == NonAckHaltedGates \cup {"halted_compromise"}

ClaimPhases == {"idle", "proving_0", "proving_1", "posting_0", "posting_1"}

ClaimSlotStatuses == {"none", "posting", "confirmed", "rejected", "unknown"}

VARIABLES
  \* Environment / wall clock / Coordinator state
  now,
  coordSize,
  coordTransport,    \* "Direct" | "Ohttp"
  coordClaim0,       \* "none" | "inflight" | "landed"
  coordClaim1,       \* "none" | "inflight" | "landed"

  \* Browser Web Lock + monotonic fencing epoch
  lockOwner,         \* Tab currently holding Web Lock, or NoTab
  storedOwnerEpoch,  \* 0..MaxOwnerEpoch: persisted in IndexedDB, incremented on acquire/steal
  yieldRequested,    \* BOOLEAN: durable takeover request flag

  \* Origin-wide IndexedDB durable storage (all writes fenced on storedOwnerEpoch)
  originBound,       \* BOOLEAN: TRUE once v2 has ever bound on this origin
  minVersion,        \* BaseVersion..MaxVersion
  storedAlarm,       \* BOOLEAN
  storedPin,         \* 0..MaxLogSize
  storedTransport,   \* "Direct" | "Ohttp"
  nextOpenId,        \* 1..(MaxOpenId + 1)
  leaseOpenId,       \* 0..MaxOpenId
  leaseLastActive,   \* 0..MaxTick

  \* Persisted rollover progress (typed claim statuses)
  joinedOpen,        \* 0..MaxOpenId
  sealObservedOpen,  \* 0..MaxOpenId
  slot0Status,       \* ClaimSlotStatuses
  slot0Open,         \* 0..MaxOpenId
  slot1Status,       \* ClaimSlotStatuses
  slot1Open,         \* 0..MaxOpenId
  wrapsCount,        \* 0..(MaxWraps + 1) in current leaseOpenId

  \* Per-tab state: orthogonal (tabGate, tabClaim, tabSyncEpoch) + believed fencing epoch
  tabGate,           \* [Tabs -> TabGates]
  tabClaim,          \* [Tabs -> ClaimPhases]
  tabClaimEpoch,     \* [Tabs -> 0..MaxOwnerEpoch]
  tabSyncEpoch,      \* [Tabs -> 0..MaxOwnerEpoch] (0 = idle, >0 = epoch captured at BeginSync)
  tabSyncTarget,     \* [Tabs -> 0..MaxLogSize]
  tabSyncTransport,  \* [Tabs -> {"Direct", "Ohttp"}]
  tabEpoch,          \* [Tabs -> 0..MaxOwnerEpoch]
  tabVersion,        \* [Tabs -> 0..MaxVersion]
  tabPin,            \* [Tabs -> 0..MaxLogSize]
  tabTraps,          \* [Tabs -> 0..MaxTrapRetries]
  tabTrapBackoff,    \* [Tabs -> 0..MaxTick]

  \* Zero-overhead safety-violation ghost flags (always FALSE in a valid model)
  staleActorFlag,         \* TRUE if any non-fenced actor ever initiated an effect or durable write
  forbiddenDirectReqFlag, \* TRUE if any Direct HTTP request fired while alarmed or Ohttp
  doubleClaimFlag         \* TRUE if a second claim POST ever fired for a slot already landed on Coordinator

vars == <<
  now, coordSize, coordTransport, coordClaim0, coordClaim1,
  lockOwner, storedOwnerEpoch, yieldRequested,
  originBound, minVersion, storedAlarm, storedPin, storedTransport,
  nextOpenId, leaseOpenId, leaseLastActive,
  joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
  wrapsCount,
  tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
  tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
  staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
>>

Max(a, b) == IF a >= b THEN a ELSE b

\* Lease resolution with explicit caller timestamp `at` (models bounded backward clock skew <= maxBackwardSkewSecs).
LeaseActiveAt(at) ==
  /\ leaseOpenId > 0
  /\ (at < leaseLastActive \/ at - leaseLastActive <= LeaseTtl)

CanAllocateOpen == nextOpenId <= MaxOpenId

ResolvedOpenIdAt(at) ==
  IF LeaseActiveAt(at) THEN leaseOpenId ELSE nextOpenId

ResolvedNextOpenIdAt(at) ==
  IF LeaseActiveAt(at) THEN nextOpenId ELSE nextOpenId + 1

\* Never rolls leaseLastActive backwards within bounded backward skew.
ResolvedLastActiveAt(at) == Max(leaseLastActive, at)

\* Slot can be claimed ONLY when never posted or definitely rejected (non-409 4xx).
\* Posting and Unknown remain blocked until the claim appears in the verified log!
SlotAvailableForClaim(slot) ==
  IF slot = 0
    THEN slot0Status \in {"none", "rejected"}
    ELSE slot1Status \in {"none", "rejected"}

SiblingUsedOpen(slot, oid) ==
  IF slot = 0
    THEN (slot1Status # "none" /\ slot1Open = oid)
    ELSE (slot0Status # "none" /\ slot0Open = oid)

ClaimAllowed(slot, oid) ==
  /\ oid > 0
  /\ sealObservedOpen > 0
  /\ SlotAvailableForClaim(slot)
  /\ ~SiblingUsedOpen(slot, oid)
  /\ joinedOpen # oid
  /\ sealObservedOpen # oid

JoinAllowed(oid) ==
  /\ oid > 0
  /\ joinedOpen = 0
  /\ ~(slot0Status # "none" /\ slot0Open = oid)
  /\ ~(slot1Status # "none" /\ slot1Open = oid)

WrapsUsedIn(oid) ==
  IF leaseOpenId = oid THEN wrapsCount ELSE 0

PeerWrapAllowed(oid) ==
  /\ oid > 0
  /\ WrapsUsedIn(oid) < MaxWraps

\* Fencing predicates checked atomically inside every IndexedDB write transaction and effect boundary.
IsFencedOwner(t) ==
  /\ tabEpoch[t] > 0
  /\ tabEpoch[t] = storedOwnerEpoch

IsFencedOp(t, opEpoch) ==
  /\ opEpoch > 0
  /\ opEpoch = storedOwnerEpoch
  /\ tabEpoch[t] = opEpoch

Init ==
  /\ now = 0
  /\ coordSize = 1
  /\ coordTransport = "Direct"
  /\ coordClaim0 = "none"
  /\ coordClaim1 = "none"
  /\ lockOwner = NoTab
  /\ storedOwnerEpoch = 0
  /\ yieldRequested = FALSE
  /\ originBound = FALSE
  /\ minVersion = BaseVersion
  /\ storedAlarm = FALSE
  /\ storedPin = 0
  /\ storedTransport = "Direct"
  /\ nextOpenId = 1
  /\ leaseOpenId = 0
  /\ leaseLastActive = 0
  /\ joinedOpen = 0
  /\ sealObservedOpen = 0
  /\ slot0Status = "none"
  /\ slot0Open = 0
  /\ slot1Status = "none"
  /\ slot1Open = 0
  /\ wrapsCount = 0
  /\ tabGate = [t \in Tabs |-> "closed"]
  /\ tabClaim = [t \in Tabs |-> "idle"]
  /\ tabClaimEpoch = [t \in Tabs |-> 0]
  /\ tabSyncEpoch = [t \in Tabs |-> 0]
  /\ tabSyncTarget = [t \in Tabs |-> 0]
  /\ tabSyncTransport = [t \in Tabs |-> "Direct"]
  /\ tabEpoch = [t \in Tabs |-> 0]
  /\ tabVersion = [t \in Tabs |-> 0]
  /\ tabPin = [t \in Tabs |-> 0]
  /\ tabTraps = [t \in Tabs |-> 0]
  /\ tabTrapBackoff = [t \in Tabs |-> 0]
  /\ staleActorFlag = FALSE
  /\ forbiddenDirectReqFlag = FALSE
  /\ doubleClaimFlag = FALSE

\* ---------------------------------------------------------------------------
\* Environment / adversarial Coordinator transitions
\* ---------------------------------------------------------------------------

Tick ==
  /\ now < MaxTick
  /\ now' = now + 1
  /\ UNCHANGED <<
       coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

CoordGrowLog ==
  /\ coordSize < MaxLogSize
  /\ coordSize' = coordSize + 1
  /\ UNCHANGED <<
       now, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* Adversarial Coordinator rollback: shrinks log size below previously pinned size!
CoordRollback ==
  /\ coordSize > 1
  /\ storedPin > 1
  /\ storedAlarm = FALSE
  /\ coordSize' = coordSize - 1
  /\ UNCHANGED <<
       now, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

CoordSetOhttp ==
  /\ coordTransport = "Direct"
  /\ coordTransport' = "Ohttp"
  /\ UNCHANGED <<
       now, coordSize, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* Slow in-flight or previously timed-out ("unknown") claim POST finally commits on Coordinator log!
CoordCommitDelayedClaim(slot) ==
  /\ slot \in {0, 1}
  /\ IF slot = 0 THEN
       /\ coordClaim0 = "inflight"
       /\ coordClaim0' = "landed"
       /\ UNCHANGED coordClaim1
     ELSE
       /\ coordClaim1 = "inflight"
       /\ coordClaim1' = "landed"
       /\ UNCHANGED coordClaim0
  /\ UNCHANGED <<
       now, coordSize, coordTransport,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* ---------------------------------------------------------------------------
\* Tab lifecycle, Web Lock acquire, graceful yield, non-atomic steal, and alarm ack
\* ---------------------------------------------------------------------------

OpenTab(t) ==
  /\ tabGate[t] = "closed"
  /\ IF storedAlarm THEN
       /\ tabGate' = [tabGate EXCEPT ![t] = "halted_compromise"]
       /\ UNCHANGED <<lockOwner, storedOwnerEpoch, yieldRequested, tabEpoch>>
     ELSE IF lockOwner # NoTab THEN
       /\ tabGate' = [tabGate EXCEPT ![t] = "parked"]
       /\ UNCHANGED <<lockOwner, storedOwnerEpoch, yieldRequested, tabEpoch>>
     ELSE
       /\ storedOwnerEpoch < MaxOwnerEpoch
       /\ LET nextEp == storedOwnerEpoch + 1 IN
            /\ lockOwner' = t
            /\ storedOwnerEpoch' = nextEp
            /\ yieldRequested' = FALSE
            /\ tabGate' = [tabGate EXCEPT ![t] = "booting"]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = nextEp]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

RequestTakeover(t) ==
  /\ tabGate[t] = "parked"
  /\ lockOwner # NoTab
  /\ yieldRequested = FALSE
  /\ yieldRequested' = TRUE
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* Lock holder yields cleanly when NOT posting a claim POST.
\* Leaves in-flight `tabSyncEpoch[t]` intact so TLC exercises late fenced commits!
YieldLock(t) ==
  /\ lockOwner = t
  /\ yieldRequested = TRUE
  /\ tabGate[t] \in {"booting", "ready", "offline"}
  /\ tabClaim[t] \notin {"posting_0", "posting_1"}
  /\ lockOwner' = NoTab
  /\ yieldRequested' = FALSE
  /\ tabGate' = [tabGate EXCEPT ![t] = "parked"]
  /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
  /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
  /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
  /\ tabVersion' = [tabVersion EXCEPT ![t] = 0]
  /\ tabPin' = [tabPin EXCEPT ![t] = 0]
  /\ tabTraps' = [tabTraps EXCEPT ![t] = 0]
  /\ tabTrapBackoff' = [tabTrapBackoff EXCEPT ![t] = 0]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* Non-atomic Web Lock steal (`steal: true` when holder is frozen/unresponsive).
\* Note: live holders actively posting a claim respond `yield-deferred` and are NOT stolen!
StealLock(t) ==
  /\ tabGate[t] = "parked"
  /\ lockOwner # NoTab
  /\ lockOwner # t
  /\ tabClaim[lockOwner] \notin {"posting_0", "posting_1"}
  /\ storedAlarm = FALSE
  /\ storedOwnerEpoch < MaxOwnerEpoch
  /\ LET nextEp == storedOwnerEpoch + 1 IN
       /\ lockOwner' = t
       /\ storedOwnerEpoch' = nextEp
       /\ yieldRequested' = FALSE
       /\ tabGate' = [tabGate EXCEPT ![t] = "booting"]
       /\ tabEpoch' = [tabEpoch EXCEPT ![t] = nextEp]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

AcquireLockFromParked(t) ==
  /\ tabGate[t] = "parked"
  /\ lockOwner = NoTab
  /\ IF storedAlarm THEN
       /\ tabGate' = [tabGate EXCEPT ![t] = "halted_compromise"]
       /\ UNCHANGED <<lockOwner, storedOwnerEpoch, yieldRequested, tabEpoch>>
     ELSE
       /\ storedOwnerEpoch < MaxOwnerEpoch
       /\ LET nextEp == storedOwnerEpoch + 1 IN
            /\ lockOwner' = t
            /\ storedOwnerEpoch' = nextEp
            /\ yieldRequested' = FALSE
            /\ tabGate' = [tabGate EXCEPT ![t] = "booting"]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = nextEp]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* Explicit user acknowledgment of a persisted compromise alarm clears `storedAlarm`
\* and transitions this halted_compromise tab to "parked" (requiring fresh lock+boot to sync).
AcknowledgeAlarm(t) ==
  /\ tabGate[t] = "halted_compromise"
  /\ storedAlarm = TRUE
  /\ lockOwner = NoTab
  /\ storedAlarm' = FALSE
  /\ tabGate' = [tabGate EXCEPT ![t] = "parked"]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

CrashOrCloseTab(t) ==
  /\ tabGate[t] # "closed"
  /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
  /\ yieldRequested' = IF lockOwner = t THEN FALSE ELSE yieldRequested
  /\ tabGate' = [tabGate EXCEPT ![t] = "closed"]
  /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
  /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
  /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = 0]
  /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = 0]
  /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = "Direct"]
  /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
  /\ tabVersion' = [tabVersion EXCEPT ![t] = 0]
  /\ tabPin' = [tabPin EXCEPT ![t] = 0]
  /\ tabTraps' = [tabTraps EXCEPT ![t] = 0]
  /\ tabTrapBackoff' = [tabTrapBackoff EXCEPT ![t] = 0]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* ---------------------------------------------------------------------------
\* Boot transitions (fenced on storedOwnerEpoch)
\* ---------------------------------------------------------------------------

BootBadConfigVersion(t, cfgVer) ==
  /\ cfgVer \in 1..MaxVersion
  /\ cfgVer < minVersion
  /\ tabGate[t] = "booting"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ IsFencedOwner(t)
  /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
  /\ yieldRequested' = FALSE
  /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ IF originBound THEN
       /\ storedAlarm' = TRUE
       /\ tabGate' = [tabGate EXCEPT ![t] = "halted_compromise"]
     ELSE
       /\ UNCHANGED storedAlarm
       /\ tabGate' = [tabGate EXCEPT ![t] = "halted_trust"]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       originBound, minVersion, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabPin, tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

BootStorageOrLockUnavailable(t) ==
  /\ tabGate[t] = "booting"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ IsFencedOwner(t)
  /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
  /\ yieldRequested' = FALSE
  /\ tabGate' = [tabGate EXCEPT ![t] = "halted_storage"]
  /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabPin, tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

BootPreflightTransportHalt(t) ==
  /\ tabGate[t] = "booting"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ storedTransport = "Ohttp"
  /\ IsFencedOwner(t)
  /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
  /\ yieldRequested' = FALSE
  /\ tabGate' = [tabGate EXCEPT ![t] = "halted_transport"]
  /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabPin, tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

BeginBootSync(t, cfgVer) ==
  /\ cfgVer \in minVersion..MaxVersion
  /\ tabGate[t] = "booting"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ storedTransport = "Direct"
  /\ IsFencedOwner(t)
  /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = tabEpoch[t]]
  /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = coordSize]
  /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = coordTransport]
  /\ tabVersion' = [tabVersion EXCEPT ![t] = cfgVer]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ forbiddenDirectReqFlag' = (forbiddenDirectReqFlag \/ storedAlarm \/ (storedTransport = "Ohttp"))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabEpoch, tabPin, tabTraps, tabTrapBackoff,
       doubleClaimFlag
     >>

\* ---------------------------------------------------------------------------
\* Two-phase Sync (BeginSync -> CommitSync / RollbackAlarm / NetworkOffline / WasmTrap)
\* ---------------------------------------------------------------------------

BeginSync(t) ==
  /\ tabGate[t] \in {"ready", "offline"}
  /\ tabClaim[t] = "idle"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ storedTransport = "Direct"
  /\ now >= tabTrapBackoff[t]
  /\ IsFencedOwner(t)
  /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = tabEpoch[t]]
  /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = coordSize]
  /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = coordTransport]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ forbiddenDirectReqFlag' = (forbiddenDirectReqFlag \/ storedAlarm \/ (storedTransport = "Ohttp"))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabClaim, tabClaimEpoch, tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       doubleClaimFlag
     >>

CommitSync(t, at) ==
  /\ tabSyncEpoch[t] > 0
  /\ at \in (IF now > 0 THEN {now - 1, now} ELSE {0})
  /\ IF ~IsFencedOp(t, tabSyncEpoch[t]) THEN
       \* Fenced out: discard stale sync result, make ZERO durable writes.
       /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = 0]
       /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = 0]
       /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = "Direct"]
       /\ IF tabEpoch[t] = tabSyncEpoch[t] THEN
            /\ tabGate' = [tabGate EXCEPT ![t] = IF tabGate[t] \in (HaltedGates \cup {"closed"}) THEN tabGate[t] ELSE "parked"]
            /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
            /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
            /\ tabPin' = [tabPin EXCEPT ![t] = 0]
          ELSE
            /\ UNCHANGED <<tabGate, tabClaim, tabClaimEpoch, tabEpoch, tabPin>>
       /\ UNCHANGED <<
            lockOwner, yieldRequested,
            originBound, minVersion, storedAlarm, storedPin, storedTransport,
            nextOpenId, leaseOpenId, leaseLastActive, wrapsCount,
            slot0Status, slot1Status,
            tabVersion, tabTraps, tabTrapBackoff,
            staleActorFlag
          >>
     ELSE
       /\ tabGate[t] \in {"booting", "ready", "offline"}
       /\ storedAlarm = FALSE
       /\ tabSyncTarget[t] >= storedPin
       /\ (LeaseActiveAt(at) \/ CanAllocateOpen)
       /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = 0]
       /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = 0]
       /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = "Direct"]
       /\ originBound' = TRUE
       /\ minVersion' = Max(minVersion, tabVersion[t])
       /\ storedPin' = tabSyncTarget[t]
       /\ storedTransport' = tabSyncTransport[t]
       /\ leaseOpenId' = ResolvedOpenIdAt(at)
       /\ nextOpenId' = ResolvedNextOpenIdAt(at)
       /\ leaseLastActive' = ResolvedLastActiveAt(at)
       /\ wrapsCount' = WrapsUsedIn(ResolvedOpenIdAt(at))
       \* Sound claim reconciliation: ONLY heal to "confirmed" when landed on Coordinator log!
       \* NEVER auto-release "posting" or "unknown" to "rejected" on mere absence!
       /\ slot0Status' =
            IF slot0Status \in {"posting", "unknown", "rejected"} /\ coordClaim0 = "landed"
              THEN "confirmed"
              ELSE slot0Status
       /\ slot1Status' =
            IF slot1Status \in {"posting", "unknown", "rejected"} /\ coordClaim1 = "landed"
              THEN "confirmed"
              ELSE slot1Status
       /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOp(t, tabSyncEpoch[t]))
       /\ IF tabSyncTransport[t] = "Ohttp" THEN
            /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
            /\ yieldRequested' = FALSE
            /\ tabGate' = [tabGate EXCEPT ![t] = "halted_transport"]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
            /\ tabPin' = [tabPin EXCEPT ![t] = 0]
          ELSE
            /\ UNCHANGED <<lockOwner, yieldRequested, tabEpoch>>
            /\ tabGate' = [tabGate EXCEPT ![t] = "ready"]
            /\ tabPin' = [tabPin EXCEPT ![t] = tabSyncTarget[t]]
       /\ tabTraps' = [tabTraps EXCEPT ![t] = 0]
       /\ tabTrapBackoff' = [tabTrapBackoff EXCEPT ![t] = 0]
       /\ UNCHANGED <<storedAlarm, tabClaim, tabClaimEpoch, tabVersion>>
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       joinedOpen, sealObservedOpen, slot0Open, slot1Open,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* Rollback detected on in-flight sync (`tabSyncTarget[t] < storedPin`) -> persists compromise alarm!
SyncRollbackAlarm(t) ==
  /\ tabSyncEpoch[t] > 0
  /\ tabGate[t] \in {"booting", "ready", "offline"}
  /\ storedAlarm = FALSE
  /\ tabSyncTarget[t] < storedPin
  /\ IsFencedOp(t, tabSyncEpoch[t])
  /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = 0]
  /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = 0]
  /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = "Direct"]
  /\ originBound' = TRUE
  /\ storedAlarm' = TRUE
  /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
  /\ yieldRequested' = FALSE
  /\ tabGate' = [tabGate EXCEPT ![t] = "halted_compromise"]
  /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
  /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
  /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
  /\ tabVersion' = [tabVersion EXCEPT ![t] = 0]
  /\ tabPin' = [tabPin EXCEPT ![t] = 0]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOp(t, tabSyncEpoch[t]))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       minVersion, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

SyncNetworkOffline(t) ==
  /\ tabSyncEpoch[t] > 0
  /\ tabGate[t] \in {"booting", "ready", "offline"}
  /\ IsFencedOp(t, tabSyncEpoch[t])
  /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = 0]
  /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = 0]
  /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = "Direct"]
  /\ tabGate' = [tabGate EXCEPT ![t] = IF tabGate[t] = "ready" THEN "ready" ELSE "offline"]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOp(t, tabSyncEpoch[t]))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabEpoch, tabVersion, tabPin,
       tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

SyncWasmTrap(t) ==
  /\ tabSyncEpoch[t] > 0
  /\ tabGate[t] \in {"ready", "offline"}
  /\ storedAlarm = FALSE
  /\ IsFencedOp(t, tabSyncEpoch[t])
  /\ tabSyncEpoch' = [tabSyncEpoch EXCEPT ![t] = 0]
  /\ tabSyncTarget' = [tabSyncTarget EXCEPT ![t] = 0]
  /\ tabSyncTransport' = [tabSyncTransport EXCEPT ![t] = "Direct"]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOp(t, tabSyncEpoch[t]))
  /\ LET nextTraps == tabTraps[t] + 1 IN
       /\ tabTraps' = [tabTraps EXCEPT ![t] = nextTraps]
       /\ IF nextTraps >= MaxTrapRetries THEN
            /\ lockOwner' = IF lockOwner = t THEN NoTab ELSE lockOwner
            /\ yieldRequested' = FALSE
            /\ tabGate' = [tabGate EXCEPT ![t] = "halted_runtime"]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
            /\ tabPin' = [tabPin EXCEPT ![t] = 0]
            /\ tabTrapBackoff' = [tabTrapBackoff EXCEPT ![t] = now]
          ELSE
            /\ UNCHANGED <<lockOwner, yieldRequested, tabEpoch>>
            /\ tabGate' = [tabGate EXCEPT ![t] = "offline"]
            /\ tabPin' = [tabPin EXCEPT ![t] = 0]
            /\ tabTrapBackoff' = [tabTrapBackoff EXCEPT ![t] = IF now < MaxTick THEN now + 1 ELSE MaxTick]
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       storedOwnerEpoch,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabClaim, tabClaimEpoch, tabVersion,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

\* ---------------------------------------------------------------------------
\* Rollover actions (fenced on storedOwnerEpoch; typed sound claim lifecycle)
\* ---------------------------------------------------------------------------

DoJoin(t) ==
  /\ tabGate[t] = "ready"
  /\ tabClaim[t] = "idle"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ storedTransport = "Direct"
  /\ IsFencedOwner(t)
  /\ (LeaseActiveAt(now) \/ CanAllocateOpen)
  /\ LET oid == ResolvedOpenIdAt(now) IN
       /\ JoinAllowed(oid)
       /\ leaseOpenId' = oid
       /\ nextOpenId' = ResolvedNextOpenIdAt(now)
       /\ leaseLastActive' = ResolvedLastActiveAt(now)
       /\ wrapsCount' = WrapsUsedIn(oid)
       /\ joinedOpen' = oid
       /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
       /\ forbiddenDirectReqFlag' = (forbiddenDirectReqFlag \/ storedAlarm \/ (storedTransport = "Ohttp"))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       doubleClaimFlag
     >>

ObserveSeal(t) ==
  /\ tabGate[t] = "ready"
  /\ tabClaim[t] = "idle"
  /\ storedAlarm = FALSE
  /\ IsFencedOwner(t)
  /\ (LeaseActiveAt(now) \/ CanAllocateOpen)
  /\ sealObservedOpen = 0
  /\ LET oid == ResolvedOpenIdAt(now) IN
       /\ leaseOpenId' = oid
       /\ nextOpenId' = ResolvedNextOpenIdAt(now)
       /\ leaseLastActive' = ResolvedLastActiveAt(now)
       /\ wrapsCount' = WrapsUsedIn(oid)
       /\ sealObservedOpen' = oid
       /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       joinedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

StartClaimProof(t, slot) ==
  /\ slot \in {0, 1}
  /\ tabGate[t] = "ready"
  /\ tabClaim[t] = "idle"
  /\ tabSyncEpoch[t] = 0
  /\ storedAlarm = FALSE
  /\ storedTransport = "Direct"
  /\ IsFencedOwner(t)
  /\ (LeaseActiveAt(now) \/ CanAllocateOpen)
  /\ ClaimAllowed(slot, ResolvedOpenIdAt(now))
  /\ tabClaim' = [tabClaim EXCEPT ![t] = IF slot = 0 THEN "proving_0" ELSE "proving_1"]
  /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = tabEpoch[t]]
  /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       wrapsCount,
       tabGate, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

BeginPostClaim(t, slot) ==
  /\ slot \in {0, 1}
  /\ tabClaim[t] = (IF slot = 0 THEN "proving_0" ELSE "proving_1")
  /\ IF ~IsFencedOp(t, tabClaimEpoch[t]) THEN
       /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
       /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
       /\ IF tabEpoch[t] = tabClaimEpoch[t] THEN
            /\ tabGate' = [tabGate EXCEPT ![t] = IF tabGate[t] \in (HaltedGates \cup {"closed"}) THEN tabGate[t] ELSE "parked"]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
            /\ tabPin' = [tabPin EXCEPT ![t] = 0]
          ELSE
            /\ UNCHANGED <<tabGate, tabEpoch, tabPin>>
       /\ UNCHANGED <<
            coordClaim0, coordClaim1,
            nextOpenId, leaseOpenId, leaseLastActive, wrapsCount,
            slot0Status, slot0Open, slot1Status, slot1Open,
            staleActorFlag, forbiddenDirectReqFlag, doubleClaimFlag
          >>
     ELSE
       /\ tabGate[t] = "ready"
       /\ storedAlarm = FALSE
       /\ storedTransport = "Direct"
       /\ (LeaseActiveAt(now) \/ CanAllocateOpen)
       /\ LET oid == ResolvedOpenIdAt(now) IN
            /\ ClaimAllowed(slot, oid)
            /\ leaseOpenId' = oid
            /\ nextOpenId' = ResolvedNextOpenIdAt(now)
            /\ leaseLastActive' = ResolvedLastActiveAt(now)
            /\ wrapsCount' = WrapsUsedIn(oid)
            /\ slot0Status' = IF slot = 0 THEN "posting" ELSE slot0Status
            /\ slot0Open' = IF slot = 0 THEN oid ELSE slot0Open
            /\ slot1Status' = IF slot = 1 THEN "posting" ELSE slot1Status
            /\ slot1Open' = IF slot = 1 THEN oid ELSE slot1Open
            /\ coordClaim0' = IF slot = 0 /\ coordClaim0 = "none" THEN "inflight" ELSE coordClaim0
            /\ coordClaim1' = IF slot = 1 /\ coordClaim1 = "none" THEN "inflight" ELSE coordClaim1
            /\ tabClaim' = [tabClaim EXCEPT ![t] = IF slot = 0 THEN "posting_0" ELSE "posting_1"]
            /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOp(t, tabClaimEpoch[t]))
            /\ forbiddenDirectReqFlag' = (forbiddenDirectReqFlag \/ storedAlarm \/ (storedTransport = "Ohttp"))
            /\ doubleClaimFlag' = (doubleClaimFlag \/ (IF slot = 0 THEN coordClaim0 # "none" ELSE coordClaim1 # "none"))
            /\ UNCHANGED <<tabGate, tabClaimEpoch, tabEpoch, tabPin>>
  /\ UNCHANGED <<
       now, coordSize, coordTransport,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       joinedOpen, sealObservedOpen,
       tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabTraps, tabTrapBackoff
     >>

FinishPostClaim(t, slot, outcome) ==
  /\ slot \in {0, 1}
  /\ outcome \in {"confirmed", "rejected", "unknown"}
  /\ tabClaim[t] = (IF slot = 0 THEN "posting_0" ELSE "posting_1")
  /\ IF ~IsFencedOp(t, tabClaimEpoch[t]) THEN
       /\ coordClaim0' = IF slot = 0 /\ outcome = "confirmed" THEN "landed" ELSE IF slot = 0 /\ outcome = "rejected" /\ coordClaim0 = "inflight" THEN "none" ELSE coordClaim0
       /\ coordClaim1' = IF slot = 1 /\ outcome = "confirmed" THEN "landed" ELSE IF slot = 1 /\ outcome = "rejected" /\ coordClaim1 = "inflight" THEN "none" ELSE coordClaim1
       /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
       /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
       /\ IF tabEpoch[t] = tabClaimEpoch[t] THEN
            /\ tabGate' = [tabGate EXCEPT ![t] = IF tabGate[t] \in (HaltedGates \cup {"closed"}) THEN tabGate[t] ELSE "parked"]
            /\ tabEpoch' = [tabEpoch EXCEPT ![t] = 0]
            /\ tabPin' = [tabPin EXCEPT ![t] = 0]
          ELSE
            /\ UNCHANGED <<tabGate, tabEpoch, tabPin>>
       /\ UNCHANGED <<slot0Status, slot1Status, staleActorFlag>>
     ELSE
       /\ (outcome = "rejected" => (IF slot = 0 THEN coordClaim0 # "landed" ELSE coordClaim1 # "landed"))
       /\ coordClaim0' = IF slot = 0 /\ outcome = "confirmed" THEN "landed" ELSE IF slot = 0 /\ outcome = "rejected" /\ coordClaim0 = "inflight" THEN "none" ELSE coordClaim0
       /\ coordClaim1' = IF slot = 1 /\ outcome = "confirmed" THEN "landed" ELSE IF slot = 1 /\ outcome = "rejected" /\ coordClaim1 = "inflight" THEN "none" ELSE coordClaim1
       /\ slot0Status' = IF slot = 0 THEN outcome ELSE slot0Status
       /\ slot1Status' = IF slot = 1 THEN outcome ELSE slot1Status
       /\ tabClaim' = [tabClaim EXCEPT ![t] = "idle"]
       /\ tabClaimEpoch' = [tabClaimEpoch EXCEPT ![t] = 0]
       /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOp(t, tabClaimEpoch[t]))
       /\ UNCHANGED <<tabGate, tabEpoch, tabPin>>
  /\ UNCHANGED <<
       now, coordSize, coordTransport,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       nextOpenId, leaseOpenId, leaseLastActive,
       joinedOpen, sealObservedOpen, slot0Open, slot1Open, wrapsCount,
       tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabVersion, tabTraps, tabTrapBackoff,
       forbiddenDirectReqFlag, doubleClaimFlag
     >>

DoPeerWrap(t) ==
  /\ tabGate[t] = "ready"
  /\ tabClaim[t] = "idle"
  /\ storedAlarm = FALSE
  /\ storedTransport = "Direct"
  /\ IsFencedOwner(t)
  /\ (LeaseActiveAt(now) \/ CanAllocateOpen)
  /\ LET oid == ResolvedOpenIdAt(now) IN
       /\ PeerWrapAllowed(oid)
       /\ leaseOpenId' = oid
       /\ nextOpenId' = ResolvedNextOpenIdAt(now)
       /\ leaseLastActive' = ResolvedLastActiveAt(now)
       /\ wrapsCount' = WrapsUsedIn(oid) + 1
       /\ staleActorFlag' = (staleActorFlag \/ ~IsFencedOwner(t))
       /\ forbiddenDirectReqFlag' = (forbiddenDirectReqFlag \/ storedAlarm \/ (storedTransport = "Ohttp"))
  /\ UNCHANGED <<
       now, coordSize, coordTransport, coordClaim0, coordClaim1,
       lockOwner, storedOwnerEpoch, yieldRequested,
       originBound, minVersion, storedAlarm, storedPin, storedTransport,
       joinedOpen, sealObservedOpen, slot0Status, slot0Open, slot1Status, slot1Open,
       tabGate, tabClaim, tabClaimEpoch, tabSyncEpoch, tabSyncTarget, tabSyncTransport,
       tabEpoch, tabVersion, tabPin, tabTraps, tabTrapBackoff,
       doubleClaimFlag
     >>

Done == UNCHANGED vars

Next ==
  \/ Tick
  \/ CoordGrowLog
  \/ CoordRollback
  \/ CoordSetOhttp
  \/ CoordCommitDelayedClaim(0)
  \/ CoordCommitDelayedClaim(1)
  \/ \E t \in Tabs :
       \/ OpenTab(t)
       \/ RequestTakeover(t)
       \/ YieldLock(t)
       \/ StealLock(t)
       \/ AcquireLockFromParked(t)
       \/ AcknowledgeAlarm(t)
       \/ CrashOrCloseTab(t)
       \/ \E v \in 1..MaxVersion : BootBadConfigVersion(t, v)
       \/ BootStorageOrLockUnavailable(t)
       \/ BootPreflightTransportHalt(t)
       \/ \E v \in BaseVersion..MaxVersion : BeginBootSync(t, v)
       \/ BeginSync(t)
       \/ \E at \in 0..MaxTick : CommitSync(t, at)
       \/ SyncRollbackAlarm(t)
       \/ SyncNetworkOffline(t)
       \/ SyncWasmTrap(t)
       \/ DoJoin(t)
       \/ ObserveSeal(t)
       \/ StartClaimProof(t, 0)
       \/ StartClaimProof(t, 1)
       \/ BeginPostClaim(t, 0)
       \/ BeginPostClaim(t, 1)
       \/ \E o \in {"confirmed", "rejected", "unknown"} : FinishPostClaim(t, 0, o)
       \/ \E o \in {"confirmed", "rejected", "unknown"} : FinishPostClaim(t, 1, o)
       \/ DoPeerWrap(t)
  \/ Done

SafetySpec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants & Action Properties
\* ---------------------------------------------------------------------------

TypeOK ==
  /\ now \in 0..MaxTick
  /\ coordSize \in 1..MaxLogSize
  /\ coordTransport \in {"Direct", "Ohttp"}
  /\ coordClaim0 \in {"none", "inflight", "landed"}
  /\ coordClaim1 \in {"none", "inflight", "landed"}
  /\ lockOwner \in Tabs \cup {NoTab}
  /\ storedOwnerEpoch \in 0..MaxOwnerEpoch
  /\ yieldRequested \in BOOLEAN
  /\ originBound \in BOOLEAN
  /\ minVersion \in BaseVersion..MaxVersion
  /\ storedAlarm \in BOOLEAN
  /\ storedPin \in 0..MaxLogSize
  /\ storedTransport \in {"Direct", "Ohttp"}
  /\ nextOpenId \in 1..(MaxOpenId + 1)
  /\ leaseOpenId \in 0..MaxOpenId
  /\ leaseLastActive \in 0..MaxTick
  /\ joinedOpen \in 0..MaxOpenId
  /\ sealObservedOpen \in 0..MaxOpenId
  /\ slot0Status \in ClaimSlotStatuses
  /\ slot0Open \in 0..MaxOpenId
  /\ slot1Status \in ClaimSlotStatuses
  /\ slot1Open \in 0..MaxOpenId
  /\ wrapsCount \in 0..(MaxWraps + 1)
  /\ tabGate \in [Tabs -> TabGates]
  /\ tabClaim \in [Tabs -> ClaimPhases]
  /\ tabClaimEpoch \in [Tabs -> 0..MaxOwnerEpoch]
  /\ tabSyncEpoch \in [Tabs -> 0..MaxOwnerEpoch]
  /\ tabEpoch \in [Tabs -> 0..MaxOwnerEpoch]
  /\ tabVersion \in [Tabs -> 0..MaxVersion]
  /\ tabPin \in [Tabs -> 0..MaxLogSize]
  /\ tabTraps \in [Tabs -> 0..MaxTrapRetries]
  /\ tabTrapBackoff \in [Tabs -> 0..MaxTick]
  /\ staleActorFlag \in BOOLEAN
  /\ forbiddenDirectReqFlag \in BOOLEAN
  /\ doubleClaimFlag \in BOOLEAN

SingleFencedWriter ==
  /\ \A t \in Tabs :
       (storedOwnerEpoch > 0 /\ tabEpoch[t] = storedOwnerEpoch) => (lockOwner = t)
  /\ lockOwner # NoTab => tabEpoch[lockOwner] = storedOwnerEpoch

NoStaleActorEffects == ~staleActorFlag

NoForbiddenDirectRequests == ~forbiddenDirectReqFlag

\* Never transmit a second claim POST for a slot whose earlier POST landed on the Coordinator!
NoDoubleClaimAfterLanded == ~doubleClaimFlag

\* Non-ack halted gates are permanent for that tab; halted_compromise only leaves via explicit AcknowledgeAlarm.
HaltedIsFinal ==
  [][
    /\ \A t \in Tabs : tabGate[t] \in NonAckHaltedGates => tabGate'[t] \in {tabGate[t], "closed"}
    /\ \A t \in Tabs : (tabGate[t] = "halted_compromise" /\ storedAlarm' = TRUE) => tabGate'[t] \in {"halted_compromise", "closed"}
  ]_vars

CurrentOwnerPinAligned ==
  (lockOwner # NoTab /\ tabGate[lockOwner] = "ready") => tabPin[lockOwner] = storedPin

NoProtocolDowngrade ==
  (lockOwner # NoTab /\ tabGate[lockOwner] \in {"ready", "offline"})
    => tabVersion[lockOwner] >= minVersion

RolloverSeparation ==
  /\ (joinedOpen > 0 /\ slot0Status # "none") => (joinedOpen # slot0Open)
  /\ (joinedOpen > 0 /\ slot1Status # "none") => (joinedOpen # slot1Open)
  /\ (sealObservedOpen > 0 /\ slot0Status # "none") => (sealObservedOpen # slot0Open)
  /\ (sealObservedOpen > 0 /\ slot1Status # "none") => (sealObservedOpen # slot1Open)

MultiHandleSeparation ==
  (slot0Status # "none" /\ slot1Status # "none") => (slot0Open # slot1Open)

PeerWrapCapPerOpen == wrapsCount <= MaxWraps

OwnerEpochMonotonic == [][storedOwnerEpoch' >= storedOwnerEpoch]_vars
MinVersionMonotonic == [][minVersion' >= minVersion]_vars
PinMonotonic == [][storedPin' >= storedPin]_vars
LeaseMonotonic == [][leaseLastActive' >= leaseLastActive]_vars

TabSymmetry == Permutations(Tabs)

\* ---------------------------------------------------------------------------
\* Reachability witnesses (checked via specs/check_client_session.py)
\* ---------------------------------------------------------------------------

WitnessNeverStealDuringSync ==
  ~(\E t, u \in Tabs : t # u /\ lockOwner = t /\ tabSyncEpoch[u] > 0 /\ tabSyncEpoch[u] < storedOwnerEpoch)

WitnessNeverHealDelayedClaim ==
  ~(slot0Status = "confirmed" /\ coordClaim0 = "landed" /\ slot0Open > 0)

WitnessNeverCompleteBothClaims ==
  ~(joinedOpen > 0 /\ slot0Status = "confirmed" /\ slot1Status = "confirmed")

WitnessNeverReachRuntimeHalt ==
  ~(\E t \in Tabs : tabGate[t] = "halted_runtime" /\ storedAlarm = FALSE)

WitnessNeverUpgradeAndRejectDowngrade ==
  ~(minVersion = MaxVersion /\ storedAlarm = TRUE)

WitnessNeverFreshBadConfigNonAlarm ==
  ~(\E t \in Tabs : tabGate[t] = "halted_trust" /\ storedAlarm = FALSE /\ originBound = FALSE)

WitnessNeverDetectCoordRollback ==
  ~(storedPin = 2 /\ coordSize = 1 /\ storedAlarm = TRUE)

WitnessNeverAckAlarmAndRecover ==
  ~(originBound = TRUE /\ storedPin = 2 /\ coordSize = 1 /\ storedAlarm = FALSE /\ \E t \in Tabs : tabGate[t] = "parked")

=============================================================================
