--------------------------- MODULE FlightProtocol ---------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Keys,               \* Set of dedupe/request keys, e.g. {"k1", "k2"}
    Backends,           \* Set of backend URLs, e.g. {"b39073", "b39076"}
    MaxStoredFlights,   \* MAX_STORED_FLIGHTS (abstracted for TLC, e.g. 2 or 3)
    SoftWindowMs,       \* 12500 (soft handover window)
    DoTimeoutMs         \* 20000 (Cloudflare DO sendTo timeout)

FlightStates == {
    "INIT",
    "RUNNING",
    "HANDOVER",
    "COMPLETED",
    "FAILED",
    "OUTCOME_UNKNOWN",
    "INTERRUPTED"
}

JournalStates == {"NONE", "DISPATCHING", "COMPLETED", "EXPIRED"}

VARIABLES
    fcState,            \* [Keys -> FlightStates]
    fcBackend,          \* [Keys -> Backends \cup {"NONE"}]
    fcHandover,         \* [Keys -> BOOLEAN]
    fcStoredCount,      \* Nat: |this.flights| (explicitly models non-deduped fast flights too)
    fcFastUnpruned,     \* Nat: completed fast non-deduped flights not yet pruned
    reconcileTarget,    \* [Keys -> Backends \cup {"NONE"}] (last backend URL queried on reconcile)
    wsConn,             \* {"UP", "REPLACED", "DOWN"}
    doPending,          \* SUBSET Keys (in-memory pending map; lost on DO hibernation)
    doDraining,         \* SUBSET Keys (older socket pending kept alive by pruneDuplicates)
    jState,             \* [Keys -> JournalStates]
    jBackend,           \* [Keys -> Backends \cup {"NONE"}]
    dedupeJournalV1,    \* BOOLEAN (whether backend status returns dedupe_journal_v1 = TRUE)
    effectCount,        \* [Keys -> Nat]
    elapsedMs           \* [Keys -> {0, SoftWindowMs, DoTimeoutMs}]

vars == <<fcState, fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
          reconcileTarget, wsConn, doPending, doDraining,
          jState, jBackend, dedupeJournalV1, effectCount, elapsedMs>>

Min(a, b) == IF a <= b THEN a ELSE b

EvictableCount ==
    Cardinality({k \in Keys : fcState[k] \in {"COMPLETED", "FAILED"}}) + fcFastUnpruned

Init ==
    /\ fcState         = [k \in Keys |-> "INIT"]
    /\ fcBackend       = [k \in Keys |-> "NONE"]
    /\ fcHandover      = [k \in Keys |-> FALSE]
    /\ fcStoredCount   = 0
    /\ fcFastUnpruned  = 0
    /\ reconcileTarget = [k \in Keys |-> "NONE"]
    /\ wsConn          = "UP"
    /\ doPending       = {}
    /\ doDraining      = {}
    /\ jState          = [k \in Keys |-> "NONE"]
    /\ jBackend        = [k \in Keys |-> "NONE"]
    /\ dedupeJournalV1 = TRUE
    /\ effectCount     = [k \in Keys |-> 0]
    /\ elapsedMs       = [k \in Keys |-> 0]

Dispatch(k, b) ==
    /\ fcState[k] = "INIT"
    /\ wsConn = "UP"
    /\ fcState'       = [fcState EXCEPT ![k] = "RUNNING"]
    /\ fcBackend'     = [fcBackend EXCEPT ![k] = b]
    /\ fcStoredCount' = fcStoredCount + 1
    /\ doPending'     = doPending \cup {k}
    /\ elapsedMs'     = [elapsedMs EXCEPT ![k] = 0]
    /\ UNCHANGED <<fcHandover, fcFastUnpruned, reconcileTarget, wsConn,
                   doDraining, jState, jBackend, dedupeJournalV1, effectCount>>

FastNonDedupedComplete ==
    /\ fcStoredCount < MaxStoredFlights + 2
    /\ fcStoredCount'  = fcStoredCount + 1
    /\ fcFastUnpruned' = fcFastUnpruned + 1
    /\ UNCHANGED <<fcState, fcBackend, fcHandover, reconcileTarget, wsConn,
                   doPending, doDraining, jState, jBackend, dedupeJournalV1,
                   effectCount, elapsedMs>>

Prune ==
    /\ fcStoredCount > MaxStoredFlights
    /\ LET excess == fcStoredCount - MaxStoredFlights
           drop   == Min(excess, EvictableCount)
       IN  /\ drop > 0
           /\ fcStoredCount'  = fcStoredCount - drop
           /\ fcFastUnpruned' = IF fcFastUnpruned >= drop THEN fcFastUnpruned - drop ELSE 0
    /\ UNCHANGED <<fcState, fcBackend, fcHandover, reconcileTarget, wsConn,
                   doPending, doDraining, jState, jBackend, dedupeJournalV1,
                   effectCount, elapsedMs>>

JournalCommitAndExecute(k) ==
    /\ fcState[k] \in {"RUNNING", "HANDOVER"}
    /\ jState[k] = "NONE"
    /\ fcBackend[k] # "NONE"
    /\ jState'      = [jState EXCEPT ![k] = "DISPATCHING"]
    /\ jBackend'    = [jBackend EXCEPT ![k] = fcBackend[k]]
    /\ effectCount' = [effectCount EXCEPT ![k] = @ + 1]
    /\ UNCHANGED <<fcState, fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, doPending, doDraining,
                   dedupeJournalV1, elapsedMs>>

SoftHandover(k) ==
    /\ fcState[k] = "RUNNING"
    /\ elapsedMs[k] = 0
    /\ elapsedMs'   = [elapsedMs EXCEPT ![k] = SoftWindowMs]
    /\ fcState'     = [fcState EXCEPT ![k] = "HANDOVER"]
    /\ fcHandover'  = [fcHandover EXCEPT ![k] = TRUE]
    /\ UNCHANGED <<fcBackend, fcStoredCount, fcFastUnpruned, reconcileTarget,
                   wsConn, doPending, doDraining, jState, jBackend,
                   dedupeJournalV1, effectCount>>

Complete(k) ==
    /\ fcState[k] \in {"RUNNING", "HANDOVER"}
    /\ jState[k] = "DISPATCHING"
    /\ wsConn # "DOWN"
    /\ jState'     = [jState EXCEPT ![k] = "COMPLETED"]
    /\ fcState'    = [fcState EXCEPT ![k] = "COMPLETED"]
    /\ doPending'  = doPending \ {k}
    /\ doDraining' = doDraining \ {k}
    /\ UNCHANGED <<fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, jBackend, dedupeJournalV1,
                   effectCount, elapsedMs>>

FailBeforeEffect(k) ==
    /\ fcState[k] \in {"RUNNING", "HANDOVER"}
    /\ jState[k] = "NONE"
    /\ fcState'    = [fcState EXCEPT ![k] = "FAILED"]
    /\ doPending'  = doPending \ {k}
    /\ doDraining' = doDraining \ {k}
    /\ UNCHANGED <<fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, jState, jBackend,
                   dedupeJournalV1, effectCount, elapsedMs>>

DoTimeout(k) ==
    /\ fcState[k] \in {"RUNNING", "HANDOVER"}
    /\ k \in doPending
    /\ elapsedMs[k] < DoTimeoutMs
    /\ elapsedMs' = [elapsedMs EXCEPT ![k] = DoTimeoutMs]
    /\ doPending' = doPending \ {k}
    /\ fcState'   = [fcState EXCEPT ![k] = "OUTCOME_UNKNOWN"]
    /\ UNCHANGED <<fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, doDraining, jState, jBackend,
                   dedupeJournalV1, effectCount>>

WsDrop ==
    /\ wsConn = "UP"
    /\ wsConn'     = "DOWN"
    /\ fcState'    = [k \in Keys |->
                        IF k \in doPending /\ fcState[k] \in {"RUNNING", "HANDOVER"}
                        THEN "OUTCOME_UNKNOWN"
                        ELSE fcState[k]]
    /\ doPending'  = {}
    /\ doDraining' = {}
    /\ UNCHANGED <<fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, jState, jBackend, dedupeJournalV1,
                   effectCount, elapsedMs>>

ReconnectAndPruneDuplicates ==
    /\ wsConn \in {"UP", "DOWN"}
    /\ wsConn'     = "UP"
    /\ doDraining' = doPending
    /\ UNCHANGED <<fcState, fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, doPending, jState, jBackend,
                   dedupeJournalV1, effectCount, elapsedMs>>

DoHibernate ==
    /\ doPending # {}
    /\ doPending'  = {}
    /\ doDraining' = {}
    /\ UNCHANGED <<fcState, fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, jState, jBackend,
                   dedupeJournalV1, effectCount, elapsedMs>>

AgentRestart ==
    /\ \E k \in Keys : fcState[k] \in {"RUNNING", "HANDOVER"}
    /\ fcState' = [k \in Keys |->
                     IF fcState[k] \in {"RUNNING", "HANDOVER"}
                     THEN "INTERRUPTED"
                     ELSE fcState[k]]
    /\ doPending'  = {}
    /\ doDraining' = {}
    /\ UNCHANGED <<fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, jState, jBackend,
                   dedupeJournalV1, effectCount, elapsedMs>>

ReconcileCompleted(k) ==
    /\ fcState[k] \in {"OUTCOME_UNKNOWN", "INTERRUPTED"}
    /\ fcBackend[k] # "NONE"
    /\ jState[k] = "COMPLETED"
    /\ jBackend[k] = fcBackend[k]
    /\ reconcileTarget' = [reconcileTarget EXCEPT ![k] = fcBackend[k]]
    /\ fcState'         = [fcState EXCEPT ![k] = "COMPLETED"]
    /\ UNCHANGED <<fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   wsConn, doPending, doDraining, jState, jBackend,
                   dedupeJournalV1, effectCount, elapsedMs>>

ReconcileNotFoundSafeRetry(k, b) ==
    /\ fcState[k] \in {"OUTCOME_UNKNOWN", "INTERRUPTED"}
    /\ fcBackend[k] # "NONE"
    /\ dedupeJournalV1 = TRUE
    /\ jState[k] = "NONE"
    /\ wsConn = "UP"
    /\ reconcileTarget' = [reconcileTarget EXCEPT ![k] = fcBackend[k]]
    /\ fcState'         = [fcState EXCEPT ![k] = "RUNNING"]
    /\ fcBackend'       = [fcBackend EXCEPT ![k] = b]
    /\ doPending'       = doPending \cup {k}
    /\ elapsedMs'       = [elapsedMs EXCEPT ![k] = 0]
    /\ UNCHANGED <<fcHandover, fcStoredCount, fcFastUnpruned, wsConn,
                   doDraining, jState, jBackend, dedupeJournalV1, effectCount>>

JournalExpire(k) ==
    /\ jState[k] = "COMPLETED"
    /\ jState' = [jState EXCEPT ![k] = "EXPIRED"]
    /\ UNCHANGED <<fcState, fcBackend, fcHandover, fcStoredCount, fcFastUnpruned,
                   reconcileTarget, wsConn, doPending, doDraining, jBackend,
                   dedupeJournalV1, effectCount, elapsedMs>>

Next ==
    \/ \E k \in Keys, b \in Backends : Dispatch(k, b)
    \/ FastNonDedupedComplete
    \/ Prune
    \/ \E k \in Keys : JournalCommitAndExecute(k)
    \/ \E k \in Keys : SoftHandover(k)
    \/ \E k \in Keys : Complete(k)
    \/ \E k \in Keys : FailBeforeEffect(k)
    \/ \E k \in Keys : DoTimeout(k)
    \/ WsDrop
    \/ ReconnectAndPruneDuplicates
    \/ DoHibernate
    \/ AgentRestart
    \/ \E k \in Keys : ReconcileCompleted(k)
    \/ \E k \in Keys, b \in Backends : ReconcileNotFoundSafeRetry(k, b)
    \/ \E k \in Keys : JournalExpire(k)

Spec == Init /\ [][Next]_vars

AtMostOnceMutation == \A k \in Keys : effectCount[k] <= 1
BoundedStoredFlights == fcStoredCount <= MaxStoredFlights
BackendUrlPinnedOnReconcile ==
    \A k \in Keys : reconcileTarget[k] # "NONE" => reconcileTarget[k] = fcBackend[k]
SoftHandoverPrecedesDoTimeout == SoftWindowMs < DoTimeoutMs
TypeOK ==
    /\ fcState \in [Keys -> FlightStates]
    /\ jState \in [Keys -> JournalStates]
    /\ wsConn \in {"UP", "REPLACED", "DOWN"}
    /\ fcStoredCount \in Nat
=============================================================================
