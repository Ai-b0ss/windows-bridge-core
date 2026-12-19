---------------------------- MODULE HubLifecycle ----------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Sessions, Agents, Tasks, Resources, ResourceKinds, Tokens, Profiles, NULL

ASSUME NULL \notin Sessions /\ NULL \notin Agents /\ NULL \notin Tasks
    /\ NULL \notin Resources /\ NULL \notin Tokens /\ NULL \notin Profiles

SessionStates == {"unused", "active", "closed", "expired", "superseded"}
ResourceStates == {"free", "held", "released"}

VARIABLES
    sessState, sessAgent, sessTask, sessToken,
    resState, resKind, resOwner, resPhysAlive,
    cleanupVerified, resourcesRetained,
    expectedProfile, activeContexts, defaultCtxProfile,
    cdpConnected, profileVerified,
    pendingReqOwner, reqState

vars == <<sessState, sessAgent, sessTask, sessToken,
          resState, resKind, resOwner, resPhysAlive,
          cleanupVerified, resourcesRetained,
          expectedProfile, activeContexts, defaultCtxProfile,
          cdpConnected, profileVerified,
          pendingReqOwner, reqState>>

TypeOK ==
    /\ sessState \in [Sessions -> SessionStates]
    /\ sessAgent \in [Sessions -> Agents \cup {NULL}]
    /\ sessTask \in [Sessions -> Tasks \cup {NULL}]
    /\ sessToken \in [Sessions -> Tokens \cup {NULL}]
    /\ resState \in [Resources -> ResourceStates]
    /\ resKind \in [Resources -> ResourceKinds]
    /\ resOwner \in [Resources -> Sessions \cup {NULL}]
    /\ resPhysAlive \in [Resources -> BOOLEAN]
    /\ cleanupVerified \in [Sessions -> BOOLEAN]
    /\ resourcesRetained \in [Sessions -> 0..Cardinality(Resources)]
    /\ expectedProfile \in Profiles
    /\ activeContexts \subseteq Profiles
    /\ defaultCtxProfile \in Profiles
    /\ cdpConnected \in BOOLEAN
    /\ profileVerified \in BOOLEAN
    /\ pendingReqOwner \in [Resources -> Sessions \cup {NULL}]
    /\ reqState \in [Resources -> {"none", "pending", "resolved", "expired"}]

Init ==
    /\ sessState = [s \in Sessions |-> "unused"]
    /\ sessAgent = [s \in Sessions |-> NULL]
    /\ sessTask = [s \in Sessions |-> NULL]
    /\ sessToken = [s \in Sessions |-> NULL]
    /\ resState = [r \in Resources |-> "free"]
    /\ resKind = [r \in Resources |-> "owner_chrome_hidden_target"]
    /\ resOwner = [r \in Resources |-> NULL]
    /\ resPhysAlive = [r \in Resources |-> FALSE]
    /\ cleanupVerified = [s \in Sessions |-> FALSE]
    /\ resourcesRetained = [s \in Sessions |-> 0]
    /\ expectedProfile = "Default"
    /\ activeContexts = {"Default"}
    /\ defaultCtxProfile = "Default"
    /\ cdpConnected = TRUE
    /\ profileVerified = TRUE
    /\ pendingReqOwner = [r \in Resources |-> NULL]
    /\ reqState = [r \in Resources |-> "none"]

TokenInUse(tok) == \E s \in Sessions : sessState[s] # "unused" /\ sessToken[s] = tok
PriorSessions(a, t) ==
    {s \in Sessions : sessState[s] \in {"active", "closed", "expired"}
                      /\ sessAgent[s] = a /\ sessTask[s] = t}
HeldBy(s) == {r \in Resources : resState[r] = "held" /\ resOwner[r] = s}

OpenSession(s, a, t, newTok, suppliedTok) ==
    /\ sessState[s] = "unused"
    /\ ~TokenInUse(newTok)
    /\ LET priors == PriorSessions(a, t) IN
       /\ (priors = {} \/ (\A p \in priors : sessToken[p] = suppliedTok))
       /\ sessState' = [x \in Sessions |->
                            IF x = s THEN "active"
                            ELSE IF x \in priors THEN "superseded"
                            ELSE sessState[x]]
       /\ sessAgent' = [sessAgent EXCEPT ![s] = a]
       /\ sessTask' = [sessTask EXCEPT ![s] = t]
       /\ sessToken' = [sessToken EXCEPT ![s] = newTok]
       /\ resOwner' = [r \in Resources |->
                           IF resState[r] = "held" /\ resOwner[r] \in priors
                           THEN s ELSE resOwner[r]]
       /\ UNCHANGED <<resState, resKind, resPhysAlive, cleanupVerified,
                      resourcesRetained, expectedProfile, activeContexts,
                      defaultCtxProfile, cdpConnected, profileVerified,
                      pendingReqOwner, reqState>>

ProfileShift(newCtx) ==
    /\ activeContexts' = activeContexts \cup {newCtx}
    /\ defaultCtxProfile' = newCtx
    /\ profileVerified' = (activeContexts' = {expectedProfile} /\ newCtx = expectedProfile)
    /\ UNCHANGED <<sessState, sessAgent, sessTask, sessToken,
                   resState, resKind, resOwner, resPhysAlive,
                   cleanupVerified, resourcesRetained, expectedProfile,
                   cdpConnected, pendingReqOwner, reqState>>

AcquireResource(s, r, k) ==
    /\ sessState[s] = "active"
    /\ resState[r] = "free"
    /\ (k = "owner_chrome_hidden_target" => (cdpConnected /\ profileVerified))
    /\ resState' = [resState EXCEPT ![r] = "held"]
    /\ resKind' = [resKind EXCEPT ![r] = k]
    /\ resOwner' = [resOwner EXCEPT ![r] = s]
    /\ resPhysAlive' = [resPhysAlive EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<sessState, sessAgent, sessTask, sessToken,
                   cleanupVerified, resourcesRetained, expectedProfile,
                   activeContexts, defaultCtxProfile, cdpConnected,
                   profileVerified, pendingReqOwner, reqState>>

CloseSession(s, cleanupSucceeded) ==
    /\ sessState[s] = "active"
    /\ LET held == HeldBy(s)
           retained == IF cleanupSucceeded THEN {} ELSE held
       IN
       /\ sessState' = [sessState EXCEPT ![s] = "closed"]
       /\ resState' = [r \in Resources |->
                           IF r \in held /\ cleanupSucceeded THEN "released"
                           ELSE resState[r]]
       /\ resPhysAlive' = [r \in Resources |->
                               IF r \in held /\ cleanupSucceeded THEN FALSE
                               ELSE resPhysAlive[r]]
       /\ resourcesRetained' = [resourcesRetained EXCEPT ![s] = Cardinality(retained)]
       /\ cleanupVerified' = [cleanupVerified EXCEPT ![s] = (cleanupSucceeded /\ retained = {})]
       /\ UNCHANGED <<sessAgent, sessTask, sessToken, resKind, resOwner,
                      expectedProfile, activeContexts, defaultCtxProfile,
                      cdpConnected, profileVerified, pendingReqOwner, reqState>>

MaintainOrphanCleanup(r) ==
    /\ resState[r] = "held"
    /\ resKind[r] = "owner_chrome_hidden_target"
    /\ resOwner[r] # NULL
    /\ sessState[resOwner[r]] \in {"closed", "expired"}
    /\ resState' = [resState EXCEPT ![r] = "released"]
    /\ resPhysAlive' = [resPhysAlive EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<sessState, sessAgent, sessTask, sessToken,
                   resKind, resOwner, cleanupVerified, resourcesRetained,
                   expectedProfile, activeContexts, defaultCtxProfile,
                   cdpConnected, profileVerified, pendingReqOwner, reqState>>

RecordPermissionRequest(s, r) ==
    /\ sessState[s] = "active"
    /\ reqState[r] \in {"none", "resolved", "expired"}
    /\ pendingReqOwner' = [pendingReqOwner EXCEPT ![r] = s]
    /\ reqState' = [reqState EXCEPT ![r] = "pending"]
    /\ UNCHANGED <<sessState, sessAgent, sessTask, sessToken,
                   resState, resKind, resOwner, resPhysAlive,
                   cleanupVerified, resourcesRetained, expectedProfile,
                   activeContexts, defaultCtxProfile, cdpConnected,
                   profileVerified>>

ExpireStalePermissionRequest(r) ==
    /\ reqState[r] = "pending"
    /\ pendingReqOwner[r] # NULL
    /\ sessState[pendingReqOwner[r]] \in {"closed", "expired", "superseded"}
    /\ reqState' = [reqState EXCEPT ![r] = "expired"]
    /\ UNCHANGED <<sessState, sessAgent, sessTask, sessToken,
                   resState, resKind, resOwner, resPhysAlive,
                   cleanupVerified, resourcesRetained, expectedProfile,
                   activeContexts, defaultCtxProfile, cdpConnected,
                   profileVerified, pendingReqOwner>>

Next ==
    \/ \E s \in Sessions, a \in Agents, t \in Tasks, nt \in Tokens, st \in Tokens :
           OpenSession(s, a, t, nt, st)
    \/ \E p \in Profiles : ProfileShift(p)
    \/ \E s \in Sessions, r \in Resources, k \in ResourceKinds :
           AcquireResource(s, r, k)
    \/ \E s \in Sessions, ok \in BOOLEAN : CloseSession(s, ok)
    \/ \E r \in Resources : MaintainOrphanCleanup(r)
    \/ \E s \in Sessions, r \in Resources : RecordPermissionRequest(s, r)
    \/ \E r \in Resources : ExpireStalePermissionRequest(r)

Spec == Init /\ [][Next]_vars

NoOrphanedReleasedResource ==
    \A r \in Resources : resState[r] = "released" => ~resPhysAlive[r]

ResumeTokenExclusivity ==
    \A s1, s2 \in Sessions :
        (s1 # s2
         /\ sessState[s1] \in {"active", "closed", "expired"}
         /\ sessState[s2] \in {"active", "closed", "expired"}
         /\ sessToken[s1] # NULL)
        => sessToken[s1] # sessToken[s2]

CleanupVerifiedAccuracy ==
    \A s \in Sessions :
        cleanupVerified[s] => (sessState[s] \in {"closed", "expired", "superseded"}
                               /\ resourcesRetained[s] = 0)

ProfileOwnershipSafety ==
    \A r \in Resources :
        (resState[r] = "held" /\ resKind[r] = "owner_chrome_hidden_target")
        => (profileVerified => (activeContexts = {expectedProfile}
                                /\ defaultCtxProfile = expectedProfile))

NoStalePendingRequest ==
    \A r \in Resources :
        reqState[r] = "pending" =>
            (pendingReqOwner[r] # NULL /\ sessState[pendingReqOwner[r]] = "active")
=============================================================================
