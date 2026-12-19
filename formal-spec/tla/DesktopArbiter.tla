--------------------------- MODULE DesktopArbiter ---------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Agents, Resources, Releases, MaxGen, MaxTickets

VARIABLES
    stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
    ticketCounter, queues, held, agentWanted, agentTicket,
    ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
    hiddenLock, hiddenSessions, drainRequested,
    activeRelease, prevRelease, pointerValid, deployLock

vars == <<
    stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
    ticketCounter, queues, held, agentWanted, agentTicket,
    ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
    hiddenLock, hiddenSessions, drainRequested,
    activeRelease, prevRelease, pointerValid, deployLock
>>

RemoveTicket(q, tid) == SelectSeq(q, LAMBDA elem : elem.id /= tid)

AllHeadAndFree(a) ==
    \A r \in agentWanted[a] :
        /\ held[r] = "NONE"
        /\ Len(queues[r]) > 0
        /\ queues[r][1].id = agentTicket[a]

Init ==
    /\ stopFlag = FALSE
    /\ modeGen = 0
    /\ grants = [a \in Agents |-> [active |-> FALSE, gen |-> 0]]
    /\ actionPc = [a \in Agents |-> "idle"]
    /\ actionGen = [a \in Agents |-> 0]
    /\ physicalAfterStop = FALSE
    /\ ticketCounter = 0
    /\ queues = [r \in Resources |-> <<>>]
    /\ held = [r \in Resources |-> "NONE"]
    /\ agentWanted = [a \in Agents |-> {}]
    /\ agentTicket = [a \in Agents |-> 0]
    /\ ownerEventGen = 0
    /\ arbiterPc = [a \in Agents |-> "idle"]
    /\ arbiterSeenGen = [a \in Agents |-> 0]
    /\ guardOwner = "NONE"
    /\ guardExpired = FALSE
    /\ inputAfterOwner = FALSE
    /\ hiddenLock = "NONE"
    /\ hiddenSessions = 0
    /\ drainRequested = FALSE
    /\ activeRelease \in Releases
    /\ prevRelease = "NONE"
    /\ pointerValid = TRUE
    /\ deployLock = FALSE

GrantDedicated(a) ==
    /\ ~stopFlag
    /\ modeGen < MaxGen
    /\ modeGen' = modeGen + 1
    /\ grants' = [grants EXCEPT ![a] = [active |-> TRUE, gen |-> modeGen + 1]]
    /\ UNCHANGED <<stopFlag, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

OwnerStop ==
    /\ ~stopFlag
    /\ stopFlag' = TRUE
    /\ UNCHANGED <<modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

RevokeAll ==
    /\ modeGen < MaxGen
    /\ (stopFlag \/ \E a \in Agents : grants[a].active)
    /\ modeGen' = modeGen + 1
    /\ grants' = [a \in Agents |-> [active |-> FALSE, gen |-> 0]]
    /\ UNCHANGED <<stopFlag, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

RecheckActionScope(a) ==
    /\ actionPc[a] = "idle"
    /\ ~stopFlag
    /\ grants[a].active
    /\ actionPc' = [actionPc EXCEPT ![a] = "checked"]
    /\ actionGen' = [actionGen EXCEPT ![a] = grants[a].gen]
    /\ UNCHANGED <<stopFlag, modeGen, grants, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

EmitPhysicalInput(a) ==
    /\ actionPc[a] = "checked"
    /\ actionPc' = [actionPc EXCEPT ![a] = "in_sink"]
    /\ physicalAfterStop' = (physicalAfterStop \/ stopFlag \/ ~grants[a].active \/ grants[a].gen /= actionGen[a])
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionGen,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

FinishPhysicalAction(a) ==
    /\ actionPc[a] = "in_sink"
    /\ actionPc' = [actionPc EXCEPT ![a] = "idle"]
    /\ actionGen' = [actionGen EXCEPT ![a] = 0]
    /\ UNCHANGED <<stopFlag, modeGen, grants, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

LeaseRequest(a, req) ==
    /\ req /= {}
    /\ req \subseteq Resources
    /\ agentTicket[a] = 0
    /\ ticketCounter < MaxTickets
    /\ ticketCounter' = ticketCounter + 1
    /\ agentTicket' = [agentTicket EXCEPT ![a] = ticketCounter + 1]
    /\ agentWanted' = [agentWanted EXCEPT ![a] = req]
    /\ queues' = [r \in Resources |->
                    IF r \in req
                    THEN Append(queues[r], [id |-> ticketCounter + 1, owner |-> a])
                    ELSE queues[r]]
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        held, ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

LeaseGrant(a) ==
    /\ agentTicket[a] > 0
    /\ ~stopFlag
    /\ grants[a].active
    /\ AllHeadAndFree(a)
    /\ held' = [r \in Resources |-> IF r \in agentWanted[a] THEN a ELSE held[r]]
    /\ queues' = [r \in Resources |->
                    IF r \in agentWanted[a]
                    THEN RemoveTicket(queues[r], agentTicket[a])
                    ELSE queues[r]]
    /\ agentTicket' = [agentTicket EXCEPT ![a] = 0]
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, agentWanted,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

LeaseCancel(a) ==
    /\ agentTicket[a] > 0
    /\ (stopFlag \/ ~grants[a].active)
    /\ queues' = [r \in Resources |->
                    IF r \in agentWanted[a]
                    THEN RemoveTicket(queues[r], agentTicket[a])
                    ELSE queues[r]]
    /\ agentTicket' = [agentTicket EXCEPT ![a] = 0]
    /\ agentWanted' = [agentWanted EXCEPT ![a] = {}]
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, held,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

LeaseRelease(a) ==
    /\ agentTicket[a] = 0
    /\ agentWanted[a] /= {}
    /\ \A r \in agentWanted[a] : held[r] = a
    /\ held' = [r \in Resources |-> IF r \in agentWanted[a] THEN "NONE" ELSE held[r]]
    /\ agentWanted' = [agentWanted EXCEPT ![a] = {}]
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

ObserveOwnerInput ==
    /\ ownerEventGen < MaxGen
    /\ ownerEventGen' = ownerEventGen + 1
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

ArbiterValidate(a) ==
    /\ arbiterPc[a] = "idle"
    /\ ~stopFlag
    /\ arbiterPc' = [arbiterPc EXCEPT ![a] = "validated"]
    /\ arbiterSeenGen' = [arbiterSeenGen EXCEPT ![a] = ownerEventGen]
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

ArbiterSink(a) ==
    /\ arbiterPc[a] = "validated"
    /\ arbiterPc' = [arbiterPc EXCEPT ![a] = "idle"]
    /\ inputAfterOwner' = (inputAfterOwner \/ ownerEventGen /= arbiterSeenGen[a])
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterSeenGen, guardOwner, guardExpired,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

HiddenStartEnter ==
    /\ hiddenLock = "NONE" /\ ~drainRequested /\ hiddenSessions < 4
    /\ hiddenLock' = "start"
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

HiddenStartCommit ==
    /\ hiddenLock = "start"
    /\ hiddenLock' = "NONE" /\ hiddenSessions' = hiddenSessions + 1
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        drainRequested, activeRelease, prevRelease, pointerValid, deployLock>>

HiddenCloseEnter ==
    /\ hiddenLock = "NONE" /\ hiddenSessions > 0
    /\ hiddenLock' = "close"
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid, deployLock>>

HiddenCloseCommit ==
    /\ hiddenLock = "close"
    /\ hiddenLock' = "NONE" /\ hiddenSessions' = hiddenSessions - 1
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        drainRequested, activeRelease, prevRelease, pointerValid, deployLock>>

DrainCommit ==
    /\ hiddenLock = "NONE" /\ hiddenSessions = 0 /\ ~drainRequested
    /\ drainRequested' = TRUE
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, activeRelease, prevRelease, pointerValid, deployLock>>

ActivateRelease(r) ==
    /\ r \in Releases /\ r /= activeRelease /\ ~deployLock
    /\ deployLock' = TRUE
    /\ prevRelease' = IF pointerValid THEN activeRelease ELSE prevRelease
    /\ activeRelease' = r /\ pointerValid' = TRUE
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested>>

CompleteDeploy ==
    /\ deployLock /\ deployLock' = FALSE
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested,
        activeRelease, prevRelease, pointerValid>>

RollbackRelease ==
    /\ prevRelease \in Releases /\ ~deployLock
    /\ activeRelease' = prevRelease /\ prevRelease' = "NONE" /\ pointerValid' = TRUE
    /\ UNCHANGED <<stopFlag, modeGen, grants, actionPc, actionGen, physicalAfterStop,
        ticketCounter, queues, held, agentWanted, agentTicket,
        ownerEventGen, arbiterPc, arbiterSeenGen, guardOwner, guardExpired, inputAfterOwner,
        hiddenLock, hiddenSessions, drainRequested, deployLock>>

Next ==
    \/ OwnerStop \/ RevokeAll \/ ObserveOwnerInput
    \/ HiddenStartEnter \/ HiddenStartCommit \/ HiddenCloseEnter \/ HiddenCloseCommit \/ DrainCommit
    \/ CompleteDeploy \/ RollbackRelease
    \/ \E r \in Releases : ActivateRelease(r)
    \/ \E a \in Agents :
        \/ GrantDedicated(a) \/ RecheckActionScope(a) \/ EmitPhysicalInput(a) \/ FinishPhysicalAction(a)
        \/ \E req \in (SUBSET Resources \ {{}}) : LeaseRequest(a, req)
        \/ LeaseGrant(a) \/ LeaseCancel(a) \/ LeaseRelease(a)
        \/ ArbiterValidate(a) \/ ArbiterSink(a)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ stopFlag \in BOOLEAN /\ modeGen \in 0..MaxGen /\ hiddenSessions \in 0..4
    /\ pointerValid \in BOOLEAN /\ activeRelease \in (Releases \cup {"INVALID"})
    /\ prevRelease \in (Releases \cup {"NONE"})

LeaseMutualExclusion == \A r \in Resources : held[r] \in Agents \cup {"NONE"}
NoDrainWithActiveHidden == drainRequested => hiddenSessions = 0
PointerIntegrity == pointerValid /\ activeRelease \in Releases
NoPhysicalAfterStop == ~physicalAfterStop
NoInputAfterOwner == ~inputAfterOwner
=============================================================================
