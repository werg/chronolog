---- MODULE CrossDomainOutbox ----
\* Models asynchronous cross-domain / cross-log outbox emission (`out/<receiver>/<id>`),
\* signed-root delivery via both open `shown` and zero-knowledge `shown` sharing one `once`
\* nullifier mark, `takesOutboxFrom` authorization, and verified GC cleanup via `ackOutbox`.
EXTENDS Naturals

VARIABLES emitted, inOutbox, senderSigned, allowed, onceMarked, deliveries, receiverSigned, acked

vars == <<emitted, inOutbox, senderSigned, allowed, onceMarked, deliveries, receiverSigned, acked>>

Init ==
  /\ emitted = FALSE
  /\ inOutbox = FALSE
  /\ senderSigned = FALSE
  /\ allowed \in BOOLEAN
  /\ onceMarked = FALSE
  /\ deliveries = 0
  /\ receiverSigned = FALSE
  /\ acked = FALSE

\* Sender reducer emits an outbox row into `out/<receiver>/<id>`.
Emit ==
  /\ ~emitted
  /\ emitted' = TRUE
  /\ inOutbox' = TRUE
  /\ UNCHANGED <<senderSigned, allowed, onceMarked, deliveries, receiverSigned, acked>>

\* Sender domain reaches finality and its signers sign the state root covering `out`.
SignSenderRoot ==
  /\ emitted
  /\ ~senderSigned
  /\ senderSigned' = TRUE
  /\ UNCHANGED <<emitted, inOutbox, allowed, onceMarked, deliveries, receiverSigned, acked>>

\* Open `shown` delivery (`applyOutbox`): requires signed sender root, `takesOutboxFrom`, and unused `once` mark.
DeliverOpen ==
  /\ senderSigned
  /\ allowed
  /\ ~onceMarked
  /\ onceMarked' = TRUE
  /\ deliveries' = deliveries + 1
  /\ UNCHANGED <<emitted, inOutbox, senderSigned, allowed, receiverSigned, acked>>

\* Zero-knowledge `shown` delivery (`proof: ['zk', ...]`): shares the exact same `once` nullifier mark.
DeliverZk ==
  /\ senderSigned
  /\ allowed
  /\ ~onceMarked
  /\ onceMarked' = TRUE
  /\ deliveries' = deliveries + 1
  /\ UNCHANGED <<emitted, inOutbox, senderSigned, allowed, receiverSigned, acked>>

\* Receiver domain reaches finality and its signers sign the state root covering `once`.
SignReceiverRoot ==
  /\ onceMarked
  /\ ~receiverSigned
  /\ receiverSigned' = TRUE
  /\ UNCHANGED <<emitted, inOutbox, senderSigned, allowed, onceMarked, deliveries, acked>>

\* Verified GC ack (`ackOutbox`): prunes the outbox row only after receiver's signed root commits `once`.
AckOutbox ==
  /\ inOutbox
  /\ onceMarked
  /\ receiverSigned
  /\ ~acked
  /\ acked' = TRUE
  /\ inOutbox' = FALSE
  /\ UNCHANGED <<emitted, senderSigned, allowed, onceMarked, deliveries, receiverSigned>>

Stutter == UNCHANGED vars

Next ==
  \/ Emit
  \/ SignSenderRoot
  \/ DeliverOpen
  \/ DeliverZk
  \/ SignReceiverRoot
  \/ AckOutbox
  \/ Stutter

TypeOK ==
  /\ emitted \in BOOLEAN
  /\ inOutbox \in BOOLEAN
  /\ senderSigned \in BOOLEAN
  /\ allowed \in BOOLEAN
  /\ onceMarked \in BOOLEAN
  /\ deliveries \in 0..2
  /\ receiverSigned \in BOOLEAN
  /\ acked \in BOOLEAN

AtMostOnceDelivery == deliveries <= 1
DeliveryRequiresSignedSender == (deliveries > 0) => senderSigned
DeliveryRequiresAuthorization == (deliveries > 0) => allowed
AckRequiresSignedReceiverMark == acked => (onceMarked /\ receiverSigned)
NoActiveOutboxAfterAck == acked => ~inOutbox

====
