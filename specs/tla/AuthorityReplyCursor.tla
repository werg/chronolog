---- MODULE AuthorityReplyCursor ----
\* A reply to an authority write can carry a pull page. An independent pull may
\* move the replica while the reply is in flight. Storage pages count entries
\* here; signed facts' authored order and admission are unchanged.
EXTENDS Naturals
CONSTANT N
VARIABLES head, cursor, held, replyFrom, replyThrough

Init ==
  /\ head = 0 /\ cursor = 0 /\ held = {}
  /\ replyFrom = 0 /\ replyThrough = 0

Append ==
  /\ head < N /\ head' = head + 1
  /\ UNCHANGED <<cursor, held, replyFrom, replyThrough>>

SendReply ==
  /\ replyThrough = 0 /\ cursor < head
  /\ replyFrom' = cursor /\ replyThrough' = head
  /\ UNCHANGED <<head, cursor, held>>

Pull ==
  /\ held' = held \cup ((cursor + 1)..head)
  /\ cursor' = head
  /\ UNCHANGED <<head, replyFrom, replyThrough>>

ReceiveReply ==
  /\ replyThrough # 0
  /\ IF cursor = replyFrom
     THEN /\ cursor' = replyThrough
          /\ held' = held \cup ((replyFrom + 1)..replyThrough)
     ELSE UNCHANGED <<cursor, held>>
  /\ replyFrom' = 0 /\ replyThrough' = 0
  /\ UNCHANGED head

Next == Append \/ SendReply \/ Pull \/ ReceiveReply
ExactPrefix == held = 1..cursor /\ cursor <= head
====
