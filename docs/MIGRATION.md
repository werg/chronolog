# Format breaks and production data

Format breaks before general availability (genesis v2, lockbox v4, the authority vocabulary) carry no old data
over. A Tendriller deploy that changes the log format starts on a fresh storage revision, and owners recreate
what they need. Owner decision, 2026-12-14: production then held 7 pages (4 active), 2 accounts and no Homes, so
a one-time carry-over was not worth its cost.

So this revision has no reader for pre-v2 logs and no carry-over code. A deploy that keeps the storage revision
must still open the previous pin's pages: Tendriller's compatibility gate creates a page with the shipping pin and
opens it with the new one. A deploy that starts a new revision records the owner's decision instead.
