---- MODULE OwnershipFences ----
\* One successful directory read, bounded owner/cache transitions while it waits.
\* Cache maintenance is not an ownership transition. Database availability assumed.
EXTENDS Naturals
VARIABLES epoch, owner, cache, pending, readEpoch, readOwner, readCache, finished, allowed
vars == <<epoch,owner,cache,pending,readEpoch,readOwner,readCache,finished,allowed>>
Init == /\ epoch = 0 /\ owner = 0 /\ cache = 0 /\ pending = FALSE
        /\ readEpoch = 0 /\ readOwner = 0 /\ readCache = 0
        /\ finished = FALSE /\ allowed = FALSE
Begin == /\ ~pending /\ pending' = TRUE /\ finished' = FALSE /\ allowed' = FALSE
         /\ readEpoch' = epoch /\ readOwner' = owner /\ readCache' = cache
         /\ UNCHANGED <<epoch,owner,cache>>
ChangeOwner == /\ pending /\ epoch < 2 /\ epoch' = epoch + 1
               /\ owner' = IF owner = 0 THEN 1 ELSE 0
               /\ UNCHANGED <<cache,pending,readEpoch,readOwner,readCache,finished,allowed>>
EvictCache == /\ pending /\ cache < 2 /\ cache' = cache + 1
              /\ UNCHANGED <<epoch,owner,pending,readEpoch,readOwner,readCache,finished,allowed>>
Complete == /\ pending /\ pending' = FALSE /\ finished' = TRUE
            /\ allowed' = (readEpoch = epoch)
            /\ UNCHANGED <<epoch,owner,cache,readEpoch,readOwner,readCache>>
Next == Begin \/ ChangeOwner \/ EvictCache \/ Complete
TypeOK == /\ epoch \in 0..2 /\ owner \in 0..1 /\ cache \in 0..2
          /\ readEpoch \in 0..2 /\ readOwner \in 0..1 /\ readCache \in 0..2
          /\ pending \in BOOLEAN /\ finished \in BOOLEAN /\ allowed \in BOOLEAN
NoStaleOwnershipRead == finished /\ readEpoch # epoch => ~allowed
CacheMaintenanceCannotDeny == finished /\ readEpoch = epoch => allowed
====
