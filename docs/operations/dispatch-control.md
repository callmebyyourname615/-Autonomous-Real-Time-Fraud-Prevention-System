# Durable synthetic dispatch control

This extends the existing local mock pause for P07.04.3. It grants no actual launch, stop, signing, data or target-environment authority. Real representatives and acceptance remain pending; enforcement remains OFF and the frontend remains owner-managed.

## Storage and authority

Migration `010_dispatch_control.sql` adds separate NOLOGIN owner/client roles and a private `dispatch_control` schema. No login or active principal is created by the migration. An administrator must explicitly bind each dedicated login to a synthetic actor, member array, PAUSE/RESUME/READ permissions and finite expiry. Separate stop and resume identities are supported. The database checks `session_user`, isolation level, elevated privileges, additional role memberships, enabled state and expiry. A principal row is locked for the transaction and expiry is checked again after scope contention.

Clients can execute the scoped functions but cannot read or mutate the underlying state, evidence or principal tables and cannot modify financial records. The runtime writer can only execute the dispatch guard. Functions use fixed search paths and revoke public execution; control state and evidence are updated together. The SQL boundary authenticates the database login; it trusts the backend to verify the independently configured RSA request signature before submitting evidence. Direct SQL shape validation is not signature verification.

State is keyed by synthetic member and `SIM-TRANSFER`, with paused/revision/changed-at fields. An untouched scope has revision zero and preserves the previous running mock behavior. Every accepted command requires the expected revision, an opaque synthetic reason and an actor-scoped operation ID. Same-operation retries preserve the original receipt; changed arguments conflict. Fresh signed retry timestamps do not create another operation. Original request bytes and signature remain private evidence. Receipt metadata includes the original payload digest.

The returned `receipt` describes that historical operation. `control` describes the current state in the same locked transaction. Retrying an old PAUSE after a later RESUME never rolls state backward and must not be read as proof the scope is currently paused.

Commands take an exclusive member/service advisory transaction lock; runtime claims take the shared form until their financial claim commits. An acknowledged PAUSE excludes subsequent claims. Previously committed claims may drain; pausing does not roll back a send, establish failure, resolve UNKNOWN or authorize resending. Hash collisions between lock labels can cause conservative contention and do not merge scope identity or command records.

## Runtime claim barrier

The core gateway requires migration 010 at startup and enables `Store.DurableDispatch` for every runtime claim, including with older OFF configurations. It never migrates a database automatically. Older isolated fixture callers keep their existing behavior unless they explicitly enable this guard.

A claimant first locks the financial row. Non-READY work returns without seeking another dispatch permit. For READY work it acquires the database shared scope lock, reads current pause state, then rechecks the retained policy expiry before conditionally changing READY to SENDING. The shared lock lasts through commit. A guard error cannot claim or forward the request. A paused request stays READY and returns the existing signed 202 response; assessment/intake can continue. Existing claims may start or complete their connector work after pause acknowledgement: acknowledgement establishes the claim barrier, not cancellation of already committed work.

The pause persists across process and database restarts and does not expire when an operator's credentials expire. Resuming requires a separately authorized, unexpired principal. It changes only control state; it neither dispatches a payment nor replaces OFF/SHADOW/ENFORCE policy checks. SENDING/UNKNOWN remain unresolved until authoritative reconciliation, and existing financial decisions remain immutable.

## Signed backend commands

The [dispatch-control API](../api/dispatch-control.md) documents optional actor configuration, exact-byte RSA-PSS authentication, independently scoped database logins, request/response examples, retry/revision semantics and error codes. Commands use reserved bounded admission independently of busy payment handlers. Scope/action/expiry/revocation and role checks remain in SQL; application keys alone do not supply authority. Successful metadata receipts are separately signed by the gateway.

## Scoped operational visibility

Migration 011 grants the private control owner only member/service/state/observation/request-ID columns for its aggregate query; runtime clients still cannot query financial tables. The signed status API requires independent READ permission, returns at most fifty immutable receipts per page and accepts a frozen upper revision for consistent audit pagination while new commands arrive. Current control/backlog are separate live observations on each page.

READY, SENDING and UNKNOWN each have an independent 1000-row reporting cap, with explicit truncated states/lower-bound flags and a sampled-row timestamp. Large READY queues do not remove UNKNOWN visibility. A status read cannot establish a completed drain from truncated counts. One read per actor and four global status slots preserve the separate command admission and database capacity. Only the two fixed route labels are added to existing authenticated metrics; request, member, actor and operation values remain absent from log/metric labels.

BH01-BH04 are verified using a fresh owned PostgreSQL 18.7 cluster, independent writer pools and ignored direct traces. Checks include real signatures, all 128 payment slots occupied, cross-member/key/action/expiry/rebinding/role denials, process/database restart, idempotent receipts, UNKNOWN non-resend, 1005 domain-created READY rows with actual UNKNOWN visibility, multi-page frozen history during append, and observed database contention with per-actor read admission. Owned tooling is the sequential BH05 task; see `Plan/BACKEND_HARDENING.md` and the current handoff for its actual status. No actual fleet/fencing, managed custody or production stop acceptance follows from these checks.
