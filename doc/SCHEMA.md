# identityd Consumer Schema Conventions

How products represent their data in identityd using only the existing primitives: identity
documents, groups, typed directed edges, credentials and CBOR attributes. identity-oidc,
identity-gateway and every product built on identityd follow these conventions so a record
written by one consumer means the same thing to every other.

identityd stores and answers queries. It does not enforce product authorization: every consumer
reached over mTLS or the Unix socket is a trusted client for product data authorization (separate
operational `backup` and `audit_read` permissions exist on the daemon), and the checks in this
document run in the consumer (until identityd has per-entity ACLs).

## 0. Primitives and limits this document relies on

| Primitive | Store | Key facts used below |
|---|---|---|
| Identity document | `identity_store.zig`, namespace `identities` | Fields `display_name`, `email` (nullable, unique index), `handle` (nullable, unique index), `type` (u8, non-unique index), `status` (u8, non-unique index), `created_at`, `updated_at`, `attributes` (CBOR map text -> bytes) |
| Group document | `group_store.zig`, namespace `groups` | Fields `name` (unique index), `description`, `type` (0 group, 1 role, 2 ou), timestamps, attributes |
| Edge | `edge_store.zig`, namespaces `edges` and `edges_rev` | Key `{from}\x00{edge_type}\x00{to}`, forward and reverse written in one batch. `hasEdge`, prefix scans from a node or to a node, `hasPath` and `reachable` follow **one** edge type, forward only |
| Credential | `credential_store.zig`, namespace `credentials` | Key `{identity_id}\x00{type_byte}`: **at most one credential of each type per identity**. Values are encrypted with the daemon key file (XChaCha20-Poly1305); the TOTP plaintext is a 20-byte secret followed by the last accepted step as a big-endian u64 (28 bytes), sealed into a 73-byte encrypted record. Check records under reserved keys use the same namespace |
| Audit log | `audit_store.zig` (`audit`, `audit_meta`) | CBOR change records and lookup metadata |

Limits that shape the conventions:

- BFS (`hasPath`, `reachable`): depth capped at 16, visited set capped at 256 nodes (the start
  node included). A traversal that would visit more fails with `error.TraversalLimit`, which the
  server answers `invalid_request` with message `TraversalLimit`.
- Ids are at most 200 bytes and edge types at most 64 bytes, in the store and on the wire. Store
  keys are built in `KEY_LEN_MAX`-byte buffers (511 bytes); an edge key between two maximal ids
  with a maximal edge type is 466 bytes.
- Deleting an identity or a group removes its edges with it (`removeAllEdgesIn`), bounded by
  `[database] delete_edges_max` (default 1024). Above the bound the delete answers `has_edges`
  and removes nothing. Deleting an identity also removes its credentials in the same transaction,
  and so does a status change to `deleted`.
- A wire frame is at most 64 KiB and an id list carries a u16 count, so no list reply can hold
  more than a few thousand ids.
- Every wire request is its own LMDB transaction. There is no multi-request transaction and no
  compare-and-swap until F5 (section 9); `update_identity` (not served yet, section 3.3) replaces
  the whole document (last writer wins). `create_identity` already fails on an existing id, so
  create-if-absent is atomic today.
- identityd records create, delete, edge and credential changes in `audit` under
  `0x01 || be64(seq) || be16(part)` as CBOR records; multi-part delete records share one
  sequence. Records hold ids, client context, time, log id and credential kind bitmask or delete
  edges, never display names, emails, handles, attributes, edge data or secrets. `audit_meta`
  holds `0x00state` (`next_seq`, log id, consumed restore id; cleanup never reduces `next_seq`
  or reuses sequences; after `idctl restore` startup consumes a matching sidecar and sets a new
  random log id, appends one `restore` op 11 record with field 26 `[bytes(32) manifest file
  SHA-256, bytes(16) restore id]` and no client/id, and updates `consumed_restore_id` and
  `next_seq` in that same transaction, keeping older records' stored log ids), `0x00prune` (guard clock time, cleanup cursor, exact cumulative removed
  logical sequence and byte counts, last 64 merged non-adjacent removed sequence ranges and
  `ranges_evicted`, reserved HMAC chain anchor), closed-block Bloom filters `0x10 || be64(block)`
  and block time states `0x11 || be64(block)` (`min`/`max` wall time, `last_rebuild` guard time,
  `dirty` flag set after partial cleanup until rebuild; filter and state deleted together with
  the block's last record). The credential
  schema marker is `\x00identityd-schema-v1` = `1` under reserved `credentials` keys. Products
  should not depend on this storage layout as a consumer API.

Conventions that hold everywhere:

- **Edge data is always empty.** `add_edge` is sent with a zero-length `data` field and readers
  ignore any payload they find. Edge attributes and property graphs are a design non-goal
  (section 8); nothing in this document stores meaning on an edge other than its type and
  endpoints.
- Attribute values are UTF-8 text unless a table says otherwise. Integers are ASCII decimal,
  lists are space-separated (newline-separated for URIs), booleans are `0` or `1`.
- Attribute keys owned by one consumer carry that consumer's own prefix (for example `app.`).
  `oidc.` is reserved for identity-oidc. Keys without a prefix are defined in this document and
  shared.
- Timestamps (`created_at`, `updated_at`, `exp` values) are unix seconds from the writer's clock.

## 1. Identity types

The `type` byte of an identity document. Values 0-2 exist today; 3-14 are new and need the enum
extension in section 9 (F1) before any consumer writes them.

| Byte | Name | Meaning | Id prefix | Status |
|---|---|---|---|---|
| 0 | `user` | A person who logs in. Also called person | `user:` | existing |
| 1 | `service_account` | A machine client, one per mTLS client name `identityd:client/<name>`. Also called service | `svc:` | existing |
| 2 | `bot` | An automated actor that holds credentials like a user (for example an XMPP bot account) | `bot:` | existing |
| 3 | `org` | Organization: billing entity, ownership and transfer boundary, tenant | `org:` | new |
| 4 | `site` | A web property (domain or app) owned by one org | `site:` | new |
| 5 | `resource` | Any other owned object; its kind comes from the id prefix (`form:`, `host:`, `target:`, `deploy:`) | per kind | new |
| 6 | `oidc_client` | An OAuth2/OIDC client registration | `client:` | new |
| 7 | `api_key` | One API key; its secret is credential 0x05 | `key:` | new |
| 8 | `login_challenge` | identity-oidc login challenge (ephemeral) | `lc:` | new |
| 9 | `consent_challenge` | identity-oidc consent challenge (ephemeral) | `cc:` | new |
| 10 | `auth_code` | OAuth2 authorization code (ephemeral) | `code:` | new |
| 11 | `refresh_family` | OAuth2 refresh token family: one record per family, rotated in place (ephemeral) | `rt:` | new |
| 12 | `sso_session` | identity-oidc SSO session (ephemeral) | `sess:` | new |
| 13 | `invitation` | Pending org invitation (ephemeral) | `inv:` | new |
| 14 | `access_revocation` | Revocation marker for one access token `jti` (ephemeral) | `atr:` | new |

Why each ephemeral kind has its own type byte: ephemeral ids start with their expiry, so the
type index lists the oldest records of one kind first, which is what the sweep needs (section
5.1).

Status byte, shared meaning:

| Byte | Name | Meaning |
|---|---|---|
| 0 | `active` | Usable |
| 1 | `suspended` | Temporarily denied. For ephemeral records: consumed (see 5.4) |
| 2 | `locked` | Denied by policy (for example too many failed logins); cleared by an admin |
| 3 | `deleted` | Tombstone. Treated as nonexistent by every check; kept for audit and listing |

An org that is not `active` denies everything below it: its sites, resources, API keys and OIDC
clients. Checks read the org status as part of the authorization walk (section 3.4).

Group documents keep their existing types (0 group, 1 role, 2 ou). Only type 0 is used by these
conventions (section 3.5); roles are edge types, not role groups.

## 2. Id conventions

### 2.1 Format

```
id     = prefix ":" body
prefix = registered prefix from the table below
body   = 1*( %x61-7A / DIGIT / "." / "_" / "-" / "/" )   ; lowercase a-z, 0-9, . _ - /
```

- Ids are lowercase ASCII. Domain names are lowercased before use; IDNs use the A-label.
- Total length at most 200 bytes. With edge types capped at 64 bytes, an edge key between two
  maximal ids is 466 bytes, within the 511-byte storage key limit; credential and index keys are
  smaller.
- Ids are immutable and never reassigned. Renames change `display_name`, `handle`, `name` or
  attributes, never the id. Generated ids (the `generated` rows below) are produced by
  identityd: the request's `id` field is empty or the bare prefix and the server assigns the
  body. A caller may not request a generated body (`invalid_request`, `IdNotAssignable`), so a
  generated id can never be taken over after a delete. Caller-chosen ids follow the same rule
  by convention: after a hard delete the id is retired, never reissued.
- The generated body is 26 lowercase base32 characters encoding 128 random bits
  (`a-z`, `2-7`), rendered without padding.
- The prefix registry below is authoritative. A new prefix is added by a PR to this document.

| Prefix | Type | Body | Example |
|---|---|---|---|
| `user:` | user | generated | `user:7bnh5amr6volbnbw5u34yjujwm` |
| `svc:` | service_account | mTLS client name | `svc:mailserver` |
| `bot:` | bot | generated | `bot:lza5ynqe6tfgcixk2u4flvq2du` |
| `org:` | org | generated (slug mutable via F1) | `org:2qtfjbxogoszukz64vyb2mb264` |
| `site:` | site | lowercase FQDN | `site:shop.example.com` |
| `form:` | resource | product form id | `form:contact-1` |
| `host:` | resource | lowercase FQDN | `host:web01.example.net` |
| `target:` | resource | `<host fqdn>/<target name>` (container, jail, VM) | `target:web01.example.net/shop` |
| `deploy:` | resource | site FQDN | `deploy:shop.example.com` |
| `client:` | oidc_client | OAuth2 `client_id`, never reissued | `client:dashboard` |
| `key:` | api_key | key id, 16 base32 chars (generated) | `key:aaaabbbbccccdddd` |
| `lc:` `cc:` `code:` `rt:` `sess:` `inv:` `atr:` | ephemeral types 8-14 | `<exp>.<kid>` (section 5.1, generated) | `code:000000006a2f13c0.aaaabbbbccccdddd` |
| `group:` | group document | generated | `group:ecic7k55xhlltgxvgi3qkimacq` |

### 2.1a Handles

`user` and `bot` identities carry a mutable `handle` field: the login name a person types.
The grammar is `[a-z0-9][a-z0-9._-]{0,63}` after ASCII case folding (the ASCII part of PRECIS
UsernameCaseMapped); anything else is rejected (`invalid_request`, `InvalidHandle`). The
normalized handle is unique in the `handle` index (`handle\0<normalized>` -> identity id) and
resolved with `lookup_by_handle`; `set_handle` renames it atomically in one write transaction.
A freed handle may be reused immediately: consumers must key on the opaque id, never on the
handle. An `org`'s planned `slug` behaves the same way once F1 lands, and group rename waits
for `update_group` (F3).

Tombstones hold no resolvable identifier:

- A `deleted` identity may not be created with a handle or an email (`invalid_request`,
  `HandleNotAllowed` or `EmailNotAllowed`).
- Becoming `deleted` releases the `handle` and `email` index entries with the status change
  (one transaction).
- `set_handle` on a `deleted` identity fails (`not_found`, `IdentityDeleted`).

Neither index ever points at a deleted record, so `lookup_by_handle` and `lookup_by_email`
never return one; `suspended` and `locked` records keep their identifiers and do resolve.
Tombstones are final: an update that touches a `deleted` record fails (`IdentityDeleted`), so
a deleted id can never return to `active` or re-acquire an email or handle.

### 2.1b Existing data

No deployment predates opaque ids and the `handle` field: all existing data is development
and test data, so the rollout is a **documented reset**, not a migration. The steps are:

1. Stop the daemon.
2. Delete the LMDB environment (`[database] path`, i.e. `data.mdb` and `lock.mdb`).
3. Start the daemon; it opens a fresh environment.
4. Re-seed any records the deployment needs.

If an operator ever reports real data that predates opaque ids, the reset is replaced by a
one-shot re-keying tool that assigns generated ids and rewrites edges in one pass. Data that
skipped the reset stays safe anyway. An `email` index row whose record is deleted or missing
resolves to nothing, so `lookup_by_email` answers `not_found` and a create may reuse the
address (the row is overwritten). A delete of such a record removes a unique index row only
while the row still names that record, so it cannot strip the row a live owner took over.

### 2.2 Uniqueness

- The id is the primary key of its namespace, so two identities can never share an id.
- Group ids live in the `groups` namespace, not `identities`. Edges reference both kinds by bare
  string, so identities and groups share one id space: identityd refuses to create either with an
  id the other uses (`already_exists`, message `IdInUse`). A group's `name` field is its lookup
  key and satisfies the unique `name` index (`name\0`); the generated id does not carry it.
- The unique `email` index is reserved for **person login email** on `user` identities. All other
  types set `email = null` and keep contact addresses in attributes (`contact_email`,
  `billing_email`), because the same address legitimately appears on several orgs and invitations.
- Emails are stored lowercased; consumers lowercase before `lookup_by_email`.

### 2.3 Common lookups by id

- A chat server's SASL authcid `alice` resolves through `lookup_by_handle` to the user's opaque
  `user:` id (one login namespace across every consumer of the deployment). Consumers never
  construct `user:` ids from handles.
- Email login (product login pages): `lookup_by_email` returns the `user:` id.
- Both lookups return `suspended` and `locked` identities but never a `deleted` one (section
  2.1a), so consumers check `status` on the resolved record before trusting it.
- mTLS: the verified URI SAN `identityd:client/<name>` maps to `svc:<name>`.
- API key: the key id is embedded in the token (section 4), giving `key:<kid>` directly.

## 3. Role model without edge attributes

### 3.1 Edge types

| Edge type | From | To | Meaning | Cardinality |
|---|---|---|---|---|
| `owner_of` | user, service_account | org | Org role owner | At most one role edge per (member, org) |
| `admin_of` | user, service_account | org | Org role admin | same |
| `member_of` | user, service_account | org | Org role member | same |
| `viewer_of` | user, service_account | org | Org role viewer | same |
| `part_of` | site, resource | org, site, resource | Containment: child to its owner | **Exactly one** outgoing `part_of` per child |
| `deployed_to` | `deploy:` resource | `target:` resource | Where a site is deployed | Exactly one |
| `key_of` | api_key | org | The org that owns an API key | Exactly one |
| `client_of` | oidc_client | org | The org that registered an OIDC client | Exactly one |
| `invited_to` | invitation | org | Pending invitation into an org | Exactly one |
| `session_of` | sso_session | user, service_account | The subject an SSO session belongs to | Exactly one |
| `in_group` | user, service_account, bot, group | group | Group membership, nestable | Many |

Edge type strings are lowercase ASCII, at most 32 bytes.

The role is the edge type. Granting, changing or revoking a role is adding or removing an edge;
no edge carries a role name, timestamp or grantor (who granted what and when is in the audit
namespace, section 8).

### 3.2 Role precedence

`owner > admin > member > viewer`. Capabilities per role are product policy; the minimum shared
meaning is:

| Role | Shared meaning |
|---|---|
| owner | Everything, including deleting the org, transfers out of the org, managing owners |
| admin | Manage members (except owners), sites, resources, API keys, OIDC clients |
| member | Use and edit the org's resources |
| viewer | Read only |

An org always keeps at least one owner: before removing an `owner_of` edge the consumer scans
`list_edges_to(org, "owner_of")` (section 3.3) and refuses if it would remove the last one.

### 3.3 Membership queries

`role(m, org)`: point lookups in precedence order, first hit wins (at most 4 reads):

```
for t in ["owner_of", "admin_of", "member_of", "viewer_of"]:
    if hasEdge(m, t, org): return t
return none
```

`atLeast(m, org, R)`: the same loop, stopping after role `R`. For example `atLeast(m, org, admin)`
is `hasEdge(m, "owner_of", org) or hasEdge(m, "admin_of", org)`.

Changing a role is two requests (add the new edge, then remove the old one). If the second
request fails, the member briefly holds two role edges; `role()` returns the higher one and the
next role write repairs it by removing every role edge other than the intended one.

Listings use the wire tags `list_edges_from` (0x24) and `list_edges_to` (0x25). They need engine
feature F3 (section 9) and are not served yet: like `list_identities` and `update_identity`, both
tags answer `invalid_request` (`UnknownTag`) today.

| Question | Query |
|---|---|
| Orgs of a person (org switcher) | `list_edges_from(user, t)` for each of the 4 role types |
| Members of an org | `list_edges_to(org, t)` for each of the 4 role types |
| Sites of an org | `list_edges_to(org, "part_of")`, keep ids with prefix `site:` |
| Forms of a site | `list_edges_to(site, "part_of")`, keep ids with prefix `form:` |
| API keys of an org | `list_edges_to(org, "key_of")` |
| OIDC clients of an org | `list_edges_to(org, "client_of")` |
| Pending invitations of an org | `list_edges_to(org, "invited_to")` |

### 3.4 Resource authorization (the containment walk)

`part_of` always points from child to parent and every child has exactly one parent, so walking
up is a chain, never a fan-out:

```
owningOrg(r):                       # r is a site or resource id
    n = r
    repeat at most 4 times:
        if n starts with "org:": return n
        parents = list_edges_from(n, "part_of")
        if len(parents) != 1: deny  # 0 = orphan, 2 = transfer in progress; fail closed
        n = parents[0]
    deny                            # chain longer than 4: invalid data
```

The deepest chains defined today have depth 2 (`form -> site -> org`, `deploy -> site -> org`,
`target -> host -> org`), so 4 leaves room for one more level. The same answer in one round trip:
`reachable(r, "part_of", 4)` returns at most 4 nodes (one per hop, because out-degree is 1), and
the single `org:` id among them is the owner. `hasPath(r, org, "part_of", 4)` answers "is r inside
org" directly.

Then: `org` must be `active`, and the caller must satisfy `atLeast(caller, org, R)` (person or
service) or own an API key whose `key_of` target equals `org` (section 4).

**BFS rule:** consumers only run `hasPath` / `reachable` in a direction where every node has
out-degree 1 (`part_of` upward) or where the reachable set is known to stay under 256 nodes
(`in_group`, section 3.5). Never traverse downward (org to everything it contains) with BFS;
use the reverse-edge listings one level at a time.

### 3.5 Groups

Groups are for deployment-wide sets that are not orgs, for example an `admins` or `chat-users`
group. Their ids are generated; the unique `name` is the lookup key (`lookup_by_name`).
Membership is `in_group` from a user, service or bot to the group; groups nest
by an `in_group` edge from group to group.

- Check: resolve the group name to its id, then `hasPath(user, group_id, "in_group", 8)`.
- A principal's transitive group set must stay under 256 groups (BFS visited cap).
- Org teams (sub-groups of an org that inherit a role) are not modeled: `hasPath` follows a single
  edge type, so "in team T, and T holds admin_of O" cannot be answered by one traversal. Roles are
  granted per person.

## 4. API keys (credential type 0x05)

### 4.1 Credential types

| Byte | Name | Plaintext value stored sealed in `credentials` |
|---|---|---|
| 0x01 | SCRAM-SHA-256 (`password`) | 100-byte SCRAM credential (salt, stored key, server key, iterations) |
| 0x02 | TOTP | 28 bytes: 20-byte secret, then the last accepted step as a big-endian u64 |
| 0x03 | WebAuthn | credential id + public key, each 2-byte length prefixed |
| 0x04 | Argon2id | PHC string |
| 0x05 | API key / machine secret | version byte (value 1) followed by `SHA-256(token)`, 33 bytes |

Each value is stored as an encrypted record: version 1, 4-byte key id, 24-byte random nonce,
ciphertext of the plaintext bytes and 16-byte tag. The plaintext size equals the ciphertext
size; the 28-byte TOTP form is the only accepted TOTP value.

Type 0x05 holds the hash of a generated high-entropy secret: API keys (this section) and
confidential OIDC client secrets (section 5.2). A single SHA-256 is correct here because the
secret has at least 256 bits of entropy; Argon2id (0x04) is for human passwords only. The
plaintext secret is never stored, logged or returned after creation.

### 4.2 One identity per key

The credential key is `{identity_id}\x00{type_byte}`, so an identity holds at most one 0x05
credential. An org has many keys, therefore **each API key is its own identity** of type
`api_key` (7):

| Field | Value |
|---|---|
| id | `key:<kid>`, `kid` = 16 lowercase base32 chars (80 random bits) |
| display_name | Label chosen by the user, for example `WordPress plugin` |
| email | null |
| status | `active`; `deleted` once revoked |
| attributes | `created_by` (user or svc id), `scopes` (space-separated product scopes, for example `app.forms.submit`), `last_used_day` (days since 1970-01-01, ASCII decimal) |
| edge | `key:<kid>` `key_of` `org:<id>` |
| credential | 0x05 on `key:<kid>` |

### 4.3 Token format

Shown to the user exactly once, at creation:

```
<scheme>_<kid>_<secret>
scheme = product tag chosen by the deployment, [a-z0-9]{2,16}, for example acme
kid    = 16 chars, lowercase base32 (RFC 4648 alphabet, no padding)
secret = 52 chars, lowercase base32 (260 random bits)
```

Example shape: `acme_aaaabbbbccccdddd_<52 chars>` (74 characters). The scheme makes leaked keys
recognizable to secret scanners; base32 keeps `_` an unambiguous separator. The hash input is the
whole token string, which binds scheme and kid to the secret.

### 4.4 Verification (lookup by prefix)

1. Split on the first two `_`; reject unknown scheme or malformed kid/secret.
2. `get_identity("key:<kid>")`: must exist, type `api_key`, status `active`.
3. Compare `SHA-256(token)` with the stored 0x05 value in constant time.
4. `list_edges_from(key, "key_of")` must return exactly one org, and that org must be `active`.
5. Authorize the request: `owningOrg(resource) == org` (section 3.4) and the product scope is in
   `scopes`.

The kid is the prefix lookup: it is the identity id, so no extra index is needed. Steps 2-3 belong
on the server side, inside the credential protocol operations, so the hash never crosses the wire.
The wire protocol serves credential operations 0x40 to 0x45, but none verifies credential type
0x05: API key verification waits for F2.

### 4.5 Revocation

Remove the 0x05 credential (authoritative: verification fails at step 3 immediately), then set
`status = deleted`. The document and `key_of` edge stay so the org's key list shows revoked keys
and the audit trail can name them. Purging is an explicit admin action that removes the edge and
the document.

### 4.6 Last-used tracking

Day granularity. After a successful verification, the verifier rewrites the document only when
`last_used_day` differs from today. That is at most one write per key per day instead of one per
request, which keeps API traffic off the single LMDB writer. Exact per-request use is in product
logs, not in identityd.

## 5. OIDC records

### 5.1 Ephemeral records: layout and expiry

Challenges, codes, refresh families, SSO sessions, invitations and access token revocation
markers are identity documents of types 8-14 with this id body:

```
<exp>.<kid>
exp = absolute expiry, unix seconds, 16 lowercase hex digits, zero padded; fixed for the
      record's lifetime
kid = 16 chars lowercase base32 (80 random bits); for a refresh family this is the family id,
      for a revocation marker the access token's jti
```

The opaque token handed out (code, refresh token, session cookie, invitation link) is
`<exp>.<kid>.<secret>` with a 52-char base32 secret. identity-oidc may prepend a scheme prefix
such as `oidcrt_` for leak detection, which is not part of the record id. The record stores
`secret_sha256` (32 raw bytes) as an attribute; the reader recomputes and compares in constant
time. A copy of the database (backup) therefore holds no usable token. A refresh family keeps
its `exp` and `kid` across rotations; only the secret changes.

Records that matter after use (redeemed codes, revoked or rotated families, revocation markers)
are not deleted when used. They change status and stay until `exp`, so reuse stays detectable
exactly as long as it matters; the sweep removes them afterwards.

Because `exp` is fixed-width hex at the start of the body, ids of one kind sort by expiry, and
`listByType(K)` returns the oldest records of kind K first.

- **Lazy expiry on read:** a reader rejects any record whose `exp <= now` and deletes it.
- **Sweep on write:** before creating a record of kind K, the writer lists the first 16 ids of
  type K (needs F3), deletes every one whose `exp <= now` (then its outgoing edge where the kind
  has one: `invited_to`, `session_of`), and stops at the first unexpired id. Each write therefore
  removes up to 16 expired records of its own kind, and the backlog shrinks whenever traffic
  exists. No timers.
- **Edge order:** an ephemeral record's edge is added before the record is created and removed
  after the record is deleted, so an edge may briefly outlive its record but a live record never
  lacks its edge. A reader that follows an edge to a missing or expired record skips it and
  removes the edge.
- Extending an expiry (sliding SSO session) changes the id: write the new record (and its edge),
  delete the old one (then its edge), return the new token.

Attributes on ephemeral records are opaque to identityd; their exact contents are specified by
the identity-oidc design. The storage rules above are fixed by this document.

### 5.2 OIDC clients

Long-lived identity of type `oidc_client` (6):

| Field | Value |
|---|---|
| id | `client:<client_id>` |
| display_name | Client name shown on consent |
| status | `active`, `suspended`, `deleted` |
| attributes | `oidc.confidential` (`0`/`1`), `oidc.token_auth` (`client_secret_basic`, `tls_client_auth`, `none`), `oidc.tls_client_uri` (expected URI SAN for RFC 8705), `oidc.redirect_uris` (newline-separated, exact match), `oidc.post_logout_uris`, `oidc.backchannel_logout_uri`, `oidc.grant_types` (space-separated), `oidc.scopes` (allowed scopes), `oidc.login_url` (per-client login page), `oidc.consent_url` |
| edge | `client:<client_id>` `client_of` `org:<id>` |
| credential | 0x05 holding `SHA-256(client_secret)` when `oidc.token_auth = client_secret_basic` |

One 0x05 per identity means secret rotation replaces the secret at once, with no overlap window
(open question 1). Clients imported from another provider keep their `client_id` unchanged.

### 5.3 Per-kind records

| Kind | Type | Typical lifetime | Required attributes (shared) |
|---|---|---|---|
| Login challenge `lc:` | 8 | minutes | `client` (client id), `secret_sha256`; set `subject` when accepted |
| Consent challenge `cc:` | 9 | minutes | `client`, `subject`, `secret_sha256` |
| Authorization code `code:` | 10 | 60 s | `client`, `subject`, `secret_sha256`, PKCE and redirect data per the identity-oidc design; once redeemed: `family` (the `rt:` id created) and `jti` (the access token issued) |
| Refresh family `rt:` | 11 | `exp` = absolute expiry (offline: 30 d; session-bound: the session's absolute expiry) | `client`, `subject`, `subject_gen`, `secret_sha256` (current), `prev_sha256` (previous), `generation` (rotation counter, ASCII decimal), grant (scope, resource, `auth_time`, `acr`, `amr` per the identity-oidc design), `sid` (session-bound) or `offline` = `1`, `idle_exp` (unix seconds) |
| SSO session `sess:` | 12 | hours to days | `subject`, `subject_gen`, `secret_sha256`, `clients` (space-separated client ids that received tokens in this session); edge `session_of` to `subject` |
| Invitation `inv:` | 13 | days | see section 7, invitations |
| Access token revocation `atr:` | 14 | `exp` = the access token's `exp` | `client` |

`subject` is a `user:` or `svc:` id. `subject_gen` is the subject's `oidc.gen` at creation
(section 5.4).

Status of an ephemeral record: `active` while usable; `suspended` once used or revoked (a
redeemed code, a consumed challenge, a revoked refresh family, with the reason in a `revoked`
attribute: `reuse`, `logout`, `admin`). An `atr:` marker exists only to say "revoked", so its
presence is the signal.

A session-bound refresh family names its `sid`; every refresh checks that session is still
`active`, so ending a session disables its families without a families-by-session lookup.

**Sessions by subject.** "Sign out everywhere" must send back-channel logout to every client the
subject is signed into, so identity-oidc has to enumerate a subject's sessions. Each `sess:` record
has one `session_of` edge to its subject, and `list_edges_to(subject, "session_of")` returns the
live sessions; each session's `clients` names the relying parties to notify. An edge was chosen
over a session list on the `user:` document because:

- the edge is its own key, written and removed in its own request. A list on the user document
  is a read-modify-write of a shared document on every login and logout: it races with
  `oidc.gen` bumps and profile updates and would need F5 retries on the hottest record;
- the edge is removed with the record by the existing sweep (section 5.1), while a document list
  would keep expired entries until something rewrote the user;
- a document list is bounded by `MAX_ATTRIBUTES_LEN` (16 KiB) and the whole document is rewritten
  for every change.

The cost is one extra write per session created, extended or ended. identity-oidc caps concurrent
sessions per subject (ending the oldest when the cap is reached), so the listing stays small and
fits a single bounded `list_edges_to` reply.

Codes, refresh families, challenges and revocation markers carry no subject edge: they are bound
to a session or client and never need enumeration by subject, so an edge would only double their
writes and sweeps.

### 5.4 Consumption and revocation

Single-use and rotation must stay correct with several stateless identity-oidc instances
redeeming concurrently. Every consuming step is one conditional write (F5) whose result decides
the winner; a read before it only validates.

- **Authorization code redemption:** `update_identity_if(code, status = active)` to
  `status = suspended` (redeemed), writing `family` and `jti` on the code. The request that gets
  `ok` creates the refresh family and issues the tokens; a lost race is `invalid_grant`. The
  redeemed code stays until its `exp` and the sweep removes it. A presented code that is already
  `suspended` is reuse (RFC 6749 section 4.1.2): `invalid_grant`, the family named in `family` is
  revoked (`update_identity_if` to `suspended`, `revoked = reuse`) and an `atr:` marker is created
  for `jti`.
- **Refresh rotation (one record per family):** look up `rt:<exp>.<family_id>` from the token,
  check `status`, `client`, `idle_exp`, the bound session (if `sid`) and `subject_gen`, then
  compare `SHA-256(token)` in constant time:
  - equal to `secret_sha256`: `update_identity_if(rt, expected updated_at)` sets
    `prev_sha256` = old `secret_sha256`, `secret_sha256` = hash of the new token,
    `generation + 1`, and a new `idle_exp`. The winner returns the new token; a lost race is
    treated as reuse.
  - equal to `prev_sha256`, or any other value: reuse (RFC 9700 section 4.14.2). The family is set
    to `suspended` with `revoked = reuse` and the request fails `invalid_grant`. The family keeps
    its record until `exp`, so later replays of any of its tokens are also refused.
- **Access token revocation:** `/revoke` of an access token, and code reuse, create
  `atr:<exp>.<jti>` (`create_identity`, which already fails on an existing id). Introspection and
  userinfo treat an existing marker as inactive.
- **Login and consent challenges:** accept is `update_identity_if(lc, expected updated_at)` that
  sets `subject`; consume is `delete_identity_if(challenge, status = active)`. A lost race is an
  invalid challenge.
- **Session updates and end:** adding a client to `clients` is `update_identity_if(sess, expected
  updated_at)`, retried after a re-read on conflict. Ending a session is
  `delete_identity_if(sess, status = active)`, which removes its `session_of` edge with it.
- **Subject-wide revocation** ("log out everywhere", password reset, account lock): the `user:`
  document carries `oidc.gen` (ASCII decimal, absent = 0). Refresh families and sessions copy it
  into `subject_gen` when created; a reader rejects a record whose `subject_gen` is lower than the
  subject's current `oidc.gen`. Revocation is one `update_identity_if(user, expected updated_at)`
  that bumps `oidc.gen`; then identity-oidc lists `session_of` edges to the subject, sends
  back-channel logout to each session's `clients`, and deletes the sessions. Refresh families
  made stale by the bump are refused on use and swept at their `exp`.

## 6. Worked example: multi-tenant SaaS

A hosted product serves several customer organizations. Each tenant owns sites, each site holds
forms, and the operator deploys every site onto its own infrastructure. Every record below uses
only the conventions above.

### 6.1 Records

The generated ids below are real generator output.

```
org:yoc733p7sixflkkmb7fuincu4e    type org              (tenant acme)
org:nfqnl6mwkkfa6iohfuqpv77a3a    type org              (tenant globex)
org:2qtfjbxogoszukz64vyb2mb264    type org              (operator: runs the infrastructure)

user:5rilwgixfxpuveebjec65pzl2e   type user             owner_of  -> org:yoc733p7sixflkkmb7fuincu4e (alice)
user:7tv7fl3zrgwu6lwjoe2f32dffy   type user             admin_of  -> org:yoc733p7sixflkkmb7fuincu4e (bob)
                                                    viewer_of -> org:nfqnl6mwkkfa6iohfuqpv77a3a
svc:mailserver                    type service_account  member_of -> org:2qtfjbxogoszukz64vyb2mb264

site:shop.example.com             type site             part_of -> org:yoc733p7sixflkkmb7fuincu4e
form:contact-1                    type resource         part_of -> site:shop.example.com
deploy:shop.example.com           type resource         part_of -> site:shop.example.com
                                                    deployed_to -> target:web01.example.net/shop
target:web01.example.net/shop     type resource         part_of -> host:web01.example.net
host:web01.example.net            type resource         part_of -> org:2qtfjbxogoszukz64vyb2mb264

key:aaaabbbbccccdddd              type api_key          key_of -> org:yoc733p7sixflkkmb7fuincu4e
client:dashboard                  type oidc_client      client_of -> org:2qtfjbxogoszukz64vyb2mb264
```

| Id | Attributes (consumer prefix `app.`) |
|---|---|
| `deploy:shop.example.com` | `app.path` (deploy root on the target), `app.repo`, `app.branch` |
| `target:web01.example.net/shop` | `app.target_name` (`shop`), `app.address` |
| `host:web01.example.net` | `app.ssh_host`, `app.ssh_user`, `app.region` |
| `key:aaaabbbbccccdddd` | `created_by` = `user:5rilwgixfxpuveebjec65pzl2e`, `scopes` = `app.forms.submit app.deploy` |

`target:` is a resource kind for a deploy target (container, jail, VM or similar) with body
`<host fqdn>/<target name>`. Hosts belong to the operator org, not the tenant: the tenant owns the
site, the operator owns the infrastructure, and the `deploy:` record is the only link between
them.

### 6.2 Request authorization

A form submission authenticated with `acme_aaaabbbbccccdddd_<secret>` (API key scheme `acme`,
chosen by the deployment):

1. Verify the key (section 4.4): `key:aaaabbbbccccdddd` is `active`, the 0x05 hash matches, and
   `key_of` gives the acme org, which is `active`.
2. `owningOrg("form:contact-1")` walks `form:contact-1 -> site:shop.example.com -> <acme org id>`
   (section 3.4) and equals the key's org.
3. `scopes` contains `app.forms.submit`: allowed.

The same request by user bob through the dashboard: `owningOrg` gives the acme org, and
`atLeast` on bob's id holds through `admin_of`. On a resource of the globex org, bob
can only read (`viewer_of`).

### 6.3 Deploy resolution: `deploy {site, tag}`

The caller is an OIDC access token (subject `user:` or `svc:`) or an API key (giving an org).

1. `s = "site:" + lower(site)`; `get_identity(s)`: exists, type `site`, status `active`.
2. `org = owningOrg(s)`; `org` is `active`.
3. Authorize: `atLeast(subject, org, member)`, or the API key's `key_of` org equals `org` and its
   `scopes` contain `app.deploy`.
4. `d = "deploy:" + lower(site)`; `get_identity(d)`: read `app.path` and the others.
5. `list_edges_from(d, "deployed_to")`: exactly one `target:` id; `get_identity(target)`.
6. `list_edges_from(target, "part_of")`: exactly one `host:` id; `get_identity(host)`.
7. Deploy `tag` to host, target and path.

Seven reads, no traversal wider than one node. Moving a site to another target is one
`deployed_to` edge change.

### 6.4 Lifecycle operations

- **Transfer a site to another tenant:** `add_edge(site, "part_of", <globex org id>)`, then
  `remove_edge(site, "part_of", <acme org id>)`. Its forms and its `deploy:` record move with it
  because they point at the site. While both edges exist `owningOrg` sees two parents and denies
  (fail closed); a failed second step is retried, never left. Moving one form is the same two
  steps on the form, with the new parent being a site of the destination org. Policy
  precondition: the caller is `owner` of the source org and at least `admin` of the destination.
  API keys need no change: they are checked against the current owning org, so the acme org's
  keys stop working on the moved site at once.
- **Invite a member:** an `invitation` record (section 7, invitations) with `invited_to ->
  <acme org id>`.
- **Remove a member:** remove the member's role edge. Keys the member created stay valid: they act
  for the org, not for the member.

## 7. Generic capabilities

How the conventions provide the capabilities a multi-tenant consumer typically needs.

**Users in many organizations, one role per organization.** One `user:` identity; one role edge
(`owner_of` / `admin_of` / `member_of` / `viewer_of`) to each org. Organization switcher: the
section 3.3 listing. Role check: `role(user, org)`.

**Organization-scoped API keys.** One `api_key` identity per key with `key_of -> org:<id>` and
credential 0x05 (section 4). The key acts for the org, not for a user; `created_by` records who
minted it.

**Resources grouped under sites, sites under organizations.** `site:<fqdn>` `part_of`
`org:<id>`; product resources (`form:<id>` and similar) `part_of` their site. Product content
and settings stay in the product's own database; identityd holds each resource's existence and
owner so the authorization walk is one convention for every consumer.

**Role-based access control.** The four role edge types and the precedence of section 3.2. Each
product maps its own capabilities onto `atLeast()`.

**Transfer between organizations.** One `part_of` change on the moved site or resource
(section 6.4).

**Invitations by email.** An `invitation` identity (type 13):

| Field | Value |
|---|---|
| id | `inv:<exp>.<kid>` (section 5.1) |
| attributes | `contact_email` (lowercased invitee address), `role` (`admin`, `member` or `viewer`), `invited_by` (user id), `secret_sha256` |
| edge | `inv:...` `invited_to` `org:<id>` |

The email link carries `<exp>.<kid>.<secret>`. Accepting:

1. Verify the token (lazy expiry, constant time hash).
2. The invitee logs in or registers (`lookup_by_email`).
3. `delete_identity_if(inv, status = active)` (F5). Only the request that gets `ok` continues,
   so an invitation is used at most once.
4. `add_edge(user, <role>_of, org)` and `remove_edge(inv, "invited_to", org)`.

If the role edge write fails after the delete, the invitee has no membership (fail closed) and
an admin re-invites. Ownership is never granted by invitation; it is a role change by an
existing owner.

**Organization-level audit trail.** Not stored in documents (section 8). Membership, credential
and key writes belong in identityd's audit namespace with the ids they touched, which include the
org id. Product activity (edits, submissions, settings) is logged by each product in its own
database, keyed by the org id.

**Adopting existing flat owner ids.** A product that already stores an owner string per record
adopts orgs by mapping each distinct string to a generated `org:` id. The original string lives
on the org's attributes or `slug` (F1) as the human-facing name.

## 8. What is NOT modeled

| Not modeled | Why, and where it lives |
|---|---|
| Audit trail | identityd keeps append-only audit records in the dedicated `audit` namespace; retention is implemented and the tamper-evidence chain is designed in `doc/design/audit-log.md` but not yet implemented. Product activity is product-local. Documents are current state; history in documents would grow without bound and race on whole-document updates |
| Edge attributes (granted_at, granted_by, role weight) | Design non-goal. Who/when lives in the audit namespace; the role is the edge type |
| Org teams with inherited roles | Single-edge-type BFS cannot answer it (section 3.5) |
| Product content: form fields, submissions, webhooks, billing, product settings | Owned by each product database, keyed by identityd ids |
| Per-request API key usage | Product logs; identityd keeps day granularity (section 4.6) |
| OIDC signing keys | Held by identity-oidc (key file, later an external secrets store or HSM), never in identityd |
| Sessions or tokens of products other than identity-oidc | Product-local |
| Fine-grained per-resource ACLs (user X may edit form Y only) | Out of scope for v1; the unit of authorization is the org role |

## 9. New engine features required

Required:

- **F1. Identity types 3-14.** Extend `IdentityType` with the values of section 1. Identity and
  group decoding already reject an unknown type byte with `error.InvalidCbor`; the missing piece is
  the wider enum. Without F1 no consumer can write an org.
- **F2. Credential type 0x05.** Add `api_key = 0x05` to `CredentialType` with set / verify (constant
  time) / remove, and include it in `removeAll`. Verification belongs in the credential tag family
  operations so the hash stays inside identityd.
- **F3. Bounded listing on the wire.** The server must dispatch the existing tags
  `update_identity`, `list_identities`, `list_edges_from` and `list_edges_to`
  (defined in `protocol.zig`, not dispatched by the server). `list_identities` must take a type
  filter and a maximum count, returning the first N ids in key order. The ephemeral sweep
  (section 5.1) and every listing in section 3.3 depend on it; an unbounded list cannot fit the
  64 KiB frame. Exact tag layout belongs to the protocol specification.
- **F5. Conditional update and delete.** `update_identity_if` and `delete_identity_if`: variants of
  `update_identity` and `delete_identity` that carry an expected `updated_at` and/or an expected
  status byte, compare against the stored document and write in **one LMDB write transaction**,
  and fail with a distinct error code (`conflict`) on mismatch. A conditional update must set the
  new `updated_at` strictly greater than the expected one (the writer uses
  `max(now, expected + 1)`), so `updated_at` works as a version even when two writes land in the
  same second. Section 5.4 (single-use codes, refresh rotation, challenges, sessions, `oidc.gen`)
  and section 7 (invitation acceptance) depend on it: with several identity-oidc instances, two
  redemptions can both read a record before either writes. Exact tag layout belongs to the
  protocol specification, as with F3.

Considered and not required (the conventions above tolerate their absence):

- Multi-request atomic batches: role changes, transfers and invitation acceptance are ordered so a
  partial failure fails closed and the next write repairs it.
- Conditional writes outside section 5.4 and invitations: attributes have one writing product
  each, and last writer wins is acceptable for labels and `last_used_day`.
- A dedicated namespace for OIDC state: section 5.1 achieves ordered expiry and lazy sweeps with
  type bytes and id layout only.

## Open questions

1. OIDC client secret rotation: is replacing the secret at once acceptable, or is an overlap window
   needed (which would require a second credential slot or a dedicated client-secret identity)?
2. Division of ownership with the identity-oidc design: the per-kind attributes in 5.3 are the
   minimum shared set and the identity-oidc design owns the full list. Should the shared set be
   frozen here, or tracked only there?
