# Ubiquitous Language

> **Note:** This glossary documents the legacy `v1` identity, commitment, and history terms shared by [EVENT.md](../specs/EVENT.md), [DESIGN.md](../specs/DESIGN.md), and [MODEL.md](../specs/MODEL.md). For the active `epoch-derived-v2` protocol vocabulary (`state_log`, `StateLeaf`, `type_heads_pre`, `EnrollmentSeal`, `PersonaClaim`, `PollSeal`, X-Wing key wrapping, and hybrid `Ed25519 + ML-DSA-65` governance), see [OPERATOR_BLIND_V2.md](../specs/OPERATOR_BLIND_V2.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

Within the legacy `v1` specification set, this glossary explains shared terms while
[EVENT.md](../specs/EVENT.md) defines the `v1` event contract.
Terms marked **future** describe proposed `v1` functionality, not event requirements.
Model-checking terms are defined in [MODEL.md](../specs/MODEL.md#reading-the-model).
Current `v2` cryptographic profiles are described in [ARCHITECTURE.md](ARCHITECTURE.md) and the
[interop profile](../interop/README.md).

## Actors and boundaries

| Term | Definition | Aliases to avoid |
|---|---|---|
| **Deployment** | One independently operated community with its own membership history and protocol configuration. | Global network |
| **Deployment ID** | The stable identifier included in credential derivation and bound by log entries and checkpoints to distinguish deployments. | Website address, origin |
| **Origin** | The web location identified by scheme, host and port from which a client loads the application. | Deployment ID |
| **Operator** | The person or organization authorized to issue invitations and operate the deployment. | Member, coordinator process |
| **Coordinator** | The service that applies invitation, redemption and sealing rules to durable state. | Operator as a person |
| **Client** | The software on a participant's device that derives identity and verifies public membership history. | Member |
| **Code holder** | Anyone possessing an invitation's bearer code, irrespective of its intended recipient. | Verified invitee |
| **Member** | The holder of the secret controlling a sealed membership, without a claim of unique personhood. | Account, verified person |

## Identity and recovery

| Term | Definition | Aliases to avoid |
|---|---|---|
| **Recovery phrase** | The twelve words encoding the client's randomly generated 128-bit entropy and BIP-39 checksum. | User-chosen password, optional BIP-39 passphrase |
| **Phrase entropy (E)** | The original sixteen random bytes recovered by decoding the phrase. | BIP-39 seed, 256-bit secret |
| **Membership identity** | The deployment-derived Semaphore cryptographic identity whose secret controls one membership commitment. | Person, name, account |
| **Private-key input** | The 32 derived bytes supplied to the Semaphore identity constructor. | Secret scalar |
| **Secret scalar** | The secret integer derived from those bytes that determines the identity public key and future proof nullifiers. | Phrase, private-key input |
| **Identity public key** | The Baby Jubjub curve point derived from the secret scalar. | Commitment |
| **Cryptographic commitment** | A published value that binds its creator to hidden data: **binding** means they cannot feasibly open it as different data; **hiding** means it does not reveal the committed data. These properties depend on the construction; hashing arbitrary data alone does not guarantee hiding. | Encryption |
| **Commitment** | In this project, shorthand for **membership commitment (C)**: a public value representing a cryptographic identity in the membership list, without publishing its secret. Knowing C does not give control of that identity. | Promise, secret, transaction commit |
| **Membership commitment (C)** | Semaphore's deterministic public Poseidon hash of the identity public-key coordinates, used as a membership-tree leaf. The same identity always produces the same C. This is not a separately randomized commit-and-reveal scheme; future membership proofs establish control without revealing which leaf is theirs. | Secret, transaction commit |
| **Phrase-only restoration** | Reconstruction of identity control from the phrase, with membership confirmed against authentic public history. | Server reset, backup download |
| **Key control** | Possession of secret material sufficient to exercise the corresponding cryptographic identity. | Knowledge of C, legal identity |
| **Credential profile** | The versioned derivation and encoding choices that determine which identity a phrase produces. | Library version alone |
| **Protocol profile** | The versioned algorithms, parameters and encodings governing a deployment's protocol, including its tree, log and checkpoints. | Credential profile alone |

## Invitation and enrollment lifecycle

| Term | Definition | Aliases to avoid |
|---|---|---|
| **Invitation** | An operator-issued, expiring bearer authorization for one fresh admission. | Membership, account |
| **Invitation code** | The random 128-bit secret whose possession permits presenting or cancelling an invitation. | Code digest |
| **Code digest** | The stored hash of an invitation code, with its exact encoding and hash profile still to be frozen. | Raw code, public invitation ID |
| **Minting** | Atomic creation of invitation records and their public count entry. | Redemption, card delivery |
| **Issuance workflow** | The operator-controlled process for minting and delivering invitation cards, including uncertain-delivery recovery. | Coordinator storage alone |
| **Live invitation** | An issued invitation that is unspent, uncancelled and not expired at the decision point. | Valid request encoding |
| **Redemption** | Submission and serialized evaluation of an invitation code with a membership commitment. | Completed enrollment |
| **Admission** | The durable first acceptance of a new C that spends one invitation and creates one pending pair. | Sealing, confirmation |
| **Pending pair** | The retained association between one spent code digest and its admitted, not-yet-sealed C. | Permanent referral edge |
| **Pending pool** | The set of admitted commitments and their code pairings awaiting sealing. | Sealed membership list |
| **Spent invitation** | An invitation already consumed by admission, even if its C has not yet been sealed. | Expired invitation |
| **Spent tombstone** | The retained code digest with spent status used to recognize consumption during the retry window. | Code-to-member pairing |
| **Retry window** | The promised interval for recognizing old spends, with a deferred deadline independent of and potentially later than invitation expiry. | Invitation validity period |
| **Cancellation** | The terminal withdrawal of an unused invitation by a code holder. | Member revocation |
| **Expiry** | The deadline condition that prevents fresh admission with an invitation. | Cancellation, removal of an admitted C |
| **Retry-safe redemption** | Repeating a redemption without another invitation consumption or duplicate admission, although the result can change after sealing. | Identical-response guarantee |
| **Sealing** | The atomic transition that appends all pending commitments in shuffled order to the public history and deletes their pairings. | Signing a checkpoint |
| **Sealed membership** | A commitment included in the durable membership list through a completed seal. | Pending admission |
| **Enrollment completion** | The client's verified inclusion of its C in authenticated sealed membership history. | Receiving `accepted` |
| **Confirmed set (model)** | All commitments a client has verified as sealed in a log extending its pin, including but not limited to its own C. | Client's own identity only |
| **Server recovery** | Resuming protocol operations after a crash with intact durable storage. | Phrase restoration, disk-loss recovery |
| **Lost-reply recovery** | A retry recognizing a durably accepted admission after its reply was lost, with `accepted` or `already-enrolled` as appropriate. | Fresh admission |
| **Issuance delivery recovery** | Resolution of uncertain invitation delivery without minting another batch for the same issuance operation. | Recovery from coordinator digests alone |

The response names have precise meanings in the ordered table in `EVENT.md`:

| Result | Meaning |
|---|---|
| **`accepted`** | Fresh admission or an exact pending-pair retry, not proof of sealed inclusion. |
| **`already-enrolled`** | C already exists pending or sealed, except for the higher-priority exact pending-pair retry. |
| **`used`** | The code is spent and C is neither pending nor sealed. |
| **`invalid`** | The code is unknown, cancelled or expired and unspent, and C is neither pending nor sealed. |

## Public membership history

| Term | Definition | Aliases to avoid |
|---|---|---|
| **Membership list** | The ordered sequence of sealed commitments from which the membership tree is reconstructed. | Roster of people |
| **Membership tree** | The hash tree constructed from that ordered list for inclusion checking. | Membership log |
| **Leaf** | A commitment at one position in the membership tree. | Person |
| **Tree root** | The value summarizing the ordered membership tree under its selected hash/tree algorithm. | Log head, signing key |
| **Membership log** | The append-only sequence of linked Mint and Append records describing public issuance counts and sealed growth. | Server access log |
| **Mint entry** | A log record increasing the cumulative invitation count without adding members. | Append entry |
| **Append entry** | A log record adding a nonempty ordered batch of commitments and increasing sealed-spend and member counts equally. | Mint entry |
| **Mint batch / seal batch** | Respectively, invitations issued together or commitments sealed together. | Unqualified batch |
| **Minted count** | The cumulative number of issued invitations, including those later cancelled or expired. | Live invitation count |
| **Sealed spent count** | The cumulative invitations represented by sealed commitments, excluding pending admissions. | Total spent count |
| **Log head** | The latest entry in a particular log history, identified by its position and hash. | Tree root |
| **Log prefix** | An initial sequence of complete entries from a history. | Arbitrary subset |
| **Extending history** | A history that preserves every entry of a trusted prefix and adds entries only after it. | Any longer log |
| **Checkpoint** | A signed statement binding deployment/profile, log head/length, tree root and member count. | Root alone |
| **Pin** | A locally retained trusted key, checkpoint or verified log prefix against which later material is checked. | Automatically trusted download |
| **Manifest** | The published description of a deployment's protocol profile and verification material that clients must obtain authentically, with its trust-distribution mechanism still deferred. | Membership log |
| **Genesis** | The agreed initial log state and configuration from which history verification begins. | First observed response |
| **Rollback** | Presentation or restoration of a history older than the accepted state. | Legitimate extension |
| **Fork** | A history that diverges from another rather than extending it. | Different cache age |
| **Equivocation** | An authority's presentation or attestation of incompatible histories as authoritative. | Ordinary delay |
| **Logical non-retention** | Removal of the active protocol record without a claim that journals, backups or observers have erased it. | Forensic erasure |

## Anonymous authorization — future

| Term | Definition | Aliases to avoid |
|---|---|---|
| **Membership proof** | A zero-knowledge proof of control of some identity under a particular root, bound to a public message and scope. | Identity signature |
| **Proof profile** | The compatible circuit, depth, artifacts, verifier and encodings selected for future anonymous authorization. | Credential profile |
| **Zero entry** | A proposed log record replacing specified sealed leaves with zero, excluded from the event milestone. | Event Append entry |
| **Witness** | The private scalar and membership-path inputs that satisfy the proof circuit. | Proof sent to server |
| **Public statement** | The root, nullifier, processed message and processed scope against which a proof is checked. | Private witness |
| **Message** | The public value binding a proof to the action authorized, rather than an encrypted chat message. | Request body without defined encoding |
| **Scope** | The application-chosen context within which one identity produces a repeatable nullifier. | Arbitrary client nonce for quota |
| **Nullifier** | The deterministic scope-specific identifier derived from the identity secret that permits duplicate-action detection. | Commitment, global member ID |
| **Slot** | One permitted scope index in a membership's action budget. | Invitation allowance |
| **Budget period** | The application-defined interval for a particular action quota. | Event expiry deadline |
| **Nullifier spend** | A durable record of an authorized action using a nullifier, committed atomically with the action. | Invitation redemption |
| **Root grace window** | The interval during which a previous authorized root remains eligible for proof verification. | Proof creation timestamp |
| **Anonymity set** | The identities still plausible as an action's source from a particular observer's information. | Raw leaf count |
| **Unlinkability** | The inability to associate actions with the same identity beyond the protocol's deliberate scope links and other available information. | Invisible activity |

## Relationships

- One **Deployment** has one intended authoritative **Membership log**.
- One successful **Admission** consumes exactly one **Invitation** and creates one
  **Pending pair** for one previously unseen **Membership commitment**.
- A **Membership commitment** can consume at most one invitation; one person may
  control several commitments if admitted through several invitations.
- A nonempty **Seal batch** produces one **Append entry** and removes its
  **Pending pairs**, while their **Spent tombstones** remain through the retry window.
- A **Checkpoint** binds a **Log head** and **Tree root**; neither alone establishes
  **Enrollment completion** without the client's verification.
- One identity and one **Scope** determine one **Nullifier**, regardless of the
  proof's randomness, message or accepted root.

## Example dialogue

> **Developer:** “The client got `accepted`; is enrollment complete?”
>
> **Operator:** “No, it has a pending admission; completion requires verified sealed inclusion.”
>
> **Developer:** “If its reply is lost and it retries after sealing, must it get `accepted` again?”
>
> **Operator:** “No, it gets `already-enrolled`; retry-safe means no second consumption, not the same response.”
>
> **Developer:** “Does sealing erase the invitation?”
>
> **Operator:** “It deletes the pending pair, but retains the spent tombstone through the retry window.”

## Flagged ambiguities

- **Identity** means a cryptographic capability here, not a person's real-world identity.
- **Commitment** is the public hash C; **transaction commit** is a durable state change.
- **`already-enrolled`** is an adopted response name that also covers pending C;
  use **enrollment completion** only for verified sealed inclusion.
- **Spent** must identify its object: an invitation, a future nullifier, or the
  public **sealed spent count**, which excludes pending invitation spends.
- **Recovery** must specify **phrase-only restoration**, **server recovery**,
  **lost-reply recovery** or **issuance delivery recovery**; `Recovery` also names
  the model checker's liveness configuration.
- **Profile** must be qualified when ambiguous: **credential profile**,
  **protocol profile** or **proof profile**.
- **Root** means **tree root**; use **log head** for the history's latest entry.
- **Batch** must specify **mint batch** or **seal batch**.
- **Public unauthenticated download** means no reader authentication is required,
  not that the client may trust unsigned or unverified contents.
- **Witness** means private proof inputs in cryptography, but a reachable
  example trace in model checking; qualify it as **proof witness** or
  **reachability witness** when both subjects are in view.
- Unqualified **model** means the TLA+ protocol description in the specifications,
  not an AI model; qualified terms such as **threat model**, **trust model** and
  **failure model** describe their respective assumptions.
