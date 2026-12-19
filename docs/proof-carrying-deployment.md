# Proof-Carrying Deployment: The Universal Data-Handling Spec

This document is the universal spec for how a deployment of
this framework handles people's data, and it defines the
proof bundle that lets a client check a deployment against
the spec. It is written in advance of any business logic and
depends on none: it speaks about the framework, its plugin
boundary, and the data classes below, never about a specific
business. Its machine-readable form is `docs/proof-spec.json`;
the canonical bytes of that file are the spec, and their
SHA-256 is the hash a proof bundle names.

The point of the bundle is to stand in for publishing the
enclave program's source. A client cannot read a running
enclave, and source code alone would not tell it what was
actually deployed. What the client gets instead, at every
session establishment, is a signed statement tied to the
exact code the hardware measured: the spec the deployment
claims to follow, the exceptions it declares, the evidence
extracted from the business artifact that was packaged, and
the measurement itself. Section 9 states exactly what that
statement does and does not establish.

The first principle, from which everything else in this
spec follows: nothing is ever given out arbitrarily.
Everything that leaves a deployment leaves through a
specific exit enumerated in this spec, and every enumerated
exit is legitimate: declared, classed, with its recipient
and its rules. The set of exits is closed. Inside the
enumeration, everything is accounted for; outside the
enumeration, nothing exists. In this spec, a leak means
exactly one thing: a flow outside the enumeration. In plain
words: things are never just given out; whatever goes out
goes through an exit written down here, and whatever goes
through a written-down exit is within the rules.

## 1. Whose data is whose

Every piece of data in a deployment belongs to a class, and
its class says who it may go to. A piece of data's class is
fixed at its birth: by which component created it, in whose
scope, and which store it lives in. Nobody inspects the
content of the data to decide, and the class never changes
afterwards.

User data is data tied to one person, where the person is
the identity of a successfully established login session: an
OAuth identity, or the key hash of a public-key login.
Before a login succeeds there is no such identity, and
nothing that leaves the boundary before login carries any
user's data.

Data becomes a user's in three ways, and the rule is the
same for all three:

1. The user's session brings it in.
2. The business logic makes it about or for that user while
   serving that user: a computed result, a derived profile,
   a credential or address generated for that user.
3. The framework makes it for that user in the course of
   serving that user's session: the session record, an
   issued token.

The mechanism behind the rule is scope. In the framework's
event model, every business invocation runs in the scope of
one session and its identity, so anything produced inside
that scope carries that identity's mark. Framework records
are marked by the identity they were created for. The mark
is attached when the data is produced, it stays with the
data at rest, and a later session that reads the data never
re-marks it as its own.

Data made across users, a batch or an aggregate over many
users' data, carries all of its subjects' marks together.
It may go to no single one of them. It can only leave
through a declared exception (section 4).

## 2. The class table

Every class has a recipient set: the complete list of who
data of that class may go to.

| Class | Who it may go to |
| --- | --- |
| User-bound data | That one user, and nobody else. Data belonging to several users together may go to none of them singly, only through a declared exception. |
| User data in sealed form, stored outside | The store that holds it, as unreadable bytes, while the key that opens it stays inside the enclave or is derived from the owner's own credential. If anyone outside holds that key, that holder is a recipient like any other, and the sending must be a declared exception. See "Sealed storage outside" below. |
| Framework-common secrets | Nobody. These are the framework's own keys and secrets, tied to no user. They never leave. Only things made with them ever leave, and each such thing is classed on its own. |
| Public data | Anyone. Published documents, data read from the public contract, this spec itself. |
| The business's own data | The business itself. Its configuration and its own secrets are its own affair, outside this spec's promise to users. |

The framework's own stores, classed one by one. The
framework's data inventory is finite, so this list is
closed:

| Store | Class |
| --- | --- |
| Session records (the session tables) | User-bound, one identity per record |
| The issuer signing key state (`oidc_kms_state`) | Framework-common secret |
| The node-to-node attestation key | Framework-common secret, held in memory only |
| The node identity file and the local configuration cache | Framework-common secret, stays on its own node |
| Configuration read from the contract | Public |

The signing key is the worked example of the second class.
The framework signs tokens with a key that belongs to no
user. The key itself goes to nobody, ever. What leaves is
only what the key produces, and each product is classed on
its own: the public key document the framework publishes is
public data, and a signed token is user-bound data, bound
to the identity it was issued for and delivered only into
that identity's flow.

### Secrets made on the spot

A private key or a recovery phrase made during operation is
an artifact whose class has to be settled like any other.
Being a secret is not a property that settles it: the bytes
of a key say nothing about whose it is. Its class is fixed
by two things, the scope of the event that made it and the
custody path of the product afterwards. There are two forms
of making, and the spec treats them differently because
they honestly differ.

Generation as a framework capability. When the framework
itself generates, the way it issues a token, the generation
call is a framework interface call that carries the
session's identity. The framework generates, records the
binding of the product (its artifact id to the owner
identity) in framework state, and the product leaves only
into that identity's flow, or comes back by a handle the
owner holds. The binding here is a framework fact, recorded
by the component that made the thing.

Generation inside business code. When business code
generates a key inside its own memory, the framework can
determine only two things: the invocation scope, which
session's request was being handled when the thing was
made, and the boundary crossings the product later makes,
which store it enters and which exit it takes. The binding
is presumed from the scope: the product counts as that
session's user's data because the work was that user's
work. The spec states this as a presumption, not a
determination, because hand-offs inside business memory
cross no boundary and are visible to no one. The class
table's rule for generated keys and recovery phrases is
exactly this distinction: framework-made, determined;
business-made, presumed from scope, with every later
boundary crossing still governed by the egress rules of
section 3.

In plain words: a key made while working for you is written
down under your name. When the framework made it, that is a
record the framework itself keeps. When business code made
it during your work, it counts as yours because the work
was yours, and that counting is a presumption.

### Sealed storage outside

Sensitive data, keys, recovery phrases, other user data,
may be generated inside, sealed, sent out to an external
store, and fetched back later for use. That lifecycle is
governed end to end, and no part of it is invisible.

The sending is an egress. A sealed copy leaving is one of
the enumerated exits of section 3, counted like any other,
never an unlisted side channel. What class the sending
belongs to is decided by who holds the key that opens the
copy, not by where the bytes sit. While the key is held
only inside the enclave, or is derived from the owner's own
credential, the outside store is a blind custodian: it
holds bytes it cannot read, and the transfer is not a
disclosure. If the store operator, or any other third
party, holds the key, the transfer is a disclosure, and it
belongs in the deployment's exception list like any other
giving-out.

The binding survives the round trip. Sealing is a
transformation, not a re-birth. The stored record carries
its binding, the owner identity or the artifact id, as
authenticated metadata: in code terms, the seal uses the
binding as AEAD additional data. A swapped copy, or one
attributed to the wrong owner, fails to open, or fails the
binding check on return. On opening, the plaintext resumes
its original class, exactly as it was before it left.

Each sealed-storage arrangement is declared with four
things: the destination store, the key holder class, the
binding metadata form, and the retrieval path.

What happens after the fetch is a disposition, and each
disposition is judged by the ordinary rules. The opened
data resumes its class. It may be sent to its owner, which
is the normal recipient case. It may be used in place,
inside the enclave, which is not an egress at all; and the
products of an in-place use are classed by their own
content, not by the used secret's class. A signature made
by a key does not take the key's nobody-recipient class:
its class is the signed message's class, and that a
signature does not reveal the key is a premise of this
spec, stated with the other premises in section 5. A
decryption performed inside yields plaintext carrying the
plaintext's own original class. Owner return and in-place
use together are judged leg by leg, each on its own. Any
leg toward a non-owner falls back to the exception rules of
section 4.

In plain words: your things can be stored outside in
sealed form, and brought back when needed. The key that
opens them is not outside, so the copy outside can be read
by nobody, and what comes back is still yours. It can be
sent to you, or used only inside, or both. What a use
inside makes counts by its own content, not by the key's
standing.

## 3. The ways out

Data can leave the plugin boundary in exactly the ways this
section lists. The list is taken from the framework's
plugin interface as it exists; there is no other way out.

| Exit | Forms | Who receives |
| --- | --- | --- |
| Replies to the client being served | Both | The signed-in user whose session is being served |
| The node's own replicated store | Both | The deployment itself; it stays inside the boundary |
| The business file capability | Both | The deployment itself; it stays inside the boundary |
| Outbound requests the business logic makes | First form only | The outside service the business logic names |
| Sealed copies sent to an outside store | First form only | The store the business logic names, holding bytes it cannot read while the key stays inside; if the store holds the key, the store is the recipient and the sending must be a declared exception |
| Signed tokens the business logic asks the framework to issue | Both | The business logic, inside the flow of the identity the token was issued for |

The second form has no outbound-request capability at all.
In the first form, the outbound request is the one exit
through which user data could reach someone other than its
owner, and it may carry user data only under a declared
exception.

## 4. The rule, and its exceptions

The rule is one sentence: a user's data only ever goes back
to that user, and to nobody else, except under an exception
declared in the deployment's declassification list.

An exception entry states exactly three things:

- which data,
- to whom,
- triggered by what instruction of the user's.

Anything not listed does not exist. There is no general
third-party recipient class, no implied exception, and no
exception by analogy. An empty list declares that nothing
of any user's is sent to anyone else.

## 5. Premises

The promise above is conditional, and the spec says on
what. It holds as long as the login and session mechanisms
hold as built: that a session is established only for the
identity its login proved, that the session key stays
confidential, and that the sequence and envelope rules of
the data path are as the framework implements them. One
cryptographic premise stands alongside them: a signature
does not reveal the key that made it, which is what lets a
signature be classed by its message (section 2, sealed
storage) rather than by its key. What this spec does not
speak about: patterns of access and timing. Which stores
are touched, when, and how much data moves are visible to
whoever runs the machine, and no statement here covers
them.

## 6. The proof bundle

At packaging time, when a deployment package is rendered
and signed (the finalize step of either form, in the
container build or in the host single-file generation), the
packaging generates a proof bundle: one JSON document,
carrying

- the spec's id, version, and the SHA-256 of its canonical
  bytes,
- the deployment's declared exception list, verbatim from
  the packaging configuration,
- the capability evidence extracted from the business
  artifact (section 7),
- the framework's identity, the tree commit or release
  version as available at build,
- the hash of the business's own proof artifact, when the
  packaging carried one (section 9),
- the deployment's measurement, and
- a signature over all of it, made with the same enclave
  signing key that signed the deployment's manifest at that
  finalize.

The bundle's core, everything above except the measurement
and the signature, is hashed before the manifest is
rendered, and that hash is rendered into the manifest
itself as the value `RATLS_PROOF_BUNDLE_SHA256`. The signed
manifest, and with it the measurement, therefore covers the
bundle's core. The finished bundle, with the measurement
filled in and the signature made, is placed in the
deployment package next to the manifest, as the file
`proof-bundle.json`, and the manifest admits it as an
allowed file (it is read, never executed, and its content
is not part of the measured trusted files, because its
final form only exists after the measurement does). At
startup the node recomputes the core hash of the bundle
file it was given and compares it with the value its signed
manifest carries; a mismatch, a bundle that does not parse,
or a bundle whose own signature does not verify fails
startup with the reason stated. A bundle swapped on disk,
or altered in any field, is refused at that point, in every
form, by the same mechanism. A package that carries no
bundle behaves exactly as a package without one always has:
the manifest binds no hash, no file is loaded, and session
establishment proceeds without the field.

At every session establishment the node serves the bundle
with the response, as one additional field next to the
attestation. The attestation stays what it has always been,
the bare hardware quote, and nothing about the quote, the
attestation path, or node-to-node attestation changes.

## 7. Capability evidence, and the packaging cross-check

The evidence in the bundle is extracted automatically from
the built business artifact at finalize, by inspecting the
artifact file itself. It records what that inspection
establishes:

- that the artifact carries its form's framework entry (the
  first form's plugin start symbol; the second form's init
  symbol),
- for a Go artifact, that its symbol table shows it linked
  against the form's contract package,
- the complete set of symbols the artifact leaves undefined,
- which of those, if any, are direct network-egress
  primitives (the socket call family), meaning imports
  through which the artifact would do its own networking
  outside the framework's boundary.

It does not record which entries of the framework's
capability surface the artifact calls. The framework hands
that surface to a business library as a table of function
pointers or as an interface value, never as linkable
symbols, so calls into it leave no trace in the artifact's
symbols; extraction that claimed otherwise would be
inventing evidence. What the artifact's own imports show is
exactly what the bundle carries.

The finalize cross-check uses the one hard fact extraction
gives: if the evidence shows the artifact importing its own
direct network-egress primitives and the packaging declares
no exception at all, the packaging fails. A deployment
whose egress is understated to zero does not ship. A
business whose artifact shows no such imports needs no
declaration, and a business that egresses only through the
framework's channels is governed by its declaration, which
the bundle carries verbatim: a false declaration is a false
statement the bundle faithfully carries, not something the
bundle detects.

## 8. What the client checks

The client holds the spec before it verifies anything,
obtained out of band from the publication channel, never
from the node it is verifying: a spec fetched from the node
would make the whole check circular. The client pins the
spec's canonical bytes, its id and version, and, when it
wants to accept exactly one declared list for a service,
the hash of that exception list.

Given a session establishment response, the client checks a
closed set of equalities; any one failing means reject:

1. The quote is valid and fresh, by the verification the
   client already performs, and its report data binds this
   session's negotiation key.
2. The bundle's measurement equals the quote's measurement
   (MRENCLAVE).
3. The bundle's signature verifies under the signing key
   whose hash is the quote's signer hash (MRSIGNER).
4. The bundle's spec hash equals the hash of the pinned
   spec, and the bundle's spec id and version are the
   pinned ones. An unknown spec id or version is a reject,
   not an invitation to fetch a newer spec.
5. When the client pinned an exception-list hash, the
   bundle's list hashes to that value.

The client can also render what is in force, in plain
words, from the same canonical spec bytes it hashed: the
spec's own plain-language statement of each clause, followed
by this deployment's exceptions, each rendered mechanically
from its three fields. The rendering is produced only for a
bundle that passed verification; an unverified bundle is
never explained. What the reader sees cannot drift from
what was checked, because both come from the same bytes.

## 9. What the bundle is, and what it is not

What a client can check from a verified bundle:

- The running code is the code the measurement names, and
  this bundle belongs to that measurement and no other: the
  manifest the measurement covers binds the bundle's core
  hash, the bundle names the measurement, and the bundle is
  signed by the key the quote's signer hash names.
- The framework of that deployment follows the universal
  spec: the confinement of the plugin boundary, the class
  rules, and the enumerated exits, as the framework is
  built. This is the framework-level guarantee, and it is
  the part that stands in for reading the framework's code.
- The deployment's declared exceptions are exactly the ones
  in the bundle, signed, and no others were declared.
- The business artifact that was packaged is the artifact
  the evidence was extracted from: its entry, its contract
  linkage, its undefined symbols, and any direct-egress
  imports of its own.

What the bundle does not establish:

- It does not prove a business's internal information flow.
  What business code does inside its own memory, between
  the framework's boundary crossings, no artifact in the
  bundle inspects, and the spec's presumption for
  business-generated secrets (section 2) is stated as a
  presumption for the same reason. A business that ships
  its own machine-checkable proof artifact for its internal
  flow may have that artifact's hash included in the bundle
  at finalize, through the same packaging channel, and the
  bundle then binds that artifact to this deployment;
  judging the artifact itself is the reader's work.
- It does not cover access patterns or timing (section 5).
- It does not cover anything outside the premises of
  section 5.

## 10. Zero touch for the business author

The business-logic author has no part in any of this. They
write ordinary business code against the existing plugin
interface and build the ordinary way: no annotations, no
special language or subset, no proof obligations, no extra
build mode, no declaration ritual in code. Everything in
this document happens inside the existing build and
finalize flow, automatically: the spec is the framework's,
published once; the evidence is extracted from the built
artifact by the packaging itself; the bundle is generated
and signed by the finalize step.

The complete list of finalize inputs this feature adds,
all of them operator-side packaging inputs in the
configuration channel the finalize step already consumes,
none of them author-side:

- `DECLASSIFICATION`: the deployment's exception list, as a
  JSON array of entries with the three fields of section 4.
  Unset or empty is the default and declares no third-party
  egress; a business with no third-party egress needs no
  input from anyone.
- `BUSINESS_PROOF_FILE`: optional; the path of the
  business's own machine-checkable proof artifact, whose
  SHA-256 the bundle then carries (section 9).

No other input exists. In particular, nothing is declared
in code, and nothing about the business artifact is taken
on anyone's word: the evidence comes from the artifact
file itself.
