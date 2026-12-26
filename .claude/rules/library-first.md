# Library first - the implementation hierarchy

Before writing any new utility, walk this hierarchy top-down and stop at the
first level that fits. The PR/commit documents WHY a lower level was chosen.

**This hierarchy is for work INSIDE these three libraries.** It puts the JDK
above the family because a library cannot depend on itself. In a CONSUMING
project - mystic-crypt-ui, lethenon, an application or a plugin - the order
runs the other way: the family first, then the JDK. A consumer that follows
the hierarchy below ends up reinventing what it already depends on, which is
exactly what happened on 2026-09-30 in lethenon, where a signature suite
duplicated `KeyPairGeneratorAlgorithm` and a `"SHA-256"` literal duplicated
`HashAlgorithm.SHA_256`. The consuming side of the rule is in the global
`~/.claude/CLAUDE.md` and in each consumer's own rules.

## 0. Never implement cryptographic primitives yourself

Ciphers, hashes, signatures, KDFs, random generation, padding, encodings of
key material: always the JDK or Bouncy Castle. Own code only orchestrates
proven primitives. This level has no exceptions.

A new cryptographic construction - a published scheme this family has not
shipped before, such as a lattice-based way to hide an amount or a sender - is
not built here. It is built in lethenon, under its ADR 0001 (peer-reviewed
publication, the authors' test vectors, the test chain first), and moves into
this library only after the external cryptographic review that ADR requires.
Decided by the maintainer on 2026-10-06 (lethenon#49).

## 1. JDK first

`java.security`, `javax.crypto`, `java.util.HexFormat`, `java.nio.file`,
`MessageDigest.isEqual` (constant-time comparison), records, switch
expressions. The JDK has grown: Ed25519 since 15, ML-KEM/ML-DSA since 24 -
check before assuming Bouncy Castle is needed. This library requires JDK 25 at the
earliest, so ML-KEM and ML-DSA are JDK-native here; SLH-DSA is not in the JDK (section 2).

## 2. Bouncy Castle

For what the JDK lacks (SLH-DSA, PEM/PKCS parsing via bcpkix, X.509
building). Registered once via `SecurityProviderSupport.ensureBouncyCastle()`.

## 3. The crypt family and existing io.github.astrapi69 libraries

crypt-api (interfaces/enums), crypt-data (factories, readers, writers,
extensions), then the wider silly-*/file-worker family. Check what exists
before duplicating it here - but verify the API is actually usable from a
JPMS module (exported package) and behaves correctly; a family API with a
defect (e.g. a helper hardcoding a store type) is fixed at its source or
consciously worked around with a comment saying why.

## 4. A new dependency

Only after asking, and only if 1-3 do not fit: maintained (recent releases),
no known CVEs, sane transitive footprint, JPMS-capable (module or at least
automatic module name).

## 5. Write it yourself

Smallest scope that works, library-grade (own tests, javadoc, no incidental
coupling), and the reason documented in the PR.

## The command line reaches what the library does

Every function of this library that a user triggers - not a building block
another class calls, but an operation a person sets off: hash, sign, verify,
encrypt, read a key store, read a release key - is also reachable through the
`mystic-crypt` command line, with a readable answer and, where a script reads
the answer, `--json`. The command is built with the function, in the same
change, and its exit codes are documented (coding-standards.md). A consumer
such as mystic-crypt-ui calls the library and offers nothing a shell cannot
reach; a function only an application can start is a function nobody can
script, test from outside or use without that application (decided by the
maintainer on 2026-10-29, #211).

A command that takes a passphrase reads it from standard input or from a
hidden prompt, never from an argument: an argument is visible to every
process on the machine and lands in shell history. This holds for every new
command, starting with the release-key commands of stage 2 (mystic-crypt-ui
#642). Seven options predated the rule: `hash` and `verify --password`,
`checksum --key`, `encrypt` and `decrypt --passphrase`, `keystore --password`
and `share split --secret`. They warned on standard error from 13.9 on and are
removed since 14.0 (#214, #455). Every command reads its secret through
`SecretInput`, which is where a new one starts as well.

## The family's base is JDK 25

Every library of the family compiles, tests and releases on JDK 25. A library that still targets an older
version moves to 25 at its next release, and because a consumer on that older version can no longer use it,
the move is a new major version, with one sentence in the CHANGELOG naming the new minimum (decided by the
maintainer on 2026-10-30).

The reason: the family's libraries are used by the maintainer's own projects, and all of them run on JDK 25.
A lower minimum gains no user, only maintenance - a second JDK in the build, toolchains to keep, and
dependencies whose current releases no longer resolve below 25 (crypt-api 10.3 and crypt-data 13.1 did not
resolve in gson-extensions, which built for 17). If that changes, for instance because a library gains users
outside the family, the rule is weighed again for that library.
