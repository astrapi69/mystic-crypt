# Security Policy

`mystic-crypt` is a cryptography library and a command line tool: encryptors and
decryptors, key generation and signing, obfuscation, post-quantum signatures and
key encapsulation, SRP and J-PAKE. A defect here can silently weaken something a
consumer believes is protected, so the reporting path below is deliberately not
the public issue tracker.

## Supported Versions

Only the current minor line receives security fixes. This is a
single-maintainer project, and supporting several lines at once is a promise it
could not keep.

The table names **lines, not releases**: the top row is the supported one, and a
patch release inside it changes nothing here. It is revised when a line ends,
not when a version number moves.

| Version | Supported          | Required JDK | Needs crypt-data |
|---------|--------------------|--------------|------------------|
| 14.x    | :white_check_mark: | 25 and above | 13.4 - 13.5      |
| 13.x    | :x:                | 25 and above | 12.3 - 13.3.2    |
| 12.x    | :x:                | 25 and above | 12.0.0 - 12.2    |
| 11.x    | :x:                | 25 and above | 11.0.0 - 11.2    |
| 9.x     | :x:                | 17 and above | 9.4              |
| 8.x     | :x:                | 11 and above |                  |

There is no 10.x line - the versions went from 9.x to 11.0.0. If you are on an
older line, the fix for a reported vulnerability will be an upgrade to the
current one rather than a backport.

## Reporting a Vulnerability

**Do not open a public issue.** Use GitHub's private vulnerability reporting,
which is enabled on this repository:

[Report a vulnerability](https://github.com/astrapi69/mystic-crypt/security/advisories/new)

That keeps the report between you and the maintainer until a fix exists, and it
creates the draft advisory a CVE can later be issued from.

Please include, as far as you can:

- the version you found it in, and whether the current release is affected
- whether it is reachable through the library API, the command line tool, or both
- what an attacker gains - reading key material, forging a signature, recovering
  a passphrase, getting a weaker key than was asked for, and so on
- a way to reproduce it: a failing test is ideal, since this project fixes bugs
  test-first and yours would become the regression guard

### What happens next

This is a spare-time project, so no response time is promised that could not be
met. What is promised instead:

- a reply acknowledging the report, and whether it is reproducible
- if it is: a fix on the current line, a release, and an advisory crediting you
  unless you prefer otherwise
- if it is not, or it turns out to be intended behaviour: an explanation of why,
  rather than silence

### Defects found by the maintainer

A security defect that is found from the inside - during development, a review,
or an audit of this project's own code - is handled in private as well, until
its advisory is published: in a draft advisory and its private fork, not in a
public issue. A public issue would describe the defect before a single user of
a published release could update.

So there is one path, whoever found the defect: once the fixed release is out,
the defect gets a published advisory naming the affected versions and the fixed
one. The advisory follows the release on Maven Central, never precedes it.

The release does not describe the defect ahead of the advisory either. Until
the advisory is published, the fix carries no advisory id and no description of
the defect in public: its commit and its pull request are worded neutrally, and
the CHANGELOG carries one neutral line for it. The id and the description
appear first in the advisory, which is published once the artifacts are
verified on Maven Central, then in the text of the GitHub release and, as the
id alone, in the CHANGELOG ("Releasing" in the README has the steps).

Published so far:

- [GHSA-fjg5-qr6j-mrjj](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-fjg5-qr6j-mrjj):
  from 13.13 up to 14.1, `OpenPgpSignatures.verifyDetached` and `verify-openpgp`
  could report a signature as valid although the key that made it had been
  revoked or had expired before, for the forms of a revocation and of an expiry
  the advisory lists, and could name a user ID the key never certified; fixed in
  14.2. Check a signature again that one of these versions called valid and a
  decision rests on.
- [GHSA-5j32-45m9-432x](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-5j32-45m9-432x):
  up to 13.17, `PrivateKeyDecryptor` decrypted with whatever RSA transformation
  its model names, PKCS #1 v1.5 padding included, so a service set to it that
  decrypts envelopes of others and lets them tell the failures apart was a
  padding oracle; RSA-OAEP, the default, is not affected; fixed in 14.0, which
  reads the envelopes of earlier releases with RSA-OAEP only.
- [GHSA-mg47-494x-9hwq](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-mg47-494x-9hwq):
  up to 13.17, `FileDecryptor`, `PasswordFileDecryptor` and `PBEFileDecryptor`
  wrote the plaintext through a link, or into a file or a pipe, that someone
  else had placed at the name of the target; fixed in 14.0, which writes a new
  file that only its owner can read and moves it onto the name: a link there is
  replaced, not the file it points to, and a pipe is refused.
- [GHSA-293c-4ccq-p56h](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-293c-4ccq-p56h):
  from 11.0.0 up to 13.17, the command line created the files that hold a
  private key, a key store, a share, a rebuilt secret or a decrypted file with
  the permissions the umask leaves, so other accounts could read them; fixed in
  14.0, which creates them for their owner alone. A file an earlier release
  wrote keeps its permissions: run `chmod 600` on it.
- [GHSA-257p-cmp5-rw4j](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-257p-cmp5-rw4j):
  up to 13.17, `FileEncryptor`, `PBEFileEncryptor`, `PasswordFileEncryptor` and
  `GenericObjectEncryptor` wrote through a link at the name of the target, so
  the file it pointed to was overwritten with the encrypted content; fixed in
  14.0, which replaces the link and not the file it points to.
- [GHSA-9x9x-cg77-4wr9](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-9x9x-cg77-4wr9):
  in 13.16, `OpenPgpSigner` and `sign-openpgp` wrote a signature first to
  `<signature>.partial` and followed a symbolic link placed there, so the file
  the link pointed to was overwritten with the signature; fixed in 13.17, which
  writes to a new file with a random name and refuses one that exists.
- [GHSA-vm3w-xf28-mwg6](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-vm3w-xf28-mwg6):
  from 11.0.0 up to 13.13, the command line read an argument that starts with
  `@` as an argument file, so a file name someone else chose could add
  arguments to a command; fixed in 13.14, which reads no argument files.
- [GHSA-frqm-98qr-67jw](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-frqm-98qr-67jw):
  from 11.0.0 up to 13.13, the parse errors and warnings of the command line
  quoted an argument with its control characters; fixed in 13.14, which prints
  `?` in place of each.
- [GHSA-qmg9-6hvp-3942](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-qmg9-6hvp-3942):
  from 11.0.0 up to 13.12, the command line printed control characters from
  exception messages, file names, key stores, key rings and key exchange
  messages unchanged, and from 11.2 on rendered picocli markup in its error
  line, so such text could restyle, overwrite or add lines to what the
  terminal showed, the fingerprint line of `keyx receive` among it; fixed in
  13.13, which renders no markup in that text and prints `?` in place of each
  control or format character and line or paragraph separator.
- [GHSA-m42j-97pf-6mc7](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-m42j-97pf-6mc7):
  from 12.0 up to 13.11, opening a file sealed with a passphrase spent as much
  key derivation work as the file's header asked for; fixed in 13.11.1, whose
  readers check the recorded iteration count against one bound first.
- [GHSA-87j9-xjf5-f387](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-87j9-xjf5-f387):
  up to 13.7, `PrivateKeyDecryptor` and the generic decryptors deserialized the
  given bytes with Java serialization, unfiltered; fixed in 13.8.
- [GHSA-rmpr-hqmh-r8gp](https://github.com/astrapi69/mystic-crypt/security/advisories/GHSA-rmpr-hqmh-r8gp):
  before 13.7, generated passwords, salts and GCM nonces came from randomizer,
  whose default generator was seeded with the current time in milliseconds
  before randomizer 10.5
  ([GHSA-395w-fmf5-xfj3](https://github.com/astrapi69/randomizer/security/advisories/GHSA-395w-fmf5-xfj3));
  13.7 ships randomizer 10.6. Found on 2026-10-30, published the same day.

## Two things specific to this project

### The runnable jar bundles its dependencies

Besides the library jar, each release comes with `mystic-crypt-<version>-all.jar`,
a runnable uber-jar for the command line tool: from 14.2 on attached to the GitHub
release, up to 14.1 on Maven Central. It contains every runtime
dependency: in 14.2 that is 8475 entries under `org/bouncycastle/` beside 549
under `io/github/astrapi69/crypt/` and `io/github/astrapi69/mystic/`. Both
numbers count every entry under the package, not only `.class` files, and are
read off the built `-all.jar` at release time - the counting method is written
here so the figures can be checked rather than believed.

So an advisory against **Bouncy Castle** affects that artifact directly, and a
consumer of the uber-jar cannot swap the affected version out the way a Maven or
Gradle consumer of the plain library jar can. If you depend on the uber-jar,
track Bouncy Castle advisories as if they were ours, and expect the fix to be a
new mystic-crypt release rather than a dependency override.

### The command line tool takes no secret as an argument

No command takes a secret as an argument, which every other process on the
machine can see, which lands in the shell history, and which a container platform
records in its process listings.

A passphrase, password, MAC key or secret to split is read from the first line of
standard input: `--passphrase-stdin` (`encrypt`, `decrypt`, `sign-openpgp`),
`--password-stdin` (`hash`, `verify`, `keystore`), `--key-stdin`
(`checksum --hmac`) and `--secret-stdin` (`share split`). `encrypt` and `decrypt`
also read it from the first line of a file, with `--passphrase-file`. Without any
of these the command asks in a terminal without echoing what is typed, and
refuses where there is no terminal.

Releases up to 13.17 also took seven of these secrets as an argument. 14.0 removed
those options; its error names the removed option and does not repeat what was
given with it. A secret passed to an older release that way is to be treated as
seen.

## What belongs elsewhere

This library never implements cryptographic primitives itself - ciphers, hashes,
signatures, key derivation and random generation all come from the JDK or from
Bouncy Castle, and the code here only orchestrates them. Salts, GCM nonces, IVs
and generated passwords come straight from `java.security.SecureRandom` since
13.9 (#241). A flaw in a primitive itself belongs to whoever implements it:

- the JDK: <https://openjdk.org/groups/vulnerability/report>
- Bouncy Castle: <https://github.com/bcgit/bc-java/security/policy>
- `crypt-data` and `crypt-api`, the two libraries underneath this one, have their
  own reporting paths in their repositories

A flaw in *how this library uses* one of them - a key written in a format the
caller did not ask for, a passphrase left in memory, a comparison that is not
constant time, a CLI option that cannot be honoured but reports success - is
squarely in scope here.

[docs/CRYPTO_CAPABILITIES.md](docs/CRYPTO_CAPABILITIES.md) records what this
project implements and what it deliberately leaves to a protocol or
infrastructure layer, which is the fastest way to tell whether something is in
scope before writing a report.

## What this project already does

So that a report can start from what is known rather than from zero:

- **CodeQL** runs on every push and pull request to `master` and `develop`, plus
  weekly.
- **Dependabot security updates** are enabled.
- Test key material is generated at test runtime and never committed, so nothing
  in this repository is a real key.
- Every uncovered line and every surviving mutant is named in
  [docs/COVERAGE_EXCEPTIONS.md](docs/COVERAGE_EXCEPTIONS.md), with the argument
  why it stays or the pull request that brings its test, and with the measured
  numbers and the commit they were taken on in
  [docs/TESTING.md](docs/TESTING.md). A gap in the tests is a documented
  decision rather than an accident.
