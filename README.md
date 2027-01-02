# mystic-crypt

**A modern Java cryptography library: symmetric and public-key encryption, password hashing,
digital signatures, key agreement and post-quantum cryptography, with an API you can use
correctly without being a cryptographer.**

<div style="text-align: center">

[![Java CI with Gradle](https://github.com/astrapi69/mystic-crypt/actions/workflows/gradle.yml/badge.svg)](https://github.com/astrapi69/mystic-crypt/actions/workflows/gradle.yml)
[![Coverage Status](https://codecov.io/gh/astrapi69/mystic-crypt/branch/develop/graph/badge.svg)](https://codecov.io/gh/astrapi69/mystic-crypt)
[![Mutation Score](https://img.shields.io/badge/mutation%20score-99.6%25-brightgreen)](docs/TESTING.md#numbers)
![Tested Use Cases](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/astrapi69/69b2e93dd826ce43cc3f02433a465ae3/raw/test-cases.json)
[![Open Issues](https://img.shields.io/github/issues/astrapi69/mystic-crypt.svg?style=flat)](https://github.com/astrapi69/mystic-crypt/issues)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.astrapi69/mystic-crypt.svg?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.astrapi69/mystic-crypt)
[![MIT license](http://img.shields.io/badge/license-MIT-brightgreen.svg?style=flat)](http://opensource.org/licenses/MIT)
[![Javadoc](http://www.javadoc.io/badge/io.github.astrapi69/mystic-crypt.svg)](http://www.javadoc.io/doc/io.github.astrapi69/mystic-crypt)
[![Java](https://img.shields.io/badge/Java-25-orange)](https://openjdk.org/projects/jdk/25/)
</div>

mystic-crypt wraps the JDK's and Bouncy Castle's cryptographic primitives in small, focused classes
with safe defaults: authenticated encryption (AES-GCM, ChaCha20-Poly1305) with a fresh nonce per
call, memory-hard password hashing (Argon2id), modern elliptic-curve signatures and key agreement
(Ed25519, X25519), and the NIST post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA). You pick the
operation; the library picks parameters that are not a footgun.

- [Capability matrix](docs/CRYPTO_CAPABILITIES.md) - every algorithm, where it lives, and what is deliberately out of scope
- [Testing strategy](docs/TESTING.md) - how it is tested, the coverage and mutation numbers, and the bugs that process found
- [Key agreement, explained](docs/KEY_AGREEMENT_EVOLUTION.md) - from book ciphers to the Double Ratchet
- [Desktop GUI](https://github.com/astrapi69/mystic-crypt-ui) - the same library behind a Swing front end

## Table of contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Features](#features)
- [Command-line interface](#command-line-interface)
- [Documentation](#documentation)
- [Releasing](#releasing)
- [Contributing](#contributing)
- [Similar projects](#similar-projects)
- [How this project is made](#how-this-project-is-made)

## Requirements

**JDK 25 or newer**, at build and at runtime, the published jar targets JDK 25 bytecode and will
not load on an older JVM. That baseline lets the library use JDK-native cryptography (Ed25519 since
JDK 15, X25519 since JDK 11, the `javax.crypto.KEM` API behind the post-quantum classes since
JDK 21) instead of carrying Bouncy Castle fallbacks for what the JDK already provides.

## Installation

Latest release on Maven Central: 14.2

[![Maven Central](https://img.shields.io/maven-central/v/io.github.astrapi69/mystic-crypt.svg?label=Maven%20Central)](https://central.sonatype.com/artifact/io.github.astrapi69/mystic-crypt)

**Gradle** (version catalog, `gradle/libs.versions.toml`):

```toml
[versions]
mystic-crypt-version = "14.2"

[libraries]
mystic-crypt = { module = "io.github.astrapi69:mystic-crypt", version.ref = "mystic-crypt-version" }
```

```groovy
dependencies {
    implementation libs.mystic.crypt
}
```

**Gradle** (plain):

```groovy
dependencies {
    implementation "io.github.astrapi69:mystic-crypt:14.2"
}
```

**Maven**:

```xml
<dependency>
    <groupId>io.github.astrapi69</groupId>
    <artifactId>mystic-crypt</artifactId>
    <version>14.2</version>
</dependency>
```

## Quick start

Every snippet below is compiled and executed by
[`ReadmeExamplesTest`](src/test/java/io/github/astrapi69/mystic/crypt/ReadmeExamplesTest.java) -
if it is in this README, it runs.

### Encrypt and decrypt data

AES-256-GCM with a fresh random nonce per call, prepended to the ciphertext:

```java
SecretKey key = SecretKeyFactoryExtensions.newSecretKey(AesAlgorithm.AES.getAlgorithm(), 256);

byte[] encrypted = new BaseByteArrayEncryptor(key)
    .encrypt("attack at dawn".getBytes(StandardCharsets.UTF_8));
byte[] decrypted = new BaseByteArrayDecryptor(key).decrypt(encrypted);
```

### Store a password

Argon2id with a random salt; the salt and all parameters travel inside the returned string, so
there is no second column to manage:

```java
PasswordEncryptor passwordEncryptor = PasswordEncryptor.getInstance();

char[] password = "correct horse battery staple".toCharArray();

String stored = passwordEncryptor.hashPasswordArgon2id(password.clone());

boolean ok = passwordEncryptor.matchArgon2id(password, stored);
```

Both calls overwrite the array they are given, which is why the first one gets a copy.

### Sign and verify

```java
KeyPair keyPair = Ed25519Signer.newKeyPair();
byte[] document = "release 11.0.0".getBytes(StandardCharsets.UTF_8);

byte[] signature = new Ed25519Signer(keyPair.getPrivate()).sign(document);

boolean valid = new Ed25519Verifier(keyPair.getPublic()).verify(document, signature);
```

### Agree on a shared key

X25519 Diffie-Hellman, with the raw shared secret run through HKDF rather than used directly:

```java
KeyPair alice = X25519KeyExchange.newKeyPair();
KeyPair bob = X25519KeyExchange.newKeyPair();

SecretKey aliceSecret = X25519KeyExchange.deriveSharedSecret(alice.getPrivate(), bob.getPublic(), 32);
SecretKey bobSecret = X25519KeyExchange.deriveSharedSecret(bob.getPrivate(), alice.getPublic(), 32);
// aliceSecret and bobSecret are equal
```

### Post-quantum key encapsulation

ML-KEM (FIPS 203). See also `HybridKemKeyExchange` for the X25519+ML-KEM combiner, which stays
secure as long as *either* half is unbroken:

```java
KeyPair recipient = MlKemKeyExchange.newKeyPair(KeyPairGeneratorAlgorithm.ML_KEM_768);

MlKemKeyExchange.Encapsulation sent =
    MlKemKeyExchange.encapsulate(recipient.getPublic(), KeyPairGeneratorAlgorithm.ML_KEM_768);
SecretKey received = MlKemKeyExchange.decapsulate(recipient.getPrivate(),
    sent.getCiphertext(), KeyPairGeneratorAlgorithm.ML_KEM_768);
// sent.getSharedSecret() and received are equal
```

### Hash

```java
byte[] digest = Sha3Hasher.hashUtf8("hello", MessageDigestAlgorithm.SHA3_256);
```

## Features

**Symmetric encryption** - AES-GCM and ChaCha20-Poly1305 authenticated encryption with a fresh
nonce per call, for byte arrays, strings, files, streams and serializable objects; chainable
encryptors; hex-encoded variants; key-committing AEAD against the "invisible salamanders" attack.

**Password hashing** - Argon2id (recommended), PBKDF2-HMAC-SHA256, bcrypt and scrypt for interop.
Salt and parameters are encoded with the hash; comparisons are constant-time.

**Public-key cryptography** - RSA hybrid encryption (RSA wraps an AES key rather than the data),
Ed25519 signatures, X25519 key agreement with HKDF derivation, reading and writing PEM/DER/PKCS#8
keys generated by OpenSSL or Java, X.509 certificate generation, keystore handling, and reading an
OpenPGP key home (`GnuPgHome`, read-only, through Bouncy Castle, never through gpg). Detached
OpenPGP signatures, checked against a public key (`OpenPgpSignatures`) and made with exactly the key
named by its fingerprint (`OpenPgpSigner`), read from an exported secret key file or straight from a
GnuPG home, each signature checked with the certificate's key before it is written. New signing
subkeys for an OpenPGP primary key (`OpenPgpSigningSubkeys`), a later expiry for a subkey
(`OpenPgpSubkeyExpiries`), the revocation of a subkey
(`OpenPgpSubkeyRevocations`), the revocation certificate of a primary key
(`OpenPgpRevocationCertificates`), and copies of single secret keys under a passphrase of their own
(`OpenPgpSecretKeyCopies`). Additive Ed25519
key blinding for one-time (stealth) keys, `Ed25519KeyBlinding`, whose signatures the JDK's own
verifier accepts - the one place this library writes curve code, see #166 for why. Hierarchical
derivation of Ed25519 and X25519 keys from a seed after SLIP-0010, hardened only, `SeedDerivation`.

**Post-quantum** - ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and a hybrid
X25519+ML-KEM combiner for the transition period.

**Hashing** - SHA-2, SHA-3, BLAKE2b/BLAKE2s including keyed (MAC) mode, HMAC as one call
(`HmacExtensions`), file and object checksums.

**Secret sharing and PAKE** - Shamir's Secret Sharing, Feldman verifiable secret sharing, J-PAKE
and SRP-6a password-authenticated key exchange, AES key wrap, PKCS#11/HSM provider configuration.

**Deserialization** - the decryptors that rebuild Java objects read them through an
`ObjectInputFilter`: `PrivateKeyGenericDecryptor` and `GenericObjectDecryptor` admit only the classes
their caller names, `String` by default, and every stream is bounded in depth, references and size.
Callers that decrypt other types pass them to the constructors that take a class collection. Since
13.8; see the changelog for what that means when upgrading. A class outside the list is refused by
its name before a class loader is asked for it, since the stream binds each name to the listed class
itself; the releases before that change, which the changelog names, let the JDK load such a class
first and refused it afterwards.

**Utilities** - text obfuscation with rule maps, `PrintableText` to show a text from outside (a user
ID, a reason of a signature check) safely on one line, brute-force and wordlist processors for
password recovery, Google Maps URL signing.

The [capability matrix](docs/CRYPTO_CAPABILITIES.md) lists every one of these with the classes
involved, and, just as importantly, what is deliberately *not* implemented and why.

## Command-line interface

`mystic-crypt-<version>-all.jar` is a runnable uber-jar. From 14.2 on it is attached to the
[GitHub release](https://github.com/astrapi69/mystic-crypt/releases) with its signature; up to 14.1 it is on
Maven Central, beside the library:

```shell
java -jar mystic-crypt-14.2-all.jar --help
```

| Command | Description |
|---|---|
| `hash` | Hash a password with Argon2id or PBKDF2 and print the encoded hash |
| `verify` | Verify a password against an encoded hash (exit code 0 = match) |
| `keygen` | Generate a key pair and print or write it as PEM |
| `kem` | Run an ML-KEM or hybrid X25519+ML-KEM encapsulation between two parties |
| `checksum` | Compute the checksum of a file |
| `der2pem` | Convert a DER-encoded private key to PEM |
| `cert` | Create a self-signed X.509 certificate |
| `keystore` | Manage a PKCS12, JKS or JCEKS key store: list, create, add-keypair, import-cert, export-cert, delete |
| `sign` | Sign a file or stdin with an Ed25519, ML-DSA, SLH-DSA, RSA, ECDSA or DSA private key (PEM or DER) |
| `verify-signature` | Verify such a signature; exit code 0 = valid, 1 = invalid, 2 = error |
| `verify-openpgp` | Verify a detached OpenPGP signature (`<file>.asc`) over a file against a public key (`--key`) or a KEYS file (`--keys`); it says which key signed and whether the signature is binary or text, not whether to trust the key; exit code 0 = valid, 1 = not valid, 2 = error |
| `sign-openpgp` | Make a detached OpenPGP signature (`<file>.asc`, or `--signature`) over a file, or over each of several with one passphrase (`--in` more than once, each signature beside its file, every file looked for before the first is signed), with exactly the key named by its full fingerprint (`--key`), read from a secret key file as `gpg --armor --export-secret-subkeys` writes it (`--secret-key`) or straight from a GnuPG home (`--gnupg-home`), exactly one of the two; each signature is checked with the certificate's key before it is written; the passphrase comes from standard input (`--passphrase-stdin`) or a terminal, never an argument; exit code 0 = written, 1 = the key cannot sign, 2 = error |
| `obfuscate` / `disentangle` | Obfuscate text with a substitution map, and recover it |
| `encrypt` / `decrypt` | Encrypt a file or a text with a passphrase (AES-GCM, PBKDF2-HMAC-SHA256), and decrypt it again; `decrypt` also opens what the file encryption window of mystic-crypt-ui and the released `MCRYPT` layout wrote |
| `share` | Split a secret into shares and combine them back (Shamir secret sharing) |
| `keyx` | Exchange a shared secret with another person: `new` on the recipient's side, `send` on the sender's, `receive` back on the recipient's |
| `convert` | Say what a key or certificate file is, and convert it between PEM and DER or between PKCS#1 and PKCS#8 |
| `release-key` | Read the state of an OpenPGP release key in a GnuPG home: `release-key status [--home DIR] [--key FINGERPRINT] [--json]`: use, expiry, whether each secret part is there or offline, since when a key is revoked, and whether nothing it signed counts any more. Only reads; exit codes 0 read, 1 key not in the home, 2 home cannot be read. Make a new signing subkey for it: `release-key add-subkey --secret-key FILE --key FINGERPRINT --out FILE --expires DATE [--algorithm rsa4096\|ed25519]` binds the subkey with the primary key from its secret key file, the offline copy for one, and writes it into a new file of its own, in which the primary key is only a stub, for `gpg --import`; the subkey gets the primary key's passphrase, read from standard input (`--passphrase-stdin`) or a terminal; no file is overwritten and no GnuPG home is written to; exit codes 0 written, 1 the primary key cannot bind a subkey, 2 error. Extend the expiry of a subkey, one that has expired already too: `release-key extend-subkey --secret-key FILE --certificate FILE --subkey FINGERPRINT --expires DATE --out FILE` writes the public key with the later expiry into a new file for `gpg --import`; the subkey stays the same key, so a copy of its secret part goes on signing, but a secret key file that says the old expiry goes on saying it, until `copy-secret --certificate` copies it with the new one; exit codes 0 written, 1 the subkey cannot be extended, 2 error. Revoke a subkey: `release-key revoke-subkey --secret-key FILE --certificate FILE --subkey FINGERPRINT [--reason superseded\|compromised] --out FILE` writes the public key with the revocation into a new file for `gpg --import`; when another subkey has taken its place (`superseded`, the default) what it signed before still counts, when somebody else may have its secret part (`compromised`) nothing it ever signed does, and a subkey revoked for the first reason can still be revoked for the second; the primary key comes from its secret key file and the subkey from the public key, since the offline copy can be older than the subkey; exit codes 0 written, 1 the subkey cannot be revoked, 2 error. Copy single secret keys into a file of their own: `release-key copy-secret --secret-key FILE [--certificate FILE] --key FINGERPRINT [--key FINGERPRINT ...] --out FILE [--same-passphrase]` holds only the keys named, the primary key for an offline medium or one signing subkey for a build server, with a stub in the place of a primary key that is not named, under a passphrase of its own; with `--certificate`, the public key, the copy also says what that says of the keys, a later expiry for one; `--passphrase-stdin` reads the passphrase of the key from the first line of standard input and that of the copy from the second, a terminal asks for the new one twice; exit codes 0 written, 1 a named key cannot be copied, 2 error. Make the revocation certificate of the primary key, for the day its secret part is lost or somebody else has it: `release-key revocation-certificate --secret-key FILE --key FINGERPRINT --out FILE` writes it into a new file as `gpg --generate-revocation` does, with a colon in front of the block so that nobody imports it by accident; the key is not revoked by this; whoever imports the file without the colon ends the key for good, so it is kept apart from the key; exit codes 0 written, 1 the key cannot make one, 2 error. Write the public key a home holds into a new file: `release-key export-public [--home DIR] --key FINGERPRINT --out FILE`, as `gpg --armor --export` does; exit codes 0 written, 1 key not in the home, 2 error. Compare it with the copy others get: `release-key check-public [--home DIR] --key FINGERPRINT --published FILE` (`-` reads standard input, the answer of a key server for one) names every subkey the copy lacks, another expiry, a revocation it does not hold and a user ID it holds back; connects to nothing; exit codes 0 up to date, 1 it differs or the key is not in the home, 2 error |

Commands that take a passphrase, password or secret read it from standard input with their `-stdin`
option (`--password-stdin`, `--passphrase-stdin`, `--key-stdin`, `--secret-stdin`), or ask for it in a
terminal without echo. No command takes a secret as an argument, because an argument is visible to
every process on the machine and lands in shell history; 14.0 removed the options that did.

A command that reads a private key or a key store from a file says on standard error when other
accounts can read that file, with the command that changes it. It is a remark: the result, the exit
code and the file stay the same.

```shell
java -jar mystic-crypt-14.2-all.jar hash --password-stdin < password.txt
java -jar mystic-crypt-14.2-all.jar checksum --algorithm SHA-256 build.gradle
```

## Documentation

| Document | What it covers |
|---|---|
| [docs/CRYPTO_CAPABILITIES.md](docs/CRYPTO_CAPABILITIES.md) | Capability matrix: every algorithm, its class, and what is out of scope with reasons |
| [docs/TESTING.md](docs/TESTING.md) | Testing strategy, coverage and mutation numbers, and the defects the process caught |
| [docs/COVERAGE_EXCEPTIONS.md](docs/COVERAGE_EXCEPTIONS.md) | Every uncovered line and surviving mutant, with its reason |
| [docs/KEY_AGREEMENT_EVOLUTION.md](docs/KEY_AGREEMENT_EVOLUTION.md) | How key agreement got from book ciphers to the Double Ratchet |
| [Wiki](https://github.com/astrapi69/mystic-crypt/wiki) | Task-oriented guides |
| [Javadoc](http://www.javadoc.io/doc/io.github.astrapi69/mystic-crypt) | API reference |

This library is the top of a three-repository stack:
[crypt-api](https://github.com/astrapi69/crypt-api) (algorithm constants and interfaces), then
[crypt-data](https://github.com/astrapi69/crypt-data) (factories, readers/writers, models), then
**mystic-crypt** (the ready-to-use encryptors).

## Verifying the release signatures

The releases on Maven Central are signed with the OpenPGP key

```text
5B2F A6B1 1E29 8BC0 9287  F423 D8C4 0351 8C49 CA75
```

Since 13.6 they are signed by its signing subkey

```text
6D67 F844 2A6F CC96 BD7C  1B5E 9FCF 7C97 10E2 BD8D
```

valid until 2028-10-09. Earlier releases were signed by the primary key itself. The key, with the subkey, is on keyserver.ubuntu.com and keys.openpgp.org.

To check a download, fetch the key once, then verify the signature that lies next to each file on
Maven Central, and next to the runnable jar on the page of the GitHub release:

```sh
gpg --keyserver hkps://keys.openpgp.org --recv-keys 5B2FA6B11E298BC09287F423D8C403518C49CA75
gpg --verify mystic-crypt-13.6.jar.asc mystic-crypt-13.6.jar
```

gpg answers `Good signature` and prints the `Primary key fingerprint`, for a release signed by the
subkey also the `Subkey fingerprint`. Both have to be the ones above. The warning that the key "is
not certified with a trusted signature" only says that you have not marked the key as trusted in your
own keyring; the fingerprints are what to compare.

From 14.0 on the release tags of this repository are signed with the same subkey:

```sh
git verify-tag RELEASE-14.0
```

The answer and the fingerprints to compare are the same. The tags up to 13.17 carry no signature.

## Releasing

What a release consists of, in the order it is run:

1. **One pull request** with the CHANGELOG entry and `projectVersion` without `-SNAPSHOT`
   (`docs: changelog for X.Y, and the version that carries it`), the README's version set by
   `./gradlew syncReleaseVersion`, the full build green on it, with the test task forced
   (`./gradlew test --rerun`, then `./gradlew build`). For the fix of a security advisory that is
   not published yet, the entry carries one neutral SECURITY line and nothing else: no advisory
   id and no description of the defect or of its fix, for example "Fixes a security issue; its
   advisory follows once this release is on Maven Central." The id and the description appear
   first in the advisory itself (step 6).
2. **The docs describe this release**: the command table in this README, the feature list, and
   [docs/CRYPTO_CAPABILITIES.md](docs/CRYPTO_CAPABILITIES.md) show what the release contains, with
   nothing from an earlier cycle left out or added. Checked against `MysticCryptCli`, not from
   memory. The project page on `gh-pages` is not part of it: it follows the release (step 6).
3. **The consumers, against the candidate**: `./gradlew publishToMavenLocal`, then lethenon and
   mystic-crypt-ui built with `-PuseMavenLocal` and the version pointed at the candidate. The
   local candidate is deleted from `~/.m2` afterwards, so it cannot stand in for the published one.
4. **Tag the merge commit** with `./gradlew tagRelease`, which names it `RELEASE-X.Y` and signs it
   with the signing subkey of the releases, so the maintainer runs it where that subkey is and types its
   passphrase; without it there is no tag. `git verify-tag --raw RELEASE-X.Y` prints `VALIDSIG` followed
   by the fingerprint of that subkey (see [Verifying the release signatures](#verifying-the-release-signatures));
   `Good signature` alone does not say which subkey signed. Then push the tag.
   The publish workflow uploads to the Central Portal, where the maintainer releases it. A pushed tag
   is never moved or deleted; a failed run is fixed on the branch and re-run.
5. **Verify on Central**, with the artifacts downloaded inside the command that checks them: the
   jar, pom, `-sources.jar`, `-javadoc.jar`, and `gpg --verify` on the `.asc`.
6. **GitHub release** from the CHANGELOG entry, with `mystic-crypt-X.Y-all.jar` and its `.asc` from the
   artifact `runnable-jar` of the publish run (`gh run download <run-id> -n runnable-jar`), attached once
   `gpg --verify` names the signing subkey for them; and the project page on `gh-pages` in a pull
   request of its own against that branch, once the artifacts are verified on Central;
   `page-check.yml` checks it on the push to `gh-pages`. Where the release carries a security
   fix, its advisory is published first, as soon as the artifacts are verified. Only then does
   the text of the GitHub release name the advisory's id, and a pull request of its own against
   `develop` adds that id to the neutral line of the CHANGELOG and changes nothing else: the
   description stays in the advisory.
7. **`master` follows the release**: a fast-forward where `master` is an ancestor of the tag
   (`git push origin "RELEASE-X.Y^{}:master"`), otherwise a merge of the tag on `master`, never a
   force push. Afterwards `git diff RELEASE-X.Y master` is empty - `master` is always the latest
   release, nothing else.
8. **Open the next cycle**: `projectVersion` to the next `-SNAPSHOT`, and `apiBaselineVersion` to the
   release just made, so the compatibility gate compares against what is actually out.
9. **Bump drafts in the consumers** (RL-127): in every repository of the family that declares
   mystic-crypt, a draft pull request that raises it to the release and shows the build before and
   after it, so that a break shows the day the release appears; each is merged by RL-065, a runtime
   major in a session of its own.

`./gradlew build` runs `apiCompatibility` as part of `check`: it compares the public API with
release `apiBaselineVersion` from Maven Central and, within the same major version, fails on a
binary or source incompatible change unless a documented entry (element, reason, issue) in
`gradle/api-compatibility-exclusions.gradle` accepts it; a higher major only reports it.

**A security fix on its way to a release.** Until its advisory is published, nothing public says
that a change is the fix of an advisory, or describes the defect: not the branch name, not the
commit message, not the title or the body of the pull request, not a test plan and not the
CHANGELOG beyond the neutral line of step 1 (rules AG-032 and AG-117 of the
[rules this family is developed by](https://github.com/astrapi69/astrapi69/blob/main/rules/core/security.md)).
This holds whoever found the defect, the maintainer included ([SECURITY.md](SECURITY.md)). A fix
made in an advisory's private fork reaches a public branch as one squash commit with a neutral
message, because the commits of a pull request stay readable after it is merged. A patch release
cut from a branch of its own, as 13.11.1 was from `hotfix/13.11.1`, follows the same steps.
13.11.1 is also why this is written down: the pull request of its fix and its CHANGELOG entry
described the fix about two hours before the advisory was published (#337).

## Contributing

Pull requests are welcome, fork [astrapi69/mystic-crypt](https://github.com/astrapi69/mystic-crypt/fork)
and [open a PR](https://github.com/astrapi69/mystic-crypt/pull/new/develop) against `develop`.

Please add tests for your change. Measured 2027-01-01 at `5df3ae33`: 3533 tests, 99.90% line and
100% branch coverage, and a PIT mutation score of 99.6% (3029 of 3040 mutants; each survivor is
named in [docs/COVERAGE_EXCEPTIONS.md](docs/COVERAGE_EXCEPTIONS.md), the numbers are in
[docs/TESTING.md](docs/TESTING.md#numbers)). The [conventions for contributors](docs/TESTING.md#conventions-for-contributors)
describe what a good test looks like here, parameterized with records, a property assertion plus
the matching negative case, and never lowering those numbers.

```shell
./gradlew build            # tests + coverage + formatting check
./gradlew spotlessApply    # fix formatting
./gradlew pitest           # mutation testing (opt-in, minutes)
```

Versions follow [Semantic Versioning](https://semver.org): `<major>.<minor>.<patch>`.

Questions, bug reports and feature requests belong on the
[issues page](https://github.com/astrapi69/mystic-crypt/issues).

## Similar projects

- [Tink](https://github.com/tink-crypto/tink) - Google's misuse-resistant cryptography library
- [cryptacular](https://github.com/vt-middleware/cryptacular) - a friendly complement to the Bouncy Castle API
- [jasypt](http://www.jasypt.org/) - Java simplified encryption
- [Encryptor4j](https://github.com/martinwithaar/Encryptor4j) - strong encryption for Java, simplified
- [CogniCrypt](https://github.com/eclipse-cognicrypt/CogniCrypt) - Eclipse plugin that helps developers use Java crypto APIs correctly
- [curve25519](https://github.com/signalapp/curve25519-java) - Signal's Curve25519 implementation
- [Apache Shiro](https://github.com/apache/shiro) - security framework with authentication, authorization and cryptography
- [vault](https://github.com/hashicorp/vault) - secrets management and encryption as a service

## How this project is made

Most of mystic-crypt was written by its maintainer over many years, before there were AI tools;
since 2026 AI agents are used as a tool to modernize, maintain and secure it. What was added that
way, and what the maintainer decides: [How my projects are made](https://github.com/astrapi69/astrapi69/blob/main/AI_USAGE.md).

## License

MIT - see [LICENSE](LICENSE).

The runnable `-all` jar also carries the libraries it runs on, each under its own license. One of
them, [modjenesis](https://github.com/astrapi69/modjenesis), is a modified copy of
[Objenesis](https://github.com/easymock/objenesis), Copyright 2006-2022 Joe Walnes, Henri Tremblay
and Leonardo Mesquita, under the Apache License, Version 2.0. Its notice and the license are in the
jar under `META-INF/third-party/modjenesis/`.

## Support this project

If mystic-crypt is useful to you, a star on
[GitHub](https://github.com/astrapi69/mystic-crypt) helps others find it. Sharing it or reporting a
bug helps just as much.

If you would like to contribute financially, the channels are on the repository's Sponsor button,
which reads [.github/FUNDING.yml](.github/FUNDING.yml): GitHub Sponsors, Liberapay, Ko-fi and
PayPal.

## Credits

| | |
|---|---|
| [Maven Central](https://central.sonatype.com/artifact/io.github.astrapi69/mystic-crypt) | for hosting the artifacts of this open source project |
| [codecov.io](https://codecov.io) | for free code coverage reporting |
| [javadoc.io](http://www.javadoc.io) | for free javadoc hosting |
| [PIT](https://pitest.org/) | for mutation testing |

No animals were harmed in the making of this library.
