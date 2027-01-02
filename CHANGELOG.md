## Change log
----------------------

Version 14.2
---------------

A minor release: `release-key` extends the expiry of a subkey, revokes one somebody else may have, prepares the
revocation certificate of the primary key and compares the public key with the copy others get, all without gpg. A key
that gpg only imported signs from its home, and the runnable jar comes with the GitHub release instead of from Maven
Central. Everything 14.1 wrote is read as before.

SECURITY:

- Security fix; its advisory is published after this release (GHSA-fjg5-qr6j-mrjj).

ADDED:

- `release-key extend-subkey` gives a subkey a later expiry, without gpg, one that has expired already too: it reads the
  primary key from its secret key file and the subkey from the public key, and writes the public key with the new day
  into a new file, which `gpg --import` takes. The subkey stays the same key: a GnuPG home that has its secret part goes
  on signing once it has imported the file. A secret key file keeps the old expiry; `copy-secret --certificate` makes a
  copy of it with the new one. In the library it is `OpenPgpSubkeyExpiries.extend` (PR #502).
- `release-key revoke-subkey --reason compromised` revokes a subkey whose secret part somebody else may have. As before,
  it writes the public key with the revocation into a new file and changes nothing else: for whoever has imported that
  file, nothing the subkey ever signed counts any more. Without the option the reason stays "superseded", and a subkey
  revoked so can still be revoked as compromised, dated later than the first time, since gpg drops a revocation that is
  not. In the library it is `OpenPgpSubkeyRevocations.revoke` with a `SubkeyRevocationReason` (PR #504).
- `release-key revocation-certificate` makes the revocation certificate of a primary key from its secret key file, in the
  form gpg gives its own. In the library it is `OpenPgpRevocationCertificates.make` (PR #501).
- `release-key export-public` writes the public key of a GnuPG home into a new file, and `release-key check-public`
  compares the public key in the home with a copy others get, for example a file downloaded from a key server, and says
  which subkeys, expiries and revocations differ and which user IDs the copy lacks. In the library they are
  `PublicKeys.armored` and `PublicKeys.compare` (PR #500).
- `release-key copy-secret --certificate` makes a copy of a secret key that also says what the public key says of it, a
  later expiry for one; without it a copy says what the file with the secret keys said when it was written. In the
  library it is `OpenPgpSecretKeyCopies.copy` with the file of the public key (PR #503).

CHANGED:

- The runnable jar, `mystic-crypt-14.2-all.jar`, is attached to the GitHub release with its signature and is no longer on
  Maven Central; up to 14.1 it stays there. Whoever loads it from there, with the classifier `all` or as the variant
  `shadowRuntimeElements` of the Gradle metadata, changes the address (PR #494).
- The javadoc jar carries no web fonts and is 4 MB smaller (PR #495).
- The record `KeyState` has two components more, `revoked` and `revokedForEverythingSigned`, and
  `release-key status --json` two fields of the same names for each key. The constructor of 14.1 stays; a record pattern
  over its seven components does not compile any more (PR #497, PR #504).
- crypt-data 13.5 instead of 13.4. Its runtime dependencies are those of 13.4, so no other dependency moves with it
  (PR #508).
- test-results-complete 1.2 for the build (PR #508).

FIXED:

- Signing from a GnuPG home (`sign-openpgp --gnupg-home`, `OpenPgpSigner.signDetachedFromGnuPgHome`) also works with a
  key that `gpg --batch --import` has taken and gpg has not used itself yet; until 14.1 the right passphrase was refused
  as wrong. One imported under the old checksum of two octets is still refused, with that as the reason (PR #496).
- `release-key status`, `GnuPgHome.read` and `KeyState` say since when a key is revoked, and whether nothing it signed
  counts any more; until 14.1 a revoked key or subkey was shown like one in use (PR #497, PR #504).
- `verify-openpgp` no longer ends with an error when a primary key that can only encrypt stands twice in the file of
  public keys, and no longer refuses a good signature because a subkey or a user ID of its key stands there twice
  (PR #509).
- `verify-openpgp` and `release-key status` take a revocation made by a designated revoker into account when the
  revoker's public key is in the key file or in the home. When it is not in the key file, `verify-openpgp` does not
  accept a signature that revocation would rule out, and names the fingerprint that is missing. Signing and the commands
  that change a key do not look for such a revocation (PR #509).
- `GnuPgHome.certificateOf` gives the certificate as `gpg --export` writes it; until 14.1 it also held the trust packets
  of the key ring, which are gpg's own notes, and the signatures marked as local, which are not meant for others. The
  packets are copied as gpg keeps them (PR #498, PR #507).
- A primary key whose first user ID was revoked, an address that was given up, signs, gets and revokes subkeys and has
  its signatures accepted, as long as another user ID counts; once it has expired, it is refused as expired. Until 14.1
  `sign-openpgp`, `verify-openpgp`, `release-key add-subkey` and `release-key revoke-subkey` said that the key is revoked
  (PR #505, PR #509).

Version 14.1
---------------

A minor release: `release-key` makes a new signing subkey, revokes the one it takes the place of and copies single
secret keys into a file of their own, all without gpg. Everything 14.0 wrote is read as before.

ADDED:

- `release-key add-subkey` makes a new signing subkey for an OpenPGP release key, RSA 4096 or Ed25519, without gpg: it
  reads the primary key from its secret key file, the offline copy for one, and writes the subkey into a new file of its
  own, which `gpg --import` takes and in which the primary key is only a stub. In the library it is
  `OpenPgpSigningSubkeys.make` (PR #478).
- `release-key revoke-subkey` revokes a subkey that another one has taken the place of, without gpg: it reads the
  primary key from its secret key file and the subkey from the public key, and writes the public key with the revocation
  into a new file, which `gpg --import` takes. The reason is always "superseded", so what the subkey signed before still
  counts, and it is not for a subkey whose secret part somebody else may have. In the library it is
  `OpenPgpSubkeyRevocations.revokeSuperseded` (PR #481).
- `release-key copy-secret` copies single secret keys of a release key into a file of their own, without gpg: the
  primary key alone for an offline medium, or one signing subkey for a build server. The copy gets a passphrase of its
  own or, with `--same-passphrase`, the one of the key. A primary key that is not named is only a stub in the copy. In
  the library it is `OpenPgpSecretKeyCopies.copy` (PR #483).
- `OwnersFile.writeNew` writes a new file for its owner alone and refuses a name that is taken (PR #478).

CHANGED:

- The runtime dependency jobj-cloner is 3 instead of 2.1. It needs Java 25, as this library does, and
  `io.github.kostaskougios:cloning` and `org.objenesis:objenesis` leave the runtime class path;
  `io.github.astrapi69:modjenesis` 1.2 joins it (PR #484).
- The runnable `-all` jar and the README name the origin of modjenesis, which is a modified copy of Objenesis: its notice
  and the Apache License, Version 2.0, are in the jar under `META-INF/third-party/modjenesis/` (PR #489).
- `io.github.astrapi69:xml-base` is no longer a runtime dependency, since no class of this library uses it. A project
  that has it only through this library declares it itself (PR #486).
- japicmp 1.1.0 and PIT 1.31.1 for the build (PR #487).

FIXED:

- `keygen` makes Ed25519 and Ed448 keys; it refused both names as unknown, in every spelling (PR #473).
- `encrypt` and `decrypt` refuse `--in -` together with `--passphrase-stdin`, since both read standard input, and name
  `--passphrase-file` as the way to do it. Until now the message was that no passphrase was provided (PR #472).
- A command that asks for a secret in a terminal says that none was typed when the terminal is closed instead of
  answered; until now it failed with a message that did not name the cause (PR #483).
- `release-key status --medium` finds the copies named `release-key-secret.asc`, `release-key-primary-secret.asc`,
  `release-key-public.asc` and the like on an offline medium; it knew only names that start with the key id and said
  "0 key(s)" (PR #479).
- `sign-openpgp` says of a key file without any key in it, plain text for one, that it holds none; until now it said
  that the file held only public keys (PR #481).

Version 14.0
---------------

A major release: the public key encryption writes a binary envelope of its own instead of a Java-serialized object, no
command takes a secret as an argument any more, and what earlier releases deprecated for removal is gone. The entries
marked **Breaking** say what a caller has to change.

SECURITY:

- Security fixes; their advisories are published after this release (GHSA-5j32-45m9-432x, GHSA-mg47-494x-9hwq,
  GHSA-293c-4ccq-p56h, GHSA-257p-cmp5-rw4j).

ADDED:

- `Signatures.sign(String, PrivateKey, InputStream)` and `Signatures.verify(String, PublicKey, InputStream, byte[])`
  sign and verify a stream: RSA, EC (ECDSA) and DSA read it in blocks of 8 KiB, Ed25519, ML-DSA and SLH-DSA read it
  whole, since their providers take the whole message (#384, PR #406).
- `SecretCopies.watch(Consumer<Object>)` lets a test outside the library watch: until the `SecretCopies.Watch` handle
  it returns is closed, every copy a `SecretCopies` of the current thread held is shown to the watcher when that
  holder closes, already overwritten. A consumer that routes its own copies of secret material through `SecretCopies`
  can so assert from its own tests that each one was overwritten, without a second parameter in its methods. Blocks
  nest, a handle is closed in the reverse order it was opened and on the thread that opened it, and the watcher never
  sees a secret (#416, PR #418).
- `SeedDerivation.Node` is an `AutoCloseable`: `close()` overwrites the private key and the chain code the node holds,
  and a closed node refuses `privateKey()` and `chainCode()` with an `IllegalStateException` instead of handing out
  zeros. A caller that keeps a node without closing it compiles and behaves as before (#422, PR #423).
- `PassphraseFileFormat.seal(byte[], char[])` seals content with a passphrase in `MCFILE`, the one format the family
  writes, and `encrypt` seals through it. Every `decrypt` since `MCFILE` reads what it writes; `MCFILE1`, which the file
  encryption window of mystic-crypt-ui wrote, and `MCRYPT` stay readable through `open` and are not written. The
  passphrase is read and left as it was; an empty or null one is refused (astrapi69/mystic-crypt-ui#983, PR #424).
- A command that reads a private key or a key store says on standard error when other accounts can read the file, with
  the command that changes it: `warning: other accounts can read 'keys.p12' (rw-r--r--); to keep it to yourself run:
  chmod 600 'keys.p12'`. It is a remark: standard output, the exit code and the file stay the same. It is given by
  `keystore`, `sign`, `sign-openpgp --secret-key`, `keyx receive`, and by `convert` and `der2pem` for a private key; not
  for a pipe, and not where the file system has no POSIX permissions (PR #466).
- `SourceFiles.refuseAsTarget(File, File)` in `io.github.astrapi69.mystic.crypt.io` refuses a target that is the file to
  read, also under another name (PR #465).
- `DecryptedFiles.replace(File, byte[])`, `OwnersFile.write(Path, byte[])` and `OwnersFile.update(Path, byte[])` in the
  same package write a decrypted file and files that belong to the user alone, such as a private key; their Javadoc says
  how each treats a file that is there (PR #461, PR #464).
- `EncryptedFiles.write(File, EncryptedFiles.Content)` in the same package writes an encrypted file beside its target
  first and moves it onto the target once it is complete (PR #469).

CHANGED:

- **Breaking:** `PublicKeyEncryptor` writes a binary key envelope instead of a Java-serialized `AesRsaCryptModel`: magic
  `MCKE`, a version, the key transport, the content cipher, the lengths, the encrypted content key, the nonce and the
  ciphertext, the header authenticated by the content cipher. The key transport is RSA-OAEP with SHA-1 (1) or SHA-256
  (2), each with MGF1 over the same hash and its parameters set by the envelope, not by the provider; the content cipher
  is AES/GCM/NoPadding (1) or ChaCha20-Poly1305 (2). An earlier release cannot read an envelope that 14.0 wrote, so
  data written under 14.0 does not go back to 13.x. The encryptor refuses any other content cipher, the bare `AES` of
  the releases up to 9 among them, and any other padding. `PrivateKeyDecryptor` reads the serialized envelope of the
  releases before, `AES` content included, for input that starts with the stream magic `AC ED` and nothing else (#343,
  PR #414).
- **Breaking:** `PrivateKeyDecryptor` reads that serialized envelope only when its cipher was created with a
  transformation of RSA, a mode and an OAEP padding, of whatever digest. A decryptor set to another transformation
  refuses it and names the transformation it is set to. An envelope whose content key was encrypted under another
  padding opens with the release that wrote it. The binary envelope names its key transport and is not affected
  (PR #460).
- **Breaking:** `FileDecryptor`, `PBEFileDecryptor` and `PasswordFileDecryptor` write the decrypted file into a new file
  in the directory of the target, named a dot, sixteen hex digits and `.partial`, and move it onto the target in one
  step once the decryption succeeded. The directory has to allow creating a file. The result has the permissions
  `rw-------`, also when it replaces a file that had others; on Windows it gets the access control list of the
  directory. A decryption that fails leaves a file that was there before as it was; until now that file was lost. A
  pipe or a device is refused as the target; up to 13.17 the content went into it (PR #461, PR #468).
- **Breaking:** `FileEncryptor`, `PBEFileEncryptor`, `PasswordFileEncryptor` and `GenericObjectEncryptor` write the
  encrypted file the same way, so the directory of the target has to allow creating a file. An encryption that fails
  leaves a file that was there before as it was; until now that file was cut short. The encrypted file belongs to the
  user and has the group and the permissions of any new file, and where it replaces a file, no permission that file did
  not have; until now it kept the owner, the group and the permissions. A pipe or a device is refused as the target; up
  to 13.17 the content went into it (PR #469, PR #470).
- **Breaking:** the commands create private keys, shares, decrypted files and key stores with the permissions
  `rw-------`. A file that is there loses the permissions of its group and of all others when a private key, a share or
  a decrypted file goes into it, and one that is read-only or belongs to another user is refused. A key store that is
  changed keeps its owner, its group and its permissions. `der2pem` prints a key without writing a file in between.
  On Windows a file gets the access control list of its directory, as before (PR #464).
- The commands read a passphrase from standard input or from a passphrase file without making a `String` of it, and
  overwrite every buffer it went through. `hash`, `verify`, `keystore`, `checksum` and `share split` still turn it into
  one, because the call behind them takes one (PR #452).
- `sign` and `verify-signature` read an RSA, EC or DSA input, a file or standard input, in blocks and take an input of
  any size; for Ed25519, ML-DSA and SLH-DSA the limit of 13.15 stays, and each command's `--help` says which algorithms
  have none. The description of `verify-signature` names RSA, ECDSA and DSA, which it has always verified (#384,
  PR #406).
- `FileEncryptor`, `PBEFileEncryptor`, `PasswordFileEncryptor` and their decryptors copy a file through the cipher in
  blocks; until now they made one call for every byte. The bytes written are the same (PR #432).
- `SeedDerivation.derive` overwrites what it computes on the way: each HMAC digest, each child's input, which holds its
  parent's key, and every node above the one it returns; `keyPairOf` closes the node it takes the key from. A path
  with a negative index is refused before anything is computed. Out of reach stay the copies the JDK makes inside
  `Mac`, `SecretKeySpec` and the key specs (#422, PR #423).
- The release tag is signed with the release key, the one that signs the artifacts on Maven Central: `git verify-tag
  RELEASE-14.0` checks it once the key is imported, see "Verifying the release signatures" in the README. The tags up to
  13.17 are not signed (PR #451).
- crypt-data 13.4 instead of 13.3.2. The family libraries and Bouncy Castle, commons-lang3 and guava it moves to are
  the versions this library already declared, so no other dependency moves with it (PR #419).
- Gradle 9.9.4, japicmp 1.0.0, test-results-complete 1.1 and version-catalog-update 1.1.3 for the build (PR #442).

FIXED:

- `encrypt(File)` of `FileEncryptor`, `PBEFileEncryptor` and `PasswordFileEncryptor`, and `decrypt(File)` of their
  decryptors, could destroy a file when the object was made without a target file (PR #465):
  - `encrypt(File)` of a file that already ends with `.enc`, or with the extension given to `PBEFileEncryptor`: the file
    was its own target, was emptied before it was read, and the call ended without an error. `decrypt(File)` of a file
    that ends with `.decrypted` wrote onto itself the same way. Now both are refused with an `IllegalArgumentException`,
    also for a target that was given, and the file stays as it is. Since 5.0.0 for `FileEncryptor` and `FileDecryptor`,
    since 7.7 for the other four.
  - A second call on the same object wrote onto the result of the first one, since the first name was kept. Now every
    file gets a result of its own. Since the same releases.
  - `PasswordFileEncryptor.encrypt(File)` of a file that is not there emptied an existing encrypted file. Since 10.1.
  - The commands `encrypt` and `decrypt` do not use these classes.
- `keygen --format pkcs1` and `convert --to pkcs1` refuse an RSASSA-PSS key with exit code 2 and write nothing, as
  they do for every key without a PKCS#1 form. Until now they wrote it under `RSA PRIVATE KEY`, which reads back as a
  plain RSA key: PKCS#1 holds only the RSA numbers. Ask for `pkcs8`, or leave the format out (PR #463).
- The readers of serialized data (`FilteredDeserialization`, through it `PrivateKeyDecryptor`,
  `PrivateKeyGenericDecryptor` and `GenericObjectDecryptor`) refuse a type outside the allow-list before a class loader
  is asked for it; until now the JDK loaded the class first and the filter refused it afterwards. A type that does not
  exist is refused with an `InvalidClassException` instead of ending in a `ClassNotFoundException`, and `allowing()`
  refuses a list with two classes of one name (#343, PR #410).
- A serialized null: `FilteredDeserialization.deserialize` refuses it with an `InvalidObjectException` instead of a
  `NullPointerException`; `PrivateKeyGenericDecryptor.decrypt` reads an encrypted null back as null again, as the
  releases 8 to 13.7 did; `PrivateKeyDecryptor.decrypt` refuses a stream that holds null in the place of the envelope or
  of one of its parts with an `InvalidObjectException` that names the part (PR #413).
- `FilteredDeserialization.deserialize` refuses a stream that holds a value of another type than the field it stands
  for with an `InvalidObjectException` that keeps the `ClassCastException` as its cause. Until now the
  `ClassCastException` reached the caller: `PrivateKeyDecryptor.decrypt` ended in it for a legacy envelope with a
  string or another envelope in the place of one of its two byte arrays, although its Javadoc names an `IOException`
  for such bytes (PR #420).
- `PublicKeyEncryptor.encrypt` encrypts whatever operation mode the symmetric key model names: up to 13.17 it
  initialized the content cipher with that mode, so a model built without one, or one that named `DECRYPT_MODE`,
  `WRAP_MODE` or `UNWRAP_MODE`, made every call fail with an exception that did not say why (PR #415).
- A keybox of a GnuPG home that is damaged, cut off or half written ends in an `IOException` that names the file and
  keeps the cause, in `GnuPgHome.read`, `certificateOf` and `secretKeyFileOf`; until now Bouncy Castle's parser threw
  an unchecked exception through all three. `release-key status` and `sign-openpgp` print that text, with exit code 2
  as before (#440, PR #449).
- When a file changes between the two passes in which `OpenPgpSigner` signs it and checks the signature, the answer is
  an `IOException` that says so, and `sign-openpgp` ends in exit code 2; until now the refusal blamed the key, with
  exit code 1. No signature was or is written in that case (PR #450).

REMOVED:

- **Breaking:** no command of the command line takes a secret as an argument any more; the options deprecated in 13.9
  are removed. `checksum --key` gives way to `--key-stdin`; `encrypt` and `decrypt` `-p`/`--passphrase` to
  `--passphrase-stdin` or `--passphrase-file`; `hash --password` and `verify --password` to `--password-stdin`;
  `keystore -p`/`--password` to `--password-stdin`; `share split --secret` to `--secret-stdin`. Without one of these
  the command asks in a terminal. A removed option ends in exit code 2, and the message names the option but not the
  value given with it (#455, PR #458).
- **Breaking:** `ObfuscatorExtensions.disentangle(List<KeyValuePair<Character, ObfuscationOperationRule<Character,
  Character>>>, String)`, deprecated for removal since 13.10. Use `disentangle(Map, String)`, with
  `KeyValuePair.toMap(rules)` where a list of pairs is at hand. With it the last use of the archived silly-bean library
  goes: the library no longer depends on it, and the module no longer `requires transitive
  io.github.astrapisixtynine.silly.bean`; a consumer that uses silly-bean's types declares it itself (#278, PR #386).
- **Breaking:** `ObfuscatorExtensions.inverse(BiMap)` and `ObfuscatorExtensions.disentangleImproved(BiMap, String)`,
  deprecated for removal since 13.15. `inverse(BiMap)` cannot invert a chain of rules, and `disentangleImproved` was
  its only use. Use `disentangle(BiMap, String)`, which reverses the rules without inverting them and handles chains
  (#295, PR #409).
- **Breaking:** `io.github.astrapi69.mystic.crypt.ssl.KeyStoreExtensions`, a deprecated copy of crypt-data's
  `io.github.astrapi69.crypt.data.key.KeyStoreExtensions` with the same ten methods. Use crypt-data's class, whose
  methods have the same names; no consumer in the family used the copy (#456, PR #457).

Version 13.17
---------------

A minor release, cut from 13.16: `sign-openpgp` signs several files with one passphrase, and the three file decryptors
refuse a file whose padding the cipher refuses instead of returning it without its last block. Nothing of the 14.0
development line is in it.

SECURITY:

- Fixes a security issue; its advisory follows once this release is on Maven Central (GHSA-9x9x-cg77-4wr9).

ADDED:

- `sign-openpgp` signs several files with one passphrase: `--in` may be given more than once, each signature is written
  beside its file (`<file>.asc`) and a line is printed for each in the order given. Every file is looked for before the
  first is signed, and a passphrase that does not open the key is found at the first file, so neither leaves a partial
  set; `--signature` names one signature and takes one `--in` (exit code 2 otherwise) (PR #438).
- `DecryptedFiles.write(InputStream, Cipher, File, File)` in `io.github.astrapi69.mystic.crypt.io`: writes the
  decryption of a file and fails when the cipher refuses it, deleting the partial output (PR #435).

CHANGED:

- The runtime dependency jackson-databind is 2.23.1 instead of 2.23.0, the first 2.23 release with the fixes of the
  three advisories FasterXML published for it on 2026-12-14; the library only writes JSON trees with it (PR #441).

FIXED:

- `FileDecryptor`, `PBEFileDecryptor` and `PasswordFileDecryptor` refuse a file whose padding the cipher refuses, a
  wrong key or password or a damaged file, with an `IOException` that names the file and carries the cipher's
  exception, and leave no decrypted file behind. Before, the JDK's `CipherOutputStream.close()` swallowed the
  `BadPaddingException`, the decryption ended without an error with every block but the last, and `PBEFileDecryptor`
  told to delete the encrypted file deleted it, so only what the wrong key made of it was left (PR #435).
- `OpenPgpSigner` and `sign-openpgp` write a signature whose name has up to 255 bytes, where a name of more than 247
  bytes used to fail: the file the signature is written to first now has a short random name of its own in the
  signature's directory. A text that is not ASCII is refused before any file is created, where it used to be written
  with replacement characters (PR #443).

Version 13.16
---------------

A minor release, cut from 13.15: `sign-openpgp` and `OpenPgpSigner` make a detached OpenPGP signature over a file with
exactly the key named by its fingerprint, read from an exported secret key file or straight from a GnuPG home, and check
every signature with the certificate's key before it is written; a key file of a GnuPG home whose values gpg wrote as
quoted strings is now read. Nothing of the 14.0 development line is in it.

ADDED:

- `sign-openpgp` and `OpenPgpSigner.signDetached(...)` in the new package `io.github.astrapi69.mystic.crypt.openpgp.signing`:
  make an armored detached OpenPGP signature (`<file>.asc`, or `--signature`) over a file with exactly the key named by
  its full fingerprint (`--key`), as `gpg --local-user '<fingerprint>!'` does, read from a secret key file as
  `gpg --armor --export-secret-subkeys` writes it (`--secret-key`). The passphrase comes from standard input
  (`--passphrase-stdin`) or a terminal, never from an argument. A key that cannot sign is refused with the reason,
  never replaced by another key of the same certificate: expired, revoked, not bound, not marked for signing, weaker
  than Bouncy Castle's OpenPGP policy accepts (for example RSA below 2000 bits), a primary key that is expired or
  revoked, a stub whose secret part lies elsewhere, a wrong passphrase. Exit code 0 = written, 1 = the key cannot sign,
  2 = error. The answer `OpenPgpSignatureMade` names the certificate, the signing key and the creation time (#426,
  PR #427).
- `sign-openpgp --gnupg-home` and `OpenPgpSigner.signDetachedFromGnuPgHome(...)`: take the key straight from a GnuPG
  home, the certificate from `pubring.kbx` and the secret part from `private-keys-v1.d`, with both protections gpg
  writes (`openpgp-s2k3-ocb-aes` and `openpgp-s2k3-sha1-aes-cbc`) and an unprotected key; nothing is exported and gpg is
  not run. `--secret-key` and `--gnupg-home` exclude each other, one of them is required. Ed25519 keys as gpg writes
  them open too: Bouncy Castle 1.87 compares the curve identifiers, not only the points, reported upstream as
  bcgit/bc-java#2627. Every signature, from either source, is checked with the certificate's key before it is written:
  a secret part that does not belong to the certificate is refused and no `.asc` is written. New lookups
  `GnuPgHome.certificateOf(Path, String)` and `GnuPgHome.secretKeyFileOf(Path, String)` (#426, PR #428).
- `KeyFileExpression.canonicalOf(byte[])` in `io.github.astrapi69.mystic.crypt.gnupg`: the key of a key file of
  `private-keys-v1.d` as a canonical S-expression, read as gpg writes it, its quoted strings decoded (#426, PR #428).

FIXED:

- `release-key status` (`GnuPgHome.read`) and signing from a GnuPG home read a key file whose values gpg wrote as
  quoted strings, as it does for a salt, a nonce or an Ed25519 point whose bytes happen to be printable. Before, such
  an Ed25519 key was reported as `UNKNOWN` by `release-key status`, and opening such a key for signing failed: Bouncy
  Castle 1.87 keeps a quoted string as text and does not decode its escapes, reported upstream as bcgit/bc-java#2628
  (#426, PR #428).

Version 13.15
---------------

A minor release: `PrintableText.neutralize` shows a text from outside safely on one line; the command line refuses an
input larger than the heap allows before reading it, with exit code 2 instead of an `OutOfMemoryError`, and `checksum`
reads its file in blocks, so a file of any size gets its digest; `ObfuscatorExtensions.inverse(BiMap)` and
`ObfuscatorExtensions.disentangleImproved(BiMap, String)` are deprecated for removal in 14.0.

ADDED:

- `PrintableText.neutralize(String)` in the new package `io.github.astrapi69.mystic.crypt.text`: shows a text from
  outside, such as a user ID or the reason of an OpenPGP signature check, safely on one line, with `?` for every control
  character, format character (the bidirectional overrides among them) and line or paragraph separator. The command
  line uses the same replacement, and the javadoc of `OpenPgpSignatureCheck` names the components that need it (#402,
  PR #404).

CHANGED:

- build only: PIT 1.30.2 instead of 1.30.1 (PR #391).

DEPRECATED:

- `ObfuscatorExtensions.inverse(BiMap)` and `ObfuscatorExtensions.disentangleImproved(BiMap, String)` are deprecated for
  removal and are removed in 14.0. `inverse(BiMap)` cannot invert a chain of rules, one whose replacement character is
  another rule's character, and throws an `IllegalArgumentException` for one (#295). Use instead:
  - for `disentangleImproved(BiMap, String)`: `disentangle(BiMap, String)`, which handles chains;
  - for `inverse(BiMap)`: `disentangle(BiMap, String)` as well, which reverses the rules without inverting them; its
    only use was `disentangleImproved` (PR #405).

FIXED:

- `cert --critical` refuses a name that is none of `basic-constraints`, `key-usage` and `san`, with the value and the
  three that exist, exit code 2 and no certificate written; before, a mistyped name was ignored and the certificate was
  written with nothing marked critical. Names are trimmed and compared case-insensitively (#377).
- `cert --help` shows again that `--key-usage` and `--critical` take a comma separated list; parsing is unchanged
  (#376).
- `checksum` reads its file in blocks of 8 KiB, so a file of any size gets its digest or keyed digest; before, it read
  the whole file into memory, and a file larger than the heap ended with an `OutOfMemoryError` and exit code 1 (#378,
  PR #383).
- `encrypt`, `decrypt`, `sign`, `verify-signature`, `share split` and `convert` refuse an input larger than the heap
  allows before reading it, with exit code 2 and one line naming the size and the limit (the smaller of the largest
  array and an eighth of the maximum heap); before, such an input ended in an `OutOfMemoryError` with a stack trace and
  exit code 1, and one over 2 GiB did so on any heap. `share split` refuses a file over 65534 bytes, the bound of Bouncy
  Castle's splitter, before reading it, and each command's `--help` names its limit. Text read from standard input by
  `encrypt`, `decrypt`, `obfuscate` and `disentangle` goes through the same limit (#378, PR #393).
- `keyx send` and `keyx receive` (their key, handshake and message files and a message from standard input) and
  `share combine` (its `--file`) refuse an input larger than the same limit before reading it, and their `--help`
  names it. The first line of `--passphrase-file` and every secret given with a `--...-stdin` flag are read up to the
  first line end and refused once that line holds more than the limit; a large passphrase file with a short first
  line is still read. Before, each of them ended in an `OutOfMemoryError` with a stack trace and exit code 1 on an
  input larger than the heap (#378, PR #396).
- `release-key status` recognizes a secret key file of a GnuPG home that is written in the canonical S-expression form;
  before, its key was reported as `UNKNOWN` instead of its state, for example `OFFLINE` (#256, PR #385).

Version 13.14
---------------

A minor release: the command line takes every argument as it is written, reads no argument files any more and splits
the values of `cert --key-usage`, `cert --critical` and every `--rule` itself; `MysticCryptCli.harden` sets up a
command line that a consumer builds around `MysticCryptCli` the same way.

SECURITY:

- Fixes two security issues; their advisories follow once this release is on Maven Central (GHSA-frqm-98qr-67jw,
  GHSA-vm3w-xf28-mwg6).

ADDED:

- `MysticCryptCli.harden(CommandLine)` sets up a command line that a consumer builds around `MysticCryptCli` to answer
  as `mystic-crypt` does: a parse error through the new `MysticCryptCli.answerParseError`, a failure no subcommand
  handles through `answerFailure`, and every argument taken as it is written. Call it on the root command line once
  its own subcommands are added.

CHANGED:

- the command line reads no argument files any more: an argument that starts with `@` is taken as it is written,
  `@@NAME` included, which picocli shortened to `@NAME`. Pass the arguments themselves, for example through `xargs`.
- `obfuscate` and `disentangle` split each `--rule` at its first `=` themselves; a rule that names no single character
  before the `=` is a parse error with the usage help, `a rule names one character before '=', as in a=x, but named
  '...'`, exit code 2 as before.

FIXED:

- `cert --key-usage ,` (commas only) names no key usage in its confirmation; it named an empty one, `()`.

Version 13.13
---------------

A minor release: the check of a detached OpenPGP signature, in the library as `OpenPgpSignatures.verifyDetached` and
on the command line as `verify-openpgp`; the runtime dependencies guava 33.8.0-jre, commons-lang3 3.22.0,
jackson-databind 2.23.0 and file-worker 21.1, the last with a stricter reading of text files; and `release-key status`
says `expires unknown` for a key it could not read.

SECURITY:

- Fixes a security issue; its advisory follows once this release is on Maven Central (GHSA-qmg9-6hvp-3942).

ADDED:

- the package `io.github.astrapi69.mystic.crypt.openpgp`: `OpenPgpSignatures.verifyDetached` checks a detached
  OpenPGP signature over a file (`<file>.asc`) against a public key or a KEYS file and answers with an
  `OpenPgpSignatureCheck`: valid or not and why, the kind of the signature (`OpenPgpSignatureKind`: binary, text, or
  not a signature over a file), the fingerprints of the signer's primary key and of the key that signed, the user IDs
  and the creation time. A valid text signature does not cover line endings, so it does not say that the file is byte
  for byte the signed one; the kind is there so that a caller can tell. Whether the signature counts (its key bound,
  not expired, not revoked and marked for signing when it signed; a hash algorithm and a key the policy accepts) is
  judged by Bouncy Castle's OpenPGP implementation and its default policy: a key revoked as compromised, or without a
  reason, counts for no signature, also not for an earlier one; a key revoked as superseded or retired still counts
  for signatures made before the revocation (RFC 9580, section 5.2.3.31). Valid is not trusted: which key to believe
  is the caller's choice of the key file (#345)
- the command `mystic-crypt verify-openpgp --in <file> --signature <file.asc> (--key <key.asc> | --keys <KEYS>)`:
  exit code 0 valid, 1 not valid with the reason on one line, 2 when the check could not be made; the line of a valid
  signature names the signer's primary key, the subkey when one signed, the key's user IDs, the creation time in UTC
  and the kind of the signature, for example "a binary signature" or "a text signature, which does not cover line
  endings" (#345)

CHANGED:

- the runtime dependency guava is 33.8.0-jre instead of 33.7.2-jre, an `api` dependency, so it reaches a consumer's
  compile classpath (#353)
- the runtime dependency commons-lang3 is 3.22.0 instead of 3.21.0 (#353)
- the runtime dependency jackson-databind is 2.23.0 instead of 2.22.4 (#353)
- the runtime dependency file-worker is 21.1 instead of 19.1 (#353), two majors on (BREAKING in its 20.0 and 21.0).
  This library calls `ReadFileExtensions.fromFile` and `DeleteFileExtensions.delete` of it, and `fromFile` now
  decodes strictly: `CryptObjectDecoratorExtensions.decorateFile` and `undecorateFile` throw a
  `MalformedInputException` (an `IOException`) for a file that is not valid UTF-8, where 13.12 went on with U+FFFD in
  place of the invalid bytes. **Note:** file-worker 21.1 declares silly-io 5.0 and silly-strings 10, both majors,
  where 19.1 declared 3.6 and 9.2; a project that uses one of them itself reads their BREAKING sections

FIXED:

- `release-key status --medium` ended the line of a key none of whose copies could be read with `expires never`,
  beside `(unreadable)` in place of the fingerprint. No expiry was read of such a key, so the line now ends with
  `expires unknown`; a key that was read and has no expiry still says `never`. `--json` is unchanged: `expires` is
  null for both, and the empty `fingerprint` tells them apart (PR #355, astrapi69/mystic-crypt-ui#642)

Version 13.12
---------------

A minor release: `release-key status` reads the offline media of a key, `MysticCryptCli.answerFailure` becomes
public API, and the runtime dependencies move to jobj-core 10.0, crypt-data 13.3.2 and Bouncy Castle 1.87, the last
with the security fixes its release notes name.

ADDED:

- `release-key status --medium DIR`, given more than once for several media, reads the folder of an offline medium:
  which of `<keyid>-secret.asc`, `<keyid>-public.asc`, `<keyid>-revoke.asc` and `ownertrust.txt` are there, whether
  the secret copy holds the primary key's secret part or only a stub, whether the revocation certificate verifies
  against the primary key, and when the key expires; readable and under `media` in `--json`. It reads only, with
  Bouncy Castle's readers and never with a passphrase; a medium that cannot be read exits with 2. In the API:
  `gnupg.OfflineMedium.read(folder)` (PR #344, astrapi69/mystic-crypt-ui#642)
- `MysticCryptCli.answerFailure` is public, so a consumer that builds its own command line around the root command
  answers an unhandled failure with one `error:` line and exit code 2, as `mystic-crypt` does (#341). Its parameters
  are picocli's `CommandLine` and `CommandLine.ParseResult`, so the module requires `info.picocli` transitively: a
  consumer module reads picocli through this one

CHANGED:

- the runtime dependency Bouncy Castle (bcprov, bcpkix, bcpg) is 1.87 instead of 1.86 (#347), with the fixes of
  CVE-2026-103605 (the PBES1 and PKCS#12 PBE iteration count honoured unbounded) and CVE-2026-103607 (an OpenPGP key
  merge that discarded a genuine revocation) among the twelve its release notes name. **Note:** its PKCS12 keystore
  writes with 300,000 PBE iterations (600,000 for the MAC) by default instead of 600,000
- the runtime dependency crypt-data is 13.3.2 instead of 13.3.1 (#346): its reader of password protected key files in
  DER form checks the iteration count a file names against one bound before it derives a key
- the runtime dependency jobj-core is 10.0 instead of 9.1 (#332). jobj-core 10.0 needs Java 25, as this library does,
  removes twelve types and changes the answers of seven methods (its CHANGELOG, BREAKING CHANGES); mystic-crypt calls
  `Check.get().notNull`, `notEmpty` and `Argument.notEmpty`, whose signatures are the same, and links against none of
  the removed types or changed methods. **Note:** a project that gets jobj-core through mystic-crypt and uses one of
  those types or methods itself reads the BREAKING CHANGES of jobj-core 10.0

Version 13.11.1
---------------

A patch release of 13.11 with one change: the readers of the passphrase-sealed formats check the iteration count a
header records against one bound before they derive a key. Nothing else changes from 13.11.

FIXED:

- the readers of the passphrase-sealed formats check the iteration count a header records against one bound,
  `PassphraseEnvelope.MAXIMUM_ITERATIONS` (2 000 000), before they derive a key: `PassphraseEnvelope.decrypt`,
  `PassphraseCryptor.decrypt` and `PassphraseFileFormat.open`. A count of 0, a negative count or one above it is
  refused as not this format (`IllegalArgumentException`, exit 2 on the command line), and `seal` refuses to write
  one. Every file a released writer produced records 600 000 and keeps opening. A writer above the bound needs a new
  format version (GHSA-m42j-97pf-6mc7)

Version 13.11
-------------

The release with one reader for the three formats a file sealed with a passphrase comes in, so that `decrypt` opens
what the file encryption window of mystic-crypt-ui writes, whose `encrypt` refuses a passphrase that protects
nothing, and whose javadoc jar builds the same bytes on every machine; crypt-data 13.3.1 and silly-collection 30.0
come along.

ADDED:

- `PassphraseFileFormat` names the three formats a file sealed with a passphrase comes in across this family -
  `MCFILE` (`encrypt` since #160), `MCFILE1` (the file encryption window of mystic-crypt-ui) and `MCRYPT` (the released
  `PassphraseCryptor` layout) - and `open(byte[], char[])` opens any of them, telling them apart by the header, and
  leaves the caller's passphrase array as it was. Content in none of them, or cut short, is an
  `IllegalArgumentException`; a wrong passphrase or altered data is a `SecurityException`, as `PassphraseEnvelope`
  and `PassphraseCryptor` already throw it. It writes nothing; which format both sides write is a decision of its
  own (#306, astrapi69/mystic-crypt-ui#877)

CHANGED:

- encrypting refuses a passphrase that protects nothing: `PassphraseEnvelope.encrypt` and `PassphraseCryptor.encrypt`
  throw an `IllegalArgumentException` for an empty passphrase and a `NullPointerException` for null, which the key
  derivation used to take as the empty one, and `encrypt` on the command line answers an empty line on standard
  input, or Enter alone at the prompt, with exit code 2 instead of sealing a file that opens for anybody. A caller
  that passed an empty or null passphrase now gets the exception; opening with the empty passphrase still works,
  so what an earlier release sealed under it opens, and only null is refused there (#314)
- what consumers inherit from this release: crypt-data 13.3.1, whose `AnyKeyFileReader` reads the PEM public keys of
  ML-DSA-44, ML-DSA-87 and every SLH-DSA parameter set and whose `PrivateKeyReader` no longer writes a stack trace for
  every algorithm it tries (crypt-data#141, crypt-data#144, PR #313); and silly-collection 30.0 instead of 29.1, a
  major of the family: its `MapFactory` takes `Map.Entry` where it took silly-bean's `KeyValuePair`, and it no longer
  brings silly-bean, which this library declares itself (4.0, an `api` dependency); this library calls none of the
  changed methods (PR #317). Build and test only: the versions plugin 0.67.0, silly-io 5.0 and silly-strings 10 for
  the tests (PR #308). The next versions of Bouncy Castle, PIT, Spotless, Guava, commons-lang3, jackson-databind and
  japicmp reached Maven Central or the Plugin Portal, and Gradle 9.9.1 its distribution server, less than fourteen
  days before this cut and follow with the next cycle; file-worker 21.0 is a runtime major and gets a session of its
  own
- build only: the javadoc jar builds the same bytes whatever the machine's language, so the published one can be
  verified byte for byte against a local build like the other four artifacts (PR #304); a javadoc warning fails the
  build, and `check` runs the javadoc (PR #305); the project page is checked by `page-check.yml` on every push to
  gh-pages, after the release, instead of in the pull request run, where it still named the previous release
  (PR #303); `make` runs with the environment's JDK where the pinned one is not installed (PR #311), and
  `.sdkmanrc` names that JDK (PR #316), which moves from the 25 GA build to Temurin 25.0.5, the JDK CI already built
  13.10 with (PR #318), and which every CI workflow now reads from `.sdkmanrc` as well (PR #322); tests only: a
  failed GnuPG test leaves what the home held as a CI artifact (PR #310)

FIXED:

- `sign` reads a DER private key of every family, as its description promises: an Ed25519, ML-DSA or SLH-DSA
  key in DER was read as PEM and ended in a NullPointerException and exit code 2, measured on the six parameter
  sets the command test covers (Ed25519, ML-DSA-44, -65 and -87, SLH-DSA-SHA2-128F and SLH-DSA-SHAKE-128F); RSA,
  ECDSA and DSA keys in DER were read already, and a PEM key is read as before (#319)
- `convert` recognizes and converts an RSA private key in PKCS#1 DER, the form `openssl pkey -outform DER` writes
  for RSA, which it refused as "not a DER private key" while `der2pem` read it; `sign` reads such a key as
  well (#320)
- `decrypt` opens what the file encryption window of mystic-crypt-ui wrote, file and text. Before, `MCFILE1` begins
  with `MCFILE`, so every window file was read as one of `encrypt`'s, its iteration count one byte off: the window's
  own file kept `decrypt` deriving a key for 269.6 seconds and then answered "the passphrase is wrong", exit 1; a
  window text ended in "invalid iterationCount value", exit 2. Where a header fits both markers, a reading whose
  recorded iteration count is beyond ten times today's is no longer tried (#306)

Version 13.10
-------------

The release whose bcrypt refuses what the algorithm cannot read, whose command line pipes text
without the deprecated passphrase option and answers every unhandled failure alike, and whose
artifacts build byte for byte reproducibly; crypt-data 13.3 and silly-bean 4.0 come along.

ADDED:

- `SecretRandom.characters(int length, CharSequence alphabet)` draws a `char[]` from an alphabet the caller chooses,
  for a generated password: every distinct character with the same probability (`SecureRandom.nextInt`, no modulo
  bias), a character repeated in the alphabet counts once, and the result is a `char[]` the caller can overwrite. A
  null or empty alphabet, a negative length and an alphabet with a surrogate are refused with a message that names
  the argument (#252)
- `SecretRandom.certificateSerialNumber()` draws a serial number for a new X.509 certificate as RFC 5280 section
  4.1.2.2 asks for it: 158 bits from `SecureRandom` below a set 159th bit, so it is positive, never 0, and its DER
  encoding takes the 20 octets RFC 5280 allows, far above the 64 random bits of the CA/Browser Forum baseline.
  `SelfSignedCertificateFactory` uses it instead of a private copy (#253)

FIXED:

- `hash -a bcrypt` and `verify` refuse a password of more than 72 UTF-8 bytes with a message that names the
  lengths, instead of silently hashing only the first 72 - bcrypt reads no more, so `verify` accepted every
  password that shared those 72 bytes (#293). CONSEQUENCE: a hash made earlier from a longer password can no
  longer be verified with the full password; `BcryptHasher.MAX_PASSWORD_BYTES` carries the limit, and Argon2id
  takes long passphrases
- `encrypt` and `decrypt` take `--passphrase-file` (first line of the file; a descriptor such as `/dev/fd/3`
  works), so piped text no longer needs the deprecated `--passphrase` that 14.0 removes; `keyx send` takes
  `--message-stdin` the same way, and the both-stdin refusal names the supported way out (#291)
- every failure a command does not handle itself answers one `error:` line and exit 2 instead of a Java stack
  trace and exit 1, which is the code of a domain answer (`verify-signature`: 0 valid, 1 invalid, 2 error) -
  measured on `hash` and the `keystore` subcommands (#294)
- `ObfuscatorExtensions.tryToClone` answers the empty `Optional` its Javadoc promises instead of throwing when
  the clone comes back null, so `inverse` and the deprecated `disentangleImproved` work for the plain
  `HashBiMap` the obfuscation plugin builds (#292); a CHAIN of rules still cannot be inverted and now fails
  honestly (#295, scheduled for 14.0)
- the umlaut case of `ReleaseKeyJsonTest` assumes a machine whose file names can hold it, so a POSIX-locale
  build is green and reports the case as skipped with the reason (#288, test only)

- `FileDecryptor` and `PBEFileDecryptor` with decorators rewrite the decrypted file without the decorators, and a
  failed rewrite, for example on a full disk, went unnoticed: file-worker's `StoreFileExtensions.toFile` writes through
  a `PrintWriter`, which swallows the `IOException`. `PBEFileDecryptor` with `deleteEncryptedFileAfterDecryption` then
  deleted the encrypted original as well, so both copies were lost. The rewrite now goes through `Files.writeString`,
  so `decrypt` throws the `IOException` before anything is deleted, and the encrypted original stays as it was (#272)
- `PBEFileDecryptor(model, decryptedFile, decryptedFileExtension)` ignored the extension: without a decrypted file the
  result was named with `.decrypted`. It now takes the given extension, as the four-argument constructor and
  `PBEFileEncryptor` do (#281)
- `keystore add-keypair` gave the self-signed certificate of a new key pair the millisecond it was made in as serial
  number, through the overload of crypt-data's `CertFactory` that takes a number of days (crypt-data#118): predictable,
  and shared by two certificates made in one millisecond. It now draws the serial number with
  `SecretRandom.certificateSerialNumber()` (#253)
- Two builds of the same commit produce the same bytes: the jar manifest loses its build timestamp, operating system
  and exact JDK patch version and keeps `Build-Jdk-Spec`, and every archive, the runnable all-jar included, writes
  fixed entry times in a fixed order, so a published artifact verifies against a local build by hash (PR #286)

DEPRECATED:

- `ObfuscatorExtensions.disentangle(List<KeyValuePair<Character, ObfuscationOperationRule<Character, Character>>>, String)`
  is deprecated since 13.10 and goes in 14.0: the silly-bean library that carries `KeyValuePair` is archived. The
  replacement is the new `disentangle(Map<Character, ObfuscationOperationRule<Character, Character>>, String)`
  overload, with `KeyValuePair.toMap(rules)` where a list of pairs is at hand (#278)

CHANGED:

- what consumers inherit from this release: silly-bean 4.0 (the archived library's final release, API-identical to
  3.0) as an `api` dependency; crypt-data 13.3; and no jaxb pre-release build on the runtime class path any more
  (PR #287, crypt-data#133, #284). Bouncy Castle stays at 1.86, PIT at 1.30.1 and Spotless at 8.10.4: their next
  versions reached Maven Central and the Plugin Portal 0, 6 and 9 days before this cut, and a dependency version
  enters a release only after fourteen days in the open; they follow with the next cycle, Bouncy Castle with its
  jar signatures checked against the key that signed 1.86

Version 13.9
-------------

SECURITY:

- salts, GCM nonces, IVs and generated passwords come from `java.security.SecureRandom` directly,
  through the new `SecretRandom`, and no longer through randomizer, a library for test data whose
  default generator was seeded with the current time before its 10.5 (GHSA-rmpr-hqmh-r8gp). The
  library no longer depends on randomizer at runtime; a test fails if any class of it refers to
  randomizer again (#241)

FIXED:

- `PassphraseEnvelope.deriveKey(char[], ...)` left the derived key bytes in memory. Every working copy
  of secret material - the characters of a passphrase, derived key bytes, the buffers of a charset
  coder, a `PBEKeySpec` - now goes through the new `SecretCopies`, which overwrites it when the method
  is done and lets a test read each copy afterwards; in `PassphraseEnvelope`, `PassphraseCryptor`,
  `SecretBuffers`, `Ed25519ExpandedPrivateKey` and `SeedDerivation` (#227)

- `HexableEncryptor(key, algorithm)` and `HexableDecryptor(key, algorithm)` ignored the algorithm
  they were given. It was set on the model after the cipher had been built for the AES/GCM
  default, so `AesAlgorithm.AES` - the way back to the pre-10.0 transformation the 10.0 notes
  name - encrypted with GCM and wrote no nonce: neither ECB nor GCM could read the result, and
  data written by 7.x with plain "AES" failed with `AEADBadTagException`. The algorithm is now in
  the model before the cipher is built; tests check the output against plain JCE in both
  directions. Ciphertext written through `HexableEncryptor(key, AesAlgorithm.AES)` from 10.0 to
  13.8 cannot be recovered by any version: its nonce was never stored (#210)

DEPRECATED:

- A secret given as an argument: `hash --password`, `verify --password`, `checksum --key`,
  `encrypt --passphrase`, `decrypt --passphrase`, `keystore --password` and `share split --secret`.
  An argument is visible to every process on the machine and lands in shell history. They still
  work in 13.x and print a warning on standard error; 14.0 removes them. Use the `-stdin` option
  beside each, or leave both out: in a terminal the command now asks without echoing what is
  typed, and without one it refuses and names the `-stdin` option (#214)

CHANGED:

- build only: a release resolves no SNAPSHOT, test scope included. `noSnapshotDependencies` reads
  every resolvable configuration and the build script classpath and fails on a `-SNAPSHOT`;
  `tagRelease` depends on it, and `check` for a release version (#245)
- guava 33.7.2-jre, from 33.7.1-jre. random-beans is gone from the tests, and with it the
  jackson 2.9.8 it put on the test class path; it was used by no test (#213)
- dependencies raised by `versionCatalogUpdate`, stable versions only: crypt-data 13.2, commons-codec
  1.23.0, commons-lang3 3.21.0, and for the tests randomizer 10.7 and json-extensions 4.0; the build
  plugins spotless 8.10.4, versions 0.66.0, version-catalog-update 1.1.2, japicmp 0.26.5, jacoco
  0.8.16, pitest 1.30.1. The catalog update keeps to stable versions: without a selector it had
  offered guava 999.0.0-HEAD-jre-SNAPSHOT (#247)

Version 13.8
-------------

SECURITY:

- **Update to 13.8.** `PrivateKeyDecryptor`, `PrivateKeyGenericDecryptor` and `GenericObjectDecryptor`
  turned the bytes they were given back into objects with Java serialization, without a filter.
  Up to 13.7, whoever supplied those bytes chose which classes on the caller's class path were
  built while they were read (GHSA-87j9-xjf5-f387). Each of them now reads through an
  `ObjectInputFilter` set on its own stream, through the new `FilteredDeserialization`:
  - the hybrid envelope of `PrivateKeyDecryptor` admits exactly `AesRsaCryptModel` and `byte[]`;
  - the generic decryptors admit the types their caller names, `String` when none are named;
  - every stream is bounded in depth, references, array length and size.

  A caller that decrypts other types than `String` passes them to the new constructors,
  `PrivateKeyGenericDecryptor(PrivateKey, Collection<Class<?>>)` and
  `GenericObjectDecryptor(CryptModel, Collection<Class<?>>)`. Envelopes written by every release
  mystic-crypt-ui shipped, 8 to 13.7, still open; a test lets each of those releases write one.
  Replacing Java serialization with a format that cannot build classes at all is a later step.

ADDED:

- `io.github.astrapi69.mystic.crypt.gnupg`: reads a GnuPG 2.1+ home with Bouncy Castle's OpenPGP
  module, never through gpg and never writing to it. `GnuPgHome.read` returns every certificate of
  `pubring.kbx`, with each key's use, algorithm, creation and expiry. It says whether the secret
  part is in `private-keys-v1.d` or offline, found by the public part each key file carries in the
  clear, since Bouncy Castle's keygrip differs from gpg's for RSA. It also says whether
  `openpgp-revocs.d` holds a revocation certificate that verifies against the primary key.
  `GnuPgHome.find` takes a fingerprint or a long key id, written either way (#211)
- the command `release-key status [--home DIR] [--key FINGERPRINT] [--json]`, the same facts for a
  shell and, with `--json`, for a script. Exit codes: 0 read, 1 the named key is not in the home,
  2 the home cannot be read (#211)

CHANGED:

- Bouncy Castle 1.86 for bcprov (from 1.85.2) and bcpkix (from 1.85), and bcpg 1.86 as a new
  dependency, in the version the OpenPGP reader needs next to bcprov (#211)
- jackson-databind is declared directly for the JSON of `release-key status`. It was already on the
  runtime class path in the same version, 2.22.4, through randomizer and jobj-copy (#211)

Version 13.7
-------------

CHANGED:

- randomizer 10.6 and file-worker 19.1: what they bring now resolves jackson-databind 2.22.4
  instead of the release candidate 2.16.0-rc1 (through jobj-copy 4.3) and commons-beanutils
  1.11.0 instead of 1.9.4 (through jobj-compare 12), both flagged by Dependabot in consumers (#204)

Version 13.6
-------------

CHANGED:

- From this version on, releases are signed by a signing subkey instead of the primary key: the
  subkey `6D67 F844 2A6F CC96 BD7C  1B5E 9FCF 7C97 10E2 BD8D` (rsa4096, valid until 2028-10-09) of
  the key `5B2F A6B1 1E29 8BC0 9287  F423 D8C4 0351 8C49 CA75`. The key with this subkey is on
  keyserver.ubuntu.com and keys.openpgp.org; `gpg --verify` on an artifact's `.asc` names the
  subkey as the signer and the key above as its primary. 13.5 and earlier were signed by the
  primary key itself. The publish workflow passes the subkey's id to Gradle's in-memory signing as
  the secret `GPG_KEY_ID`; without it the build signs with a full key, as before (#190)

Version 13.5
-------------

CHANGED:

- PassphraseEnvelope declares GeneralSecurityException instead of Exception on encrypt, decrypt and
  deriveKey. Everything a caller acts on was a runtime exception already - IllegalArgumentException
  for "not this format", SecurityException for "would not open" - so the declared type now says
  what is left: the security machinery failing underneath. A caller that catches or declares
  Exception compiles unchanged; one that catches an unrelated checked type around the call would
  not, and no caller in the family does. japicmp counts the narrowing as source-incompatible, so
  apiCompatibility leaves these six methods out against baseline 13.4 only, declared in
  gradle/api-compatibility.gradle (#182)

Version 13.4
-------------

ADDED:

- pw.PassphraseEnvelope: seals bytes with a passphrase under a marker the caller chooses -
  magic | salt (16) | iterations (4, big endian) | key-committing AES-GCM, with the header as
  associated data and PBKDF2-HMAC-SHA256 at 600,000 iterations for new output. Byte for byte the
  layout mystic-crypt-ui has written its vault and its file-crypt output with since 8.6; a file
  that application wrote is the acceptance vector in the test. It carries no version byte of its
  own - the caller's magic is the format identifier - and refuses PassphraseCryptor's MCRYPT
  marker by name, because files in that layout carry a version byte where this one carries the
  salt. "Not ours" is an IllegalArgumentException, "ours, and it would not open" a
  SecurityException, the same split PassphraseCryptor makes. The caller owns the passphrase
  array: it is read and never modified, and the caller overwrites it with SecretBuffers.wipe once
  the call returns (#160)

CHANGED:

- encrypt / decrypt: encrypt writes the general envelope under the marker MCFILE. decrypt reads
  MCFILE and the MCRYPT layout that 13.2 and 13.3 wrote, and opening an MCRYPT file never rewrites
  it - a migration is an action of the user, not a side effect of reading. The exit codes keep
  their meaning: 1 for a wrong passphrase or altered data, 2 for input in neither layout. The
  commands overwrite the passphrase after every call themselves, since the envelope does not
  (#160)
- PassphraseCryptor is unchanged, as the reader and writer of the layout on disk since 13.2; its
  javadoc points to PassphraseEnvelope for new formats (#160)

MIGRATION:

- A file written by 13.4's encrypt starts with MCFILE and does not open with the decrypt of 13.3 or
  older. Files written by 13.2 and 13.3 keep opening, unchanged, with 13.4.

Version 13.3
-------------

ADDED:

- secret.SecretBuffers and secret.WipingCharWriter: wipe(char[]), wipe(byte[]), and the two
  conversions between the forms that must not pass through a String - a String cannot be
  overwritten, and the obvious new String(chars).getBytes(UTF_8) is the mistake. The writer
  collects into a character array and overwrites every array it outgrew on the way, which
  CharArrayWriter does not: it drops the old one on each growth, leaving a chain of copies of the
  beginning of the plaintext. Moved out of mystic-crypt-ui, where they were written for its #294
  and have 12 and 2 users, so every consumer holding a passphrase gets them - lethenon hand-rolls
  Arrays.fill in six places today (#173)

CHANGED:

- build only: mavenLocal() is used only behind -PuseMavenLocal. Anything in the local repository
  wins over Maven Central, so a snapshot published hours earlier becomes what a build compiles
  against - on that machine and nowhere else. Checking a consumer against a candidate before it is
  published stays possible and now says so on the command line
  (astrapi69/mystic-crypt-ui#475)
- build only: crypt-data moves from 12.3 to 13.0, two majors in one step. Both of its breaking
  changes were measured against this code first and neither touches it: nothing here catches
  org.apache.commons.codec.DecoderException (crypt-data#51), and no call asks PrivateKeyWriter for
  KeyFormat.PKCS_1 - every call is writeInPemFormat (crypt-data#42). The deprecated
  HashExtensions#getMerkleRootHash is unused as well. Both consumers were built against the
  candidate: lethenon 313 tests, mystic-crypt-ui 581 tests, both green (#169)

Version 13.2
-------------

ADDED:

- key.Ed25519KeyBlinding and key.Ed25519ExpandedPrivateKey: additive blinding of Ed25519 keys,
  the one-time keys of stealth payments. From a public key A and a tweak t the key A + t*B, from
  the private key the expanded key with scalar s + t mod l, and RFC 8032 signing with that
  expanded key; the JDK's own Ed25519 verifier accepts the signatures. Checked against Monero's
  known-answer vectors (derive_public_key, derive_secret_key, secret_key_to_public_key,
  check_key) and the RFC 8032 test vectors. This is curve arithmetic in a library that otherwise
  never writes any, a deliberate exception decided in #166: the group operations are Bouncy
  Castle's Weierstrass Curve25519, and only the map to and from Edwards form and the point
  encoding are written here. The scalar arithmetic is not constant-time (#166)
- key.SeedDerivation: hierarchical key derivation from a seed after SLIP-0010, hardened only, for
  ed25519 and curve25519 - a node from a seed and a path, and the Ed25519 or X25519 key pair at
  that path. Only HMAC-SHA512 and no curve arithmetic: SLIP-0010 defines no unhardened derivation
  for these curves. Checked against the SLIP-0010 test vectors (#163)
- mac.HmacExtensions: HMAC as one call over a MacAlgorithm, checked against RFC 4231. A value that
  is no HMAC over a raw key (UNKNOWN, the PBEWith... values) is refused with an
  IllegalArgumentException before it reaches a provider, because with Bouncy Castle registered
  those values would accept raw key bytes. A new exported package (#163)

CHANGED:

- build only: crypt-api moves from 10.1 to 10.3, which brings
  SecretKeyFactoryAlgorithm.PBKDF2_WITH_HMAC_SHA256 and PBKDF2_WITH_HMAC_SHA512 (crypt-api#15),
  so Pbkdf2Support and PassphraseCryptor can stop writing those names as literals. Two minor
  steps within the same major, which is what a release carries; crypt-data stays at 12.3 because
  12 to 13 is a major bump and gets its own session (#169). Gate on the bumped build: 138
  classes, 1809 tests, 3 skipped, 0 failures

- gm.GoogleMapsUrlSigner computes its HMAC-SHA1 through mac.HmacExtensions; its signatures are
  unchanged, and a known-answer test pins its output (#163)

Version 13.1
-------------

ADDED:

- key.Signatures: sign and verify by a suite identifier the caller learns at runtime - Ed25519,
  ML-DSA-44/65/87, the SLH-DSA parameter sets, RSA, EC/ECDSA, DSA or a JCA name such as
  SHA512withRSA. It dispatches to the existing per-scheme signers and refuses an unknown
  identifier with an IllegalArgumentException on signing and on verifying alike, never with a
  false that would read as an invalid signature. It is the command line's former package-private
  SignatureSupport, moved rather than copied: 'sign' and 'verify-signature' go through it, so the
  dispatch exists once. SLH-DSA is not in the JDK as of 25, so a caller dispatching against the
  platform by hand loses it; through the library it keeps it (#149)

CHANGED:

- build only: an API compatibility gate (apiCompatibility, part of check), as in crypt-data#71.
  japicmp compares the jar with the last release on Maven Central (apiBaselineVersion=13.0);
  within the same major a binary or source incompatibility fails the build (#156)
- 'sign' and 'verify-signature' name an unknown algorithm as "'NOPE' is not a supported signature
  algorithm" followed by the list of signature suites. Before, a name that was no key algorithm
  at all got the generic "unknown key algorithm" message, whose examples were key-exchange
  algorithms that cannot sign (#149)
- build only: a CI check and a local hook refuse a commit that credits a non-human collaborator,
  checking the author and the committer as well as the trailers. It is the same script in four
  repositories of this family (#154)
- build only: the coverage upload names the JaCoCo report instead of searching the working tree,
  which had been uploading an IntelliJ run configuration as a second "coverage file" (#151)
- build only: the publish workflow names the nmcp tasks rather than the deprecated aliases, which
  the plugin warns about on every run and will remove (#139)


Version 13.0
-------------

BREAKING:

- the command line refuses PKCS#1 where it cannot produce it, instead of writing PKCS#8.
  'keygen --format pkcs1' and 'convert --to pkcs1' exit 2 with a message naming the algorithm
  when that algorithm has no traditional form, and nothing is written. Before, both wrote a
  PKCS#8 file, and 'convert' additionally announced "wrote PEM, PKCS#1" while doing it - the same
  fault #114 had fixed in 'keygen'. RSA, DSA and EC are unaffected. Callers that relied on
  getting a file back now get an error, which is what makes this release 13.0 and not 12.3 (#127)

ADDED:

- a security policy. For a cryptography library the missing part was not the file but the
  reporting path: private vulnerability reporting is enabled here, so the policy points at it
  instead of at the public issue tracker (#130). It also states how a defect found by the
  maintainer is handled - public issue, advisory after the fixed release (#131)
- the CodeQL workflow the other repositories in the family already had (#126)

CHANGED:

- consumes crypt-data 12.3, which adds PrivateKeyExtensions#hasTraditionalForm and deliberately
  does NOT carry the breaking PKCS#1 refusal held back for crypt-data 13.0. It declares
  crypt-api 10.1, which is the version this repository pins (#133)
- every algorithm the enum names is driven through this repository's key writing surface, and
  two sets are pinned by name: the algorithms that can be generated, and those with a
  traditional form of their own (DSA, EC, RSA, RSASSA-PSS). The CLI refuses PKCS#1 exactly
  outside the second set, so a change on the crypt-data side is now loud rather than a silent
  change in what the CLI accepts (#129)
- build only: the publish workflow's actions leave the deprecated Node 20 set behind -
  actions/checkout v4 to v7, actions/setup-java v4 to v5, gradle/actions/setup-gradle v4 to v6.
  publish.yml was the last workflow in the family still on the old versions (#124)
- build only: the publish workflow can be run manually against the snapshot repository, so a
  change to it is executed once before a release tag depends on it (#135). Signing follows the
  signing key rather than the version form, so that manual run covers the signature too, and a
  release without a key is refused instead of being published unsigned (#137)
- four statements the 12.2 release and its follow-ups made false are corrected, each re-checked
  against the repository rather than taken from the sweep that found them (#125)


Version 12.2
-------------

ADDED:

- ECIES, so an EC key pair can encrypt and decrypt and not only sign: EcPublicKeyEncryptor and
  EcPrivateKeyDecryptor on bytes, EcPublicKeyHexEncryptor and EcPrivateKeyHexDecryptor on hex
  strings, in the shape of the RSA pair they sit beside. An EC key has no direct encryption
  primitive the way an RSA key does; ECIES derives a shared secret by ECDH against an ephemeral key
  pair generated for that one message and encrypts under it, so every encryption carries a fresh
  public value and no two are alike. The transformation is ECIESwithSHA256, which needs no
  parameter spec - the block cipher variants require both sides to be handed the same nonce, which
  would have to travel beside the ciphertext. A key of another algorithm is refused by name. (#112)

CHANGED:

- the dependency org.bouncycastle:bcprov-ext-jdk18on is gone. It was pinned at 1.78.1 while
  bcprov-jdk18on is at 1.85.2, and Bouncy Castle publishes no release after 1.78.1 for it, so the
  two could never be brought level. Nothing needed it: without it the suite is green, keygen still
  answers for 27 of the 28 algorithm constants and for all 101 named curves, signing and verifying
  still work across RSA, EC, DSA, ML-DSA and SLH-DSA, and the shadow uber-jar comes out
  byte-identical, all 9296 Bouncy Castle entries with the same CRC. (#120)
- dependency and plugin versions raised through the version catalog: crypt-api 10.0.0 to 10.1,
  checksum-up 3.1 to 3.2, picocli 4.7.6 to 4.7.7, randomizer 10.3 to 10.4, silly-collection 28.1 to
  28.2, test-object 9 to 9.1, and the build plugins nmcp 1.6.1 to 1.6.2, shadow 9.0.0 to 9.6.1,
  spotless 8.10.0 to 8.10.2 and the PIT engine 1.25.9 to 1.30.0. guava stays on 33.7.1-jre: the
  update tool proposed '999.0.0-HEAD-jre-SNAPSHOT', which is guava's placeholder version and not a
  release.

FIXED:

- 'keygen --print-details' named the encoding that was requested rather than the one that was
  written. An EC key and a DSA key asked for PKCS#1 got their traditional label on disk, RFC 5915
  and OpenSSL's DSA form, while the run reported the PKCS#8 label; a key with no traditional form
  at all, ML-DSA among them, was written as PKCS#8 and still reported as PKCS#1. The details line
  now reads the format and the label out of the PEM that was actually written, so it cannot drift
  from the file again, and a DSA key reports its size instead of 'fixed parameter set'. (#114)


Version 12.1
-------------

ADDED:

- The commands whose result is a stream write it to standard output when the output path is '-':
  'encrypt', 'decrypt', 'convert' and both halves of 'share'. It is the same marker '--in' already
  reads standard input from, and it means what leaving the option out means; it exists so that the
  intent can be said out loud in a pipeline. 'convert --to der' still refuses, because DER is
  binary and there is nothing to print. (#104)

CHANGED:

- crypt-data 12.0.0 to 12.2, and KeyFileWriter gives the conversions back to it. The class existed
  because crypt-data wrote PKCS#1 under a PKCS#8 header; that is fixed at its source since 12.1, so
  what is left here is the shape the commands want - text and bytes rather than a stream - and the
  conversions are crypt-data's again.
- The traditional form of a key now carries the label of its own algorithm. The workaround labelled
  everything but RSA 'PRIVATE KEY', which means PKCS#8, over content with the wrapper stripped - a
  file readable as neither format. An EC key gets 'EC PRIVATE KEY' and a DSA key 'DSA PRIVATE KEY';
  a key with no traditional form of its own keeps its PKCS#8 encoding under the header that names
  it. A test had held the wrong premise - "an EC key has no traditional label of its own" - and is
  corrected with the code.
- The message 'sign --signature -' answers with is the shared one now. It names the option and says
  what would have happened, where it used to say only that standard output is not supported. (#101)
- In those commands a remark about the result no longer shares the stream with the result. 'wrote
  23 bytes to out.bin', 'wrote 3 shares to ...' and the description 'convert' prints before
  converting go to standard error, so standard output carries the bytes alone and a pipeline gets
  exactly them. With '--describe' the description IS the answer and stays on standard output. A
  script that parsed these lines out of standard output has to read standard error now. (#104)
- 'encrypt', 'decrypt', 'convert' and 'share' no longer refuse '-' as an output path; that refusal
  from #101 was what kept the trap closed until this meaning existed. 'keygen', 'keyx' and 'sign'
  keep it: a private key, a key exchange secret and a raw signature are not streams a pipeline
  wants. (#104)

FIXED:

- Every command that writes to a file refused nothing when handed '-' as the path: a file literally
  called '-' appeared in the working directory, the command reported success, and the bytes the
  caller expected in a pipe were on disk instead. For 'keygen --out-private' those bytes are a
  private key. The input side reads standard input from '-', which is where the expectation comes
  from, and standard output is already reachable on the output side by leaving the option out - so
  '-' is refused now rather than given a second meaning. 'sign --signature' had guarded itself from
  the start; that guard moved to CliSupport and is used by all twelve output options. (#101)


Version 12.0.0
-------------

ADDED:

- CLI commands `encrypt` and `decrypt` for a file or a piece of text with a passphrase. AES-GCM
  over a key derived with PBKDF2-HMAC-SHA256 at 600000 iterations and a salt that is fresh per
  call, sealed with the key-committing AEAD so a wrong passphrase is rejected by the commitment
  rather than producing plausible rubbish. The output carries a marker, a format version and the
  iteration count, so an encrypted file is recognisable without opening it and raising the default
  later does not strand what the old default produced. Backed by the new public
  `PassphraseCryptor`.
- CLI commands `share split` and `share combine`, exposing Shamir secret sharing. The scheme has
  no integrity check of its own - combining fewer shares than the threshold, or shares of another
  split, silently yields a wrong secret - so the share line carries a random split identifier, the
  threshold and a per-share checksum, and both cases are now statements the tool makes. The
  checksum covers the share and not the secret, so holding one share does not let its holder test
  guesses offline. Backed by the new public `SecretShare` and `SecretSharing`.
- CLI command family `keyx` with `new`, `send` and `receive`: the key exchange as two people use
  it, in three separate runs, each side holding only its own half. ML-KEM 512/768/1024, X25519 and
  the hybrid of X25519 with ML-KEM-768. X25519 has no ciphertext, so there the handshake carries
  the sender's ephemeral public key instead, and every envelope names its algorithm so nobody has
  to know which of the three they hold. Both sides print an eight character fingerprint of the
  derived secret. Backed by the new public `KeyExchangeSupport`. Where `kem` plays both sides
  against itself and shows the mathematics, this is the usable exchange.
- CLI command `convert`, which replaces `der2pem`: it examines a key or certificate file, names
  what it found, and converts between PEM and DER and between PKCS#1 and PKCS#8, for private keys,
  public keys and X.509 certificates. `--describe` asks only what a file is. `der2pem` remains as
  a deprecated alias. Backed by the new public `KeyFileDescription`, `KeyFileReader` and
  `KeyFileWriter`.
- `checksum --hmac` computes a keyed MAC next to the plain digest, so the CLI can answer "was this
  changed by someone without the key" and not only "was this changed". The key is read from
  standard input.
- `hash` offers bcrypt and scrypt alongside Argon2id and PBKDF2. scrypt needed an encoding first:
  `ScryptHasher` produces raw bytes, so the salt and the three cost parameters had to live
  somewhere else, which a stored password hash cannot rely on. The new `PasswordHashFormat` reads
  from a stored hash which algorithm produced it.
- `sign` and `verify-signature` accept RSA, ECDSA and DSA next to Ed25519, ML-DSA and SLH-DSA, and
  read the key from DER as readily as from PEM. Signing, verifying and key decoding all go through
  Bouncy Castle: an EC key on a named curve is rejected by the JDK's own provider when it signs,
  and verification with such a key returns false rather than throwing, so a valid signature would
  read as an invalid one with nothing saying why.
- `cert` writes basic constraints, key usage and subject alternative names, with `--critical`
  naming which of them to mark critical. Backed by the new public `SelfSignedCertificateFactory`,
  which also refuses to sign an RSASSA-PSS key with a plain RSA signature: RFC 4055 requires PSS,
  and a certificate signed the other way is rejected by some verifiers without saying why.
- `keygen` takes `--curve` for elliptic curve keys, `--format` for PKCS#8 or PKCS#1, and
  `--print-details`, which names the algorithm, the size or curve and the encoding actually
  written.
- `obfuscate` and `disentangle` take rules that carry an operation and the positions it applies at
  (`--rule a=x:UPPERCASE@0,3`) next to the plain substitution.

CHANGED:

- BREAKING for the command line: `verify` no longer accepts `--algorithm`. Every encoding this
  library writes says what produced it, so the algorithm is read from the hash; naming it a second
  time was only a way to get it wrong, and the wrong name turned "this is a bcrypt hash" into "the
  password does not match". A hash whose encoding belongs to no known algorithm is now exit code 2
  with the encodings it knows, not the negative answer 1.
- BREAKING for the command line: `checksum` prints the value followed by which of the two
  questions it answered, in the shape `sha256sum` uses. The value is still the first
  whitespace-separated field.
- `PasswordAlgorithm` gained the constants `bcrypt` and `scrypt`. It is a public enum in an
  exported package, so a consumer whose `switch` covered all of its constants no longer compiles.
- requires crypt-data 12.0.0, whose `EncryptedPrivateKeyReader#getKeyPair` no longer leaks a file
  descriptor for every malformed PEM file
- the quality gates fail closed rather than warning, and the rule set the repository works under is
  written down in `CLAUDE.md` and `.claude/rules/`
- a CI workflow publishes the tested-use-case count as a badge
- test quality: 1234 tests (up from 883), 99.94% line and 100% branch coverage, PIT mutation score
  99.6% (1498 of 1504 mutants killed). The command line work added roughly four hundred mutants;
  the six that survive are argued one by one in docs/COVERAGE_EXCEPTIONS.md, and four of the
  thirty-five that first survived were answered by removing code that decided the same thing twice
  rather than by adding a test for it

FIXED:

- `ObfuscatorExtensions#disentangle(BiMap, String)` did not reverse what `obfuscateWith` produced.
  A replacement that was not itself an original character was never reversed, an unmatched
  character that happened to be a rule key was dropped from the output entirely rather than kept,
  and a match kept walking the remaining rules so a second one could append again. It also wrote
  the operated character onto the shared rules while reading, carrying state from one position
  into the next. (#95)

DEPRECATED:

- `ObfuscatorExtensions#disentangleImproved(BiMap, String)`: it reverses through `inverse(BiMap)`,
  which tries to clone the rule map first and throws a `NullPointerException` for a map
  implementation it cannot clone. Making the clone optional does not repair it - `inverse` then
  inverts the caller's own rules in place, so every later call with them answers wrongly. Use
  `disentangle`, which has neither limitation.
- CLI command `der2pem`: use `convert`, which detects what the file is and converts in both
  directions.

Version 11.2
-------------

ADDED:

- CLI command family `keystore` for managing PKCS12, JKS and JCEKS key stores: `list` (alias,
  entry kind, algorithm, subject, validity end, SHA-256 fingerprint), `create`, `add-keypair`
  (generates a key pair plus a self-signed certificate; RSA, RSASSA-PSS, EC, DSA and
  ML-DSA-44/65/87, with key-exchange algorithms rejected as certificate signers), `import-cert`
  (PEM and DER), `export-cert` (PEM) and `delete`. Store writes go through a temp file with an
  atomic move so a failed write cannot truncate the store, existing aliases and store files are
  never silently overwritten, and an RSASSA-PSS key is certified with a PSS signature
  (SHA256withRSAandMGF1) per RFC 4055.
- CLI commands `sign` and `verify-signature` for Ed25519, ML-DSA-44/65/87 and every SLH-DSA
  parameter set behind one string-keyed algorithm name: PEM keys, data from a file or standard
  input (`--in -`), raw signature bytes in a file. The exit code of `verify-signature` is the
  contract: 0 valid, 1 invalid, 2 an error before verification.

CHANGED:

- requires crypt-data 11.2 for the newly exported io.github.astrapi69.crypt.data.key package
  (KeyStoreExtensions, CertificateExtensions)
- test quality: 883 tests (up from 754), 99.92% line / 100% branch coverage, PIT mutation score
  99.1% (1064 of 1074 mutants killed); the new CLI classes contribute no surviving mutants

Version 11.0.0
-------------

A major release: the minimum JDK moves from 21 to 25, which is a breaking change for every
consumer still on JDK 21-24, and the library is built against the matching majors of its own
stack, crypt-api 10.0.0 and crypt-data 11.0.0. Everything below that was previously listed under
10.2-SNAPSHOT and 10.5-SNAPSHOT ships here; neither of those was ever released.

ADDED:

- Command-line interface: `java -jar mystic-crypt-11.0.0-all.jar` (the uber-jar, new) runs a
  picocli CLI with the subcommands hash, verify, keygen, kem, cert, checksum, der2pem,
  obfuscate and disentangle. The exit code is the result; stdout is the contract.
- SHA-3 hashing: new class Sha3Hasher (package sha) for SHA3-224/256/384/512 (FIPS 202) via the
  JDK's built-in MessageDigest - no Bouncy Castle involved. API mirrors Blake2bHasher; the variant
  is chosen via the existing crypt-api MessageDigestAlgorithm.SHA3_* constants, and any non-SHA-3
  constant is rejected with IllegalArgumentException. Verified against OpenSSL-generated
  known-answer vectors for all four variants.
- BLAKE2b and BLAKE2s hashing: Blake2bHasher/Blake2sHasher (package sha), with configurable digest
  length and a keyed (MAC) mode. Bouncy Castle-backed.
- bcrypt and scrypt password hashing: BcryptHasher (OpenBSD format, cost 4-31) and ScryptHasher
  (returns salt||derivedKey with a matching verify), both Bouncy Castle-backed, for interop with
  systems that store those formats. Argon2id remains the recommendation for new password storage.
- SRP-6a password-authenticated key exchange (RFC 5054): SRP6aClient, SRP6aServer and
  SRP6aVerifierGenerator (package srp), delegating the group arithmetic to Bouncy Castle's
  SRP6Util and rejecting a zero public value from either peer (RFC 5054 sections 2.5.3/2.5.4).
  Both sides wipe the caller's char[] password and the UTF-8 buffer derived from it.
- Key-committing AEAD: KeyCommittingAeadEncryptor (package aead) binds the ciphertext to exactly
  one key, so a ciphertext cannot decrypt to two different valid plaintexts under two keys
  ("invisible salamanders").
- Feldman verifiable secret sharing: FeldmanVSS (package secret) - Shamir shares plus public
  commitments, so a dealer handing out a bad share is caught by the receiver.
- Hybrid post-quantum key exchange: HybridKemKeyExchange combines X25519 with ML-KEM, so the
  shared secret stays secure as long as either primitive does.
- SecurityProviderSupport.ensureBouncyCastle(), one idempotent registration used by every class
  that needs the Bouncy Castle provider.
- docs/TESTING.md and docs/COVERAGE_EXCEPTIONS.md: the testing strategy, the numbers with the
  commit each was measured on, every surviving mutant with its argument, and the defects the
  process caught. docs/KEY_AGREEMENT_EVOLUTION.md: from book ciphers to the Double Ratchet.

CHANGED:

- Minimum required JDK raised from 21 to 25 (LTS). build.gradle's toolchain resolves off
  gradle.properties#projectSourceCompatibility; CI's setup-java step matches. Published bytecode
  targets JDK 25. BREAKING for consumers on JDK 21-24.
- Built against crypt-api 10.0.0 and crypt-data 11.0.0 (were 9.7 and 10.3).
- module-info: the five modules whose types appear in this module's public API (crypt-api,
  crypt-data, Bouncy Castle provider, Guava, silly-bean) are now "requires transitive", so a
  consumer no longer has to require them itself. New exports: aead, secret, srp, cli.
- Tests: 752; 100% branch coverage, 99.91% line (the two lines are
  System.exit in the CLI main), PIT mutation score 98.5% with every survivor argued in
  docs/COVERAGE_EXCEPTIONS.md. No JaCoCo or PIT exclusions were added to get there.
- Build: zero javac warnings with -Xlint:all (426 before), zero javadoc errors and warnings, and
  javadoc errors fail the build again - the previous failOnError setting wrote into an
  extra-properties map and was never read, so six errors shipped in the published javadoc jar.
  Zero Gradle 10 deprecations: the com.github.hierynomus.license plugin (last release 0.16.1,
  reads Task.project at execution time) is replaced by Spotless's licenseHeaderFile, which also
  turns out to be the first time the header was enforced at all - the old tasks were excluded on
  every build; the nmcp settings plugin is replaced by the per-project plugin (single-project
  build, nothing to aggregate); and tagRelease captures the version at configuration time.
- Publishing: Central Portal publishingType is USER_MANAGED, matching crypt-api and crypt-data - a
  release push uploads and validates, and the version waits for manual approval instead of going
  public the moment validation passes.
- README rewritten: keyword-rich description, six runnable examples (all compiled and executed by
  ReadmeExamplesTest, so a snippet that stops working fails the build), a CLI table and a
  documentation table. Dead oss.sonatype.org links replaced by the Central Portal. Every crypto
  donation address except Monero removed, as was the Flattr button.

FIXED:

- BaseByteArrayEncryptor(SecretKey)/BaseByteArrayDecryptor(SecretKey) were unusable: the
  inherited newAlgorithm() defaulted to the legacy PBE transformation, so every raw AES or
  ChaCha20 key was rejected at construction with "InvalidKeyException: Algorithm requires a PBE
  key" - and the existing test asserted that exception as expected. The key-only constructor now
  picks AES/GCM or ChaCha20-Poly1305 from the key's algorithm; PBE keys keep the PBE path.
- PrivateKeyBruteForceProcessor.resolvePassword never terminated for an unencrypted PKCS#8 key:
  the reader threw PEMException (an IOException) on every attempt, the loop treated that as a
  wrong password and grew the attempt space forever. A key that needs no password is now read
  directly.
- ObfuscatorExtensions.inverseToMap threw NullPointerException for its own declared Character key
  type (it tried to clone an immutable Character). An existing test documented this as
  known-broken instead of failing on it.
- CryptObjectDecoratorExtensions.undecorateWithBytearrayDecorator silently lost content: it
  removed the prefix bytes from anywhere in the content, not just the start ("hello" with prefix
  "he" and suffix "lo" came back as "llo"). Its private startsWith read past the end of an input
  shorter than the prefix (ArrayIndexOutOfBoundsException) and endsWith reported a match when the
  array simply ran out first, so removeFromEnd computed a negative length
  (NegativeArraySizeException) - which the existing test asserted as correct.
- PBEFileEncryptor/PBEFileDecryptor and FileEncryptor/FileDecryptor: the encryptor computed the
  decorated file content and discarded it, so CryptObjectDecorators had no effect on file
  encryption; the decryptor re-read the file per iteration, so only the innermost decorator was
  ever stripped. Both went unnoticed because an encrypt-then-decrypt round trip passes either way.
  Found by a surviving PIT mutant. The tests that had enshrined the old behaviour were corrected.
- SimpleObfuscatorExtensions.disentangle(BiMap, String) now reverses a replacement whenever the
  obfuscated character matches a rule's replaceWith. Previously it also required the replacement
  to itself be an original character, so a normal substitution like a->x was never disentangled;
  shift ciphers happened to work because their replacements are original characters too.
- KeyCommittingAeadEncryptor threw InvalidKeyException on every instantiation (the superclass
  built a PBE cipher at construction time); FeldmanVSS.splitSecret silently split secret+1;
  Blake2bHasher/Blake2sHasher.hashWithKey threw OutputLengthException for any non-default digest
  length; BcryptHasher used the jBCrypt API shape that does not exist on Bouncy Castle and could
  not compile; ScryptHasher.hash discarded its own salt, making the result unverifiable. All
  caught before this release, none ever shipped.
- Argon2id verify(): a zero m/t/p parameter in an encoded hash is rejected as malformed (returns
  false) instead of reaching Bouncy Castle, which threw IllegalArgumentException.
- Restored projectSourceCompatibility to 25 and the curated .gitignore, both of which an automated
  commit had reverted (to JDK 21 and a generic template) after the JDK 25 upgrade.
- Test suite: Argon2SupportTest.verify_answersFalseForATamperedHash was flaky by construction -
  it flipped the last base64 character of the hash, which carries only four significant bits, so
  one run in sixteen the "tampered" hash decoded to the original. A test fixture that was a real
  (throwaway) PKCS#8 private key is now generated at runtime instead of committed.

Version 10.1
-------------

ADDED:

- Argon2id password hashing: PasswordEncryptor#hashPasswordArgon2id(String)/
  matchArgon2id(String, String), storing salt and parameters together with the hash in the
  standard PHC string format. hashPassword(...) (general-purpose, deliberately fast hashing)
  is unchanged and remains available for non-password use cases.
- Ed25519 digital signatures: new classes Ed25519Signer/Ed25519Verifier. Natively supported
  by the JDK since JDK 15, no Bouncy Castle involved.
- X25519 key agreement: new class X25519KeyExchange, deriving a properly-sized shared AES key
  via HKDF from the raw X25519 shared secret (natively supported by the JDK since JDK 11).
  The derived key can be used directly with BaseByteArrayEncryptor/BaseByteArrayDecryptor.
- fixed PasswordEncryptor#match(String, String) using a plain String.equals() comparison
  (not constant-time) instead of MessageDigest.isEqual
- Post-quantum cryptography: MlKemKeyExchange (ML-KEM, FIPS 203 key encapsulation),
  MlDsaSigner/MlDsaVerifier (ML-DSA, FIPS 204 signatures), SlhDsaSigner/SlhDsaVerifier
  (SLH-DSA, FIPS 205 hash-based signatures, all 12 pure parameter sets). All Bouncy
  Castle-backed; require BC registered as a security provider.
- ChaCha20-Poly1305: MysticSymmetricAlgorithm.CHACHA20_POLY1305, wired as a selectable
  authenticated cipher into every class that already supported AES/GCM/NoPadding
  (BaseByteArrayEncryptor/Decryptor, HexableEncryptor/Decryptor, PublicKeyEncryptor/
  PrivateKeyDecryptor). Natively supported by the JDK (SunJCE); requires a 256-bit key.
- PBKDF2-HMAC-SHA256 password hashing: PasswordEncryptor#hashPasswordPbkdf2(String)/
  matchPbkdf2(String, String), 600k iterations by default (OWASP 2023 guidance). Argon2id
  remains the recommended default; this is for interop with systems that require PBKDF2.
- J-PAKE password-authenticated key exchange: new class JpakeKeyExchange, wrapping Bouncy
  Castle's JPAKEParticipant. Unlike the other key-exchange classes here, this is a 3-round
  interactive protocol - see the class Javadoc for a full usage example.
- Key zeroing: Argon2Support/Pbkdf2Support now zero their password char[] argument after use;
  X25519KeyExchange zeroes the raw ECDH shared secret after HKDF derivation.

CHANGED:

- requires crypt-api 9.7 and crypt-data 10.3 (new PQC algorithm constants, KemFactory,
  Pkcs11Factory)
- updated file-worker to 19.0 and pinned jacoco to 0.8.15; fixed module-info.java for
  file-worker's renamed JPMS module (now io.github.astrapisixtynine.file.worker) and updated
  test imports for FileInfo's new package (io.github.astrapi69.file.create.model)
- Ed25519Verifier#verify no longer declares SignatureException: SignatureFactory#verify now
  returns false for malformed/tampered signatures instead of letting the exception escape
- migrated Maven Central publishing to the Central Portal (the legacy oss.sonatype.org
  endpoints this project's pipeline still pointed at were sunset 2025-06-30 and would have
  silently failed on the next release)
- added PIT mutation testing (opt-in, run via `./gradlew pitest`), not wired into check/build
- fixed the dead Maven Central README badge (maven-badges.herokuapp.com is gone)

Version 10.0.0
-------------

This release fixes multiple cryptographic weaknesses in the default configuration of
PBE- and AES-based encryptors: a hardcoded fixed salt, an iteration count of 19, silent
use of AES/ECB with no IV, PBEWithMD5AndDES as the default cipher, and a reversible
"hash" helper that encrypted with a hardcoded, publicly known key. Ciphertext produced
with the previous defaults cannot be decrypted with the new defaults without explicitly
reconstructing the old configuration; see MIGRATION below.

ADDED:

- new class MysticSymmetricAlgorithm providing an AES/GCM/NoPadding Algorithm constant
- AES/GCM/NoPadding support (with a fresh nonce per call) in HexableEncryptor/HexableDecryptor, PublicKeyEncryptor/PrivateKeyDecryptor and BaseByteArrayEncryptor/BaseByteArrayDecryptor
- new explicit symmetricAlgorithm constructor parameter on PrivateKeyDecryptor, PrivateKeyHexDecryptor and PrivateKeyHexStringDecryptor, for reading data encrypted with a non-default symmetric transformation
- new PasswordEncryptor#hashAndHexPassword(String, String, String, HashAlgorithm, Charset) overload requiring an explicit key
- new AbstractCryptorTest, HexableEncryptorTest and coverage for the previously-untested salt/iterationCount/algorithm factory-method branches in AbstractCryptor

CHANGED:

- SECURITY: AbstractCryptor now generates a cryptographically random 8-byte salt and defaults to 65536 PBE iterations when the caller does not supply them, instead of the fixed CompoundAlgorithm.SALT and ITERATIONCOUNT=19; the default PBE algorithm changed from PBEWithMD5AndDES to PBEWITHSHA1AND128BITAES-CBC-BC (Bouncy Castle, now registered as a static security provider)
- SECURITY: HexableEncryptor/HexableDecryptor and PublicKeyEncryptor/PrivateKeyDecryptor now default to AES/GCM/NoPadding with a random per-message nonce instead of bare "AES" (which silently resolved to AES/ECB/PKCS5Padding); the legacy AesAlgorithm.AES transformation remains fully usable via explicit configuration
- SECURITY: fixed PBEFileEncryptor/PBEFileDecryptor silently discarding caller-supplied salt/iterationCount, always falling back to CompoundAlgorithm's hardcoded defaults
- SECURITY: removed Hasher#hashAndHex(String, String, HashAlgorithm, Charset) and PasswordEncryptor#hashAndHexPassword(String, String) / (String, String, HashAlgorithm, Charset), which silently used the hardcoded, publicly known key CompoundAlgorithm.PASSWORD ("privatetopsecret") to reversibly encrypt what was presented as a one-way hash; use PasswordEncryptor#hashPassword(...) for a genuine one-way hash, or the new explicit-key hashAndHexPassword overload
- rewrote PasswordByteEncryptor/PasswordByteDecryptor and PasswordFileEncryptor/PasswordFileDecryptor onto a shared PbeCipherSupport helper, removing duplicated cipher-initialization boilerplate; their constructors no longer eagerly build a cipher, so they no longer swallow checked exceptions internally
- rewrote SimpleEncryptor/SimpleDecryptor as thin delegates to PasswordByteEncryptor/PasswordByteDecryptor, matching the existing PasswordStringEncryptor/PasswordStringDecryptor pattern
- replaced deprecated StringUtils.removeStart/removeEnd with Strings.CS equivalents in CryptObjectDecoratorExtensions
- update of dependency randomizer to the new minor version 10.3

MIGRATION:

- data encrypted under the previous defaults can still be decrypted by explicitly reconstructing the old configuration: for PBE-based classes, build a CryptModel with .salt(CompoundAlgorithm.SALT).iterationCount(CompoundAlgorithm.ITERATIONCOUNT).algorithm(SunJCEAlgorithm.PBEWithMD5AndDES); for HexableEncryptor/HexableDecryptor and PublicKeyEncryptor/PrivateKeyDecryptor, pass AesAlgorithm.AES explicitly (PrivateKeyDecryptor, PrivateKeyHexDecryptor and PrivateKeyHexStringDecryptor now take this as an explicit constructor parameter). Re-encrypt under the new defaults for storage going forward.

Version 9.1
-------------

ADDED:

- new module-info.java file for modularization
- new libs.versions.toml file for new automatic catalog versions update
- new test dependency org.junit.jupiter:junit-jupiter in version 5.11.0-M2
- new verifier class KeystoreVerifier that checks if a given Keystore file is valid

CHANGED:

- remove of test dependency testng
- update gradle to new version 8.9
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 7.0.0.BETA1
- update of dependency commons-codec to the new patch version 1.17.1
- update of dependency commons-lang3 dependency version to 3.15.0
- update of dependency commons-io dependency version to 2.16.1
- update of dependency crypt-api to the new minor version 9.3
- update of dependency crypt-data to the new minor version 9.5
- update of dependency file-worker to new version to 17.3
- update of dependency xml-base to new version to 2
- update of dependency guava version to new version 33.2.1-jre
- update of dependency silly-collection to new version to 27.1
- update of dependency silly-strings to new minor version 9.1
- update of dependency throwable to new major version 3
- update of test dependency silly-io to new version 3.1
- remove of test dependency testng
- migrate from testng to new junit-jupiter
- javadoc extended
- replaced obsolete package.html with package-info.java files
- replace obsolete dependency jobj-clone with new dependency jobj-cloner
- removed all deprecated calls

Version 9
-------------

ADDED:

- new class PublicKeyStringEncryptor that can encrypt strings with the given public key
- new class PublicKeyHexStringEncryptor that can encrypt and hex characters with the given public key
- new class PrivateKeyStringDecryptor that decrypts encrypted strings the was encrypted with the corresponding public key
- new class PrivateKeyHexStringDecryptor that decrypts encrypted hex strings the was encrypted with the corresponding public key

CHANGED:

- update jdk to version 17
- update gradle to new version 8.7
- update of gradle-plugin dependency 'com.github.ben-manes.versions.gradle.plugin' to new version 0.51.0
- update of gradle-plugin dependency 'org.ajoberstar.grgit:grgit-gradle' to new version 5.2.2
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.25.0
- update of crypt-api dependency to the new major version 9
- update of crypt-data dependency to the new major version 9
- update of dependency commons-codec dependency version to 1.16.1
- update of dependency commons-io dependency version to 2.16.0
- update of dependency commons-lang3 dependency version to 3.14.0
- update of dependency randomizer to new version 10.2
- update of dependency file-worker to new version to 17.1
- update of dependency silly-collection to new version to 27
- update of dependency jobj-core to new version 8.2
- update of dependency guava version to new version 33.1.0-jre
- update of dependency silly-strings to new major version 9
- update of test dependency json-extensions to new version 3
- update of test dependency checksum-up to new version 3
- update of test dependency test-object to new version 8.2
- update of test dependency silly-io to new version 3
- update of test dependency 'com.github.meanbeanlib:meanbean' to new version 3.0.0-M9
- update of test dependency testng to new version to 7.9.0

Version 8.1
-------------

ADDED:

- new constructor to SharedSecretEncryptor with corresponding model
- new constructor to SharedSecretDecryptor with corresponding model

CHANGED:

- update gradle to new version 8.2.1
- update of gradle-plugin dependency 'com.github.ben-manes.versions.gradle.plugin' to new version 0.47.0
- update of gradle-plugin dependency 'org.ajoberstar.grgit:grgit-gradle' to new version 5.2.0
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.19.0
- update of crypt-api dependency version to 8.6
- update of crypt-data dependency version to 8.5
- update of dependency commons-codec dependency version to 2.13.0
- update of dependency commons-io dependency version to 1.16.0
- update of dependency guava version to new version 32.1.1-jre
- update of dependency randomizer to new version 9
- update of dependency file-worker to new version to 11.6
- update of dependency silly-collection to new version to 21
- update of dependency jobj-core to new version 7.1
- update of dependency guava version to new version 32.0.1-jre
- update of test dependency json-extensions to new version 2.4
- update of test dependency checksum-up to new version 2.2
- update of test dependency test-object to new version 7.2
- update of test dependency silly-io to new version 2.2
- update of test dependency testng to new version to 7.8.0

Version 8
-------------

CHANGED:

- update to jdk version 11
- rename of main package from 'io.github.astrapi69.crypto.*' to new 'io.github.astrapi69.mystic.crypt.*'
- update gradle to new version 7.5.1
- update of gradle-plugin dependency 'com.diffplug.spotless:spotless-plugin-gradle' to new minor version 6.10.0
- update of crypt-api dependency version to 8.3
- update of crypt-data dependency version to 8.1
- update of dependency file-worker to new version to 11.1
- update of dependency silly-collection to new version to 20
- update of test dependency test-object to new version 7.1
- update of test dependency jobj-core to new version 6.1
- update of test dependency checksum-up to new version 2.1

Version 7.11
-------------

ADDED:

- new constructor with private key in class PrivateKeyDecryptor
- new constructor with private key in class PrivateKeyGenericDecryptor
- new constructor with public key in class PublicKeyEncryptor
- new constructor with public key in class PublicKeyGenericEncryptor

CHANGED:

- update gradle to new version 7.4
- update of dependency randomizer to new version 8.5
- refactored class PublicKeyHexEncryptor and PrivateKeyHexDecryptor and removed deprecated status

Version 7.10
-------------

ADDED:

- new workflow for build repository with github action 'Java CI with Gradle'
- new gradle-plugin dependency of 'com.diffplug.spotless:spotless-plugin-gradle' for format source code
- new gradle-plugin dependency of 'org.ajoberstar.grgit:grgit-gradle' for create git release tags

CHANGED:

- update gradle to new version 7.3.3
- update gradle-plugin dependency of com.github.ben-manes.versions.gradle.plugin to new version 0.42.0
- update of crypt-api dependency version to 7.7
- update of crypt-data dependency version to 7.11.1
- update of dependency jobj-core to new version 5.3
- update of dependency bouncycastle to new version 1.70
- update of test dependency test-objects to new version 5.7
- update of test dependency silly-io to new version 1.7
- update of test dependency testng to new version to 7.5

Version 7.9
-------------

ADDED:

- new encryptor class CharacterSetEncryptor that can encrypt string objects with the character set key
- new decryptor class CharacterSetDecryptor that can decrypt integer list with the character set key algorithm
- new dependency silly-strings in new version 8.1
- improve gradle build performance by adding new gradle parameters for caching, parallel, configure on demand and file
  watch

CHANGED:

- update gradle to new version 7.3
- update of crypt-api dependency version to 7.6.1
- update of crypt-data dependency version to 7.9
- update of dependency file-worker to new version 8.1

Version 7.8
-------------

ADDED:

- new encryptor class OneTimePadEncryptor that can encrypt byte array with the one time pad algorithm
- new decryptor class OneTimePadDecryptor that can decrypt byte array with the one time pad algorithm
- new generic encryptor class PublicKeyGenericEncryptor that can encrypt serializable objects
- new generic decryptor class PrivateKeyGenericDecryptor that can decrypt the byte array back to the serializable object
- new encryptor class BaseByteArrayEncryptor that can encrypt byte array
- new decryptor class BaseByteArrayDecryptor that can decrypt byte array
- new test dependency json-extensions in version 1.1
- new field in class PBEFileEncryptor for set a custom file extension for the encrypted file
- new flag field in class PBEFileEncryptor if true the given file that will be given for encryption will be deleted
- new field in class PBEFileDecryptor for set a custom file extension for the decrypted file
- new flag field in class PBEFileDecryptor if true the given encrypted file that will be given for decryption will be deleted

CHANGED:

- update gradle to new version 7.1
- changed all dependencies from groupid de.alpharogroup to new groupid io.github.astrapi69
- update gradle-plugin dependency of gradle.plugin.com.hierynomus.gradle.plugins:license-gradle-plugin to new version 0.16.1
- update of dependency randomizer version to 8.3
- update of dependency file-worker to new version 5.9
- update of dependency jobj-core to new version 3.9
- update of dependency crypt-data to new version 7.7
- update of test dependency test-objects to new version 5.5
- update of dependency commons-io to new version 2.11.0
- removed unused test dependency xml-extensions

Version 7.7
-------------

ADDED:

- new encryptor classes that can encrypt byte arrays with a password and the counterpart of it the decryptor
- new encryptor classes that can encrypt String object with a password and the counterpart of it the decryptor
- new encryptor classes that can encrypt File object with a password and the counterpart of it the decryptor

CHANGED:

- update of crypt-api dependency version to 7.5
- update of crypt-data dependency version to 7.6
- update of dependency commons-io dependency version to 2.10.0

Version 7.6
-------------

ADDED:

- new dependency guava in version 30.1.1-jre
- new methods created for most common operations on a keystore object in class KeyStoreExtensions
- new dependency commons-io in version 2.9.0
- new dependency commons-lang3 in version 3.12.0
- new dependency silly-beans in version 1.1

CHANGED:

- update of gradle version to 6.9
- changed to new package io.github.astrapi69
- update of file-worker dependency version to 5.7
- update of crypt-api dependency version to 7.4
- update of crypt-data dependency version to 7.5
- update of checksum-up dependency to version 1.2
- update of bouncycastle dependency version to 1.69
- update of xml-extensions test dependency version to 7.1
- update of testng test dependency version to 7.4.0
- update of test-objects test dependency version to 5.4
- update of com.github.ben-manes.versions.gradle.plugin to new version 0.39.0

Version 7.5
-------------

ADDED:

- new class DigitalSignaturesExtensions that signs and verify byte arrays with MessageDigest
- new class SignatureExtensions that signs and verify byte arrays with Signature
- new class KeyStoreExtensions for handle issues with keyStore objects
- new area 'gradle-plugins versions' for hold the versions of the gradle plugins in gradle.properties
- new jar task for build manifest file

CHANGED:

- update of gradle version to 6.7
- update of commons-codec version to 1.15
- update of silly-collections version to 8.4
- update of bouncycastle version to 1.66
- update of jobj-core version to 3.6
- update of randomizer version to 8
- update of testng test dependency version to 7.3.0
- update of checksum-up test dependency version to 1.1
- update of com.github.ben-manes.versions.gradle.plugin to new version 0.34.0
- extracted project gradle plugin versions to gradle.properties

Version 7.4
-------------

CHANGED:

- removed all lombok dependent imports
- update of silly-collections version to 8
- update of randomizer version to 6.8
- update of file-worker dependency version to 5.5
- update of jobj-core version to 3.5
- update of testng test dependency version to 7.1.1
- removed of junit test dependency
- removed of mockito-core test dependency

Version 7.3
-------------

ADDED:

- new idea run configurations for gradle builds created

CHANGED:

- update of silly-collections version to 5.8
- update of randomizer version to 6.4
- update of file-worker dependency version to 5.4
- update of xml-extensions version to 7.1
- update of testng test dependency version to 7.1.0
- update of junit test dependency version to 4.13-rc-2
- update of mockito-core test dependency version to 3.2.0
- moved xml specific classes to project xml-extensions

Version 7.2
-------------

ADDED:

- new encryption and decryption strings with character set over indexes
- new classes created for create checksums for files, serializable and string objects

Version 7.1.2
-------------

CHANGED:

- update of build.gradle and changed from explicit project name with property reference

Version 7.1.1
-------------

CHANGED:

- update of silly-collections version to 5.4
- update of jobj-core version to 3.3
- removed maven related files and directories
- added new gradle plugins for migration of the maven plugins like license update, publish and version check

Version 7.1
-------------

ADDED:

- gradle as build system
- new encryptor class created for encrypting java object in a generic way
- new decryptor class created for decrypt an encrypted {@link File} object that was previously encrypted and return the decrypted result as generic java object
- feature request for decorating crypt objects initial version implemented

CHANGED:

- update of commons-codec version to 1.13
- update of dependency crypt-api version to 7.2
- update of dependency crypt-data version to 7.2
- update of bouncycastle version to 1.64
- update of randomizer version to 6.3
- update of xml-extensions version to 6.2.1

Version 7
-------------

CHANGED:

- removed depracated class CryptConst
- changed from modules to simple project
- moved crypt-api to own project
- moved crypt-data to own project
- moved crypt-core to the top of this project so crypt-core is now mystic-crypt
- new method in the utility class Hasher with private key parameter created

Version 6
-------------

ADDED:

- new dependency jobj-core in version 3.2.1 added
- new dependency jaxb-api in version 2.3.1 added
- new dependency jobj-contract-verifier in version 3.2 added

CHANGED:

- update of parent version to 5.2
- constant class CryptConst tags as deprecated, will be removed in next minor release
- update of guava version to 27.1-jre
- update of commons-codec version to 1.12
- update of bouncycastle version to 1.62
- update of file-worker version to 5.2
- update of jcommons-lang version to 5.2.2
- update of test-objects version to 5.2
- update of silly-collections version to 5.2.1
- update of randomizer version to 6.1
- update of commons-codec version to 1.12
- change provider of code coverage to codecov.io

Version 5.8
-------------

CHANGED:

- update of parent version to 4.6
- update of file-worker version to 5.1
- update of jcommons-lang version to 5.1.1
- update of test-objects version to 5.0.1
- update of silly-collections version to 5.1

Version 5.7
-------------

CHANGED:

- update of parent version to 4.5
- update of file-worker version to 5.0.1
- update of jcommons-lang version to 5.1
- update of silly-collections version to 5
- update of randomizer version to 5.6
- update of guava version to 27.0.1-jre

Version 5.6
-------------

ADDED:

- new enum value NEGATECASE in Operation class that indicates to negate the case of the given character value
- new blockchain classes created for Block, Address and Transaction
- new extension created class for simple obfuscation
- new hash methods created for hash blocks in a blockchain and calculate the merkle root hash
- new obfuscation test data for unit test
- new lombok.config files added to projects

CHANGED:

- moved obfuscation classes to appropriate packages
- update of silly-collections version to 4.34.1
- unit tests extended for improve code coverage
- simple obfuscation implementation improved

Version 5.5
-------------

ADDED:

- new methods for encode and decode string objects in HexExtensions class created
- new enum created that holds union words for chaining algorithms

CHANGED:

- update of parent version to 4.1
- update of file-worker version to 4.23
- update of jcommons-lang version to 4.35
- update of resourcebundle-inspector version to 3
- update of guava version to 26.0-jre

Version 5.4
-------------

ADDED:

- new unit tests created

CHANGED:

- deleted deprecated class
- deleted unit test class deprecated class
- cleaned up of exclude classes in code coverage maven plugin

Version 5.3
-------------

CHANGED:

- javadoc improved and extended
- deleted deprecated methods and classes
- unit tests extended for improve code coverage

Version 5.2
-------------

CHANGED:

- moved auth relevant projects to own [project](https://github.com/astrapi69/auth)
- update of parent version to 4
- removed unneeded .0 at the end of version
- update of file-worker version to 4.22
- update of jcommons-lang version to 4.34
- update of test-objects version to 4.28
- update of silly-collections version to 4.33
- update of jobject-extensions version to 1.12
- update of resourcebundle-inspector version to 2.22
- update of randomizer version to 5.4
- update of bouncycastle version to 1.60
- update of guava version to 25.1-jre
- unit tests extended for improve code coverage

Version 5.1.0
-------------

ADDED:

- moved all left intefaces to the api projects
- moved all enums to the api projects
- provide new package.html for the javadoc of new packages

CHANGED:

- moved random relevant projects to own [project](https://github.com/astrapi69/randomizer)
- update of dependency version of silly-collections
- update of dependency version of jcommons-lang
- update of dependency version of file-worker
- update of dependency version of resourcebundle-inspector
- update of dependency version of jobject-extensions
- unit tests extended for improve code coverage


Version 5.0.0
-------------

ADDED:

- this changelog file
- protect and encrypt private key with password
- write protected private key with password to a file
- paypal button as markdown added
- new classes that declares simple and complex rules for obfuscation of characters
- moved intefaces to new api projects
- added new meanbean dependency for better unit testing of beans
- provide package.html for the javadoc of packages

CHANGED:

- interfaces moved to api projects
- moved several classes to appropriate named packages
- javadoc improved and extended
- deleted deprecated classes
- en- and decryption of file extended
- refactoring: moved classes to appropriate package
- Obfuscation classes uses now guava BiMap

Version 4.24.0
-------------

ADDED:

- new eclipse launch scripts created
- created PULL_REQUEST_TEMPLATE.md file
- created CODE_OF_CONDUCT.md file
- created CONTRIBUTING.md file
- created GoogleMapsUrlSigner class that is a possible solution to that [issue](https://github.com/astrapi69/mystic-crypt/issues/6)
- created new intefaces of blockchain domain
- added guava dependency

CHANGED:

- refactoring of several classes
- update of parent version
- update of dependency version of silly-collections
- update of dependency version of jcommons-lang
- update of dependency version of file-worker
- update of dependency version of test-objects
- sorted pom.xml's

Version 4.23.0
-------------

ADDED:

- new eclipse launch scripts created

CHANGED:

- update of dependency version of silly-collections
- update of dependency version of jcommons-lang
- update of parent version
- update of dependency version of file-worker

Version 4.22.0
-------------

ADDED:

- created new CertificateExtensions, HashExtensions class
- added new reader method for der files
- javadoc image in the READE.md added with a reference to the online javadoc site
- mvn depencencies diagramm image added in the READE.md

CHANGED:

- extended reader and writer methods
- unit tests improved and extended
- javadoc improved and extended
- update of parent version

Version 4.21.0
-------------

ADDED:

- added jsr305 dependency
- new method in CertFactory for create a x509 cert v1
- created new unit tests
- code coverage added
- created new SecureRandomBuilder, CertificateReader and CertificateWriter classes

CHANGED:

- unit tests improved
- javadoc improved and extended

Version 4.20.0
-------------

ADDED:

- created new model class SignInWithRedirectionModel with redirection

CHANGED:

- moved mystic-crypt-ui project to own repository

Version 4.19.0
-------------

ADDED:

- initial version of a obfuscate demo

Version 4.18.0
-------------

ADDED:

- created panels for the demo app
- new enum KeySize created that holds the bit size for private keys
- new class EnableButtonBehavior created for demo project
- create new CipherTypes.dat file that contain ciphers
- generate key pair keys with gui for demo project

CHANGED:

- gui examples extended in the demo project

Version 4.17.0
-------------

ADDED:

- new project mystic-crypt-ui for demos created
- created readers and writers for public and private keys
- new method for resolve the public key from a private key
- new abstract classes for encrypt and decrypt

CHANGED:

- update of license headers
- refactoring: moved several classes to appropriate packages
- optimized factory for cipher creation

Version 4.16.0
-------------

ADDED:

- chainable encryptor and decryptor created
- created new project crypt-data

CHANGED:

- moved all algorithms and enums to the new project crypt-data

Version 4.15.0
-------------

ADDED:

- new classes for encryption and decryption with public and private keys
  that take byte arrays as arguments in the encryption and decryption process
- new class for build a SecureRandom object
- new factory for Certificate object creation
- new inteface Cryptor created for define the operation mode
- new factory class for KeyStore object

CHANGED:

- javadoc extended and improved
- rename of interfaces from encryptor and decryptor
- extended crypt model and adapted related classes
- update of documentation in README.md file

Version 4.14.0
-------------

ADDED:

- new encryptor and decryptor classes for base64 pem files created
- new enum for modes, paddings created
- created new crypt model and extracted all relevant data to the crypt model

CHANGED:

- update of several dependencies versions
- renamed GenericCryptor to AbstractCryptor
- update the abstract cryptor to the new crypt model
- unit tests improved
- javadoc extended and improved

Version 4.13.0
-------------

CHANGED:

- update of several dependencies versions

Version 4.12.0
-------------

ADDED:

- new exception for security created

Version 4.11.0
-------------

ADDED:

- new method for create a random token

CHANGED:

- update of license header from all files

Version 4.10.0
-------------

ADDED:

- create new top25pw.txt for unit tests with WordlistProcessorTest
- create KeyPairAlgorithm class
- create new enum for mac algorithms
- create new interface generators for random data

CHANGED:

- update of Algorithm interface and RandomExtensions class


Version 4.9.0
-------------

ADDED:

- new class Credentials created

CHANGED:

- documentation of README.md file improved and extended
- update of several dependencies versions

Version 4.8.0
-------------

ADDED:

- using git-flow for new releases
- added license header to all files
- new AuthenticationResult class created for authentication

CHANGED:

- documentation of README.md file improved and extended
- javadoc improved and extended

Version 4.7.0
-------------

ADDED:

- New factory classes and new abstract classes for en and decrypting

CHANGED:

- resourcebundle-inspector version upgrade to 2.7.0


Version 4.6.0
-------------

ADDED:

- created new abstract cryptor class with callback methods

CHANGED:

- update of parent version

...

Version 4.2.0
-------------

CHANGED:

- rename of classes to a more appropriate name
- javadoc improved and extended

Version 4.1.0
-------------

CHANGED:

- javadoc improved and extended
- renamed util classes
- deleted depracated classes

Version 4.0.0
-------------

ADDED:

- moved project jaulp.security to mystic-crypt and rename it to auth-security
- created a simple wordlist processor that was requested from an issue

CHANGED:

- new major version 4.0.0 and using new jdk version 8
- altered .travis.yml email address
- update of lombok version to 1.16.6

Version 3.12.0
-------------

ADDED:

- created new maven profile for deploy on sonatype

CHANGED:

- maven-compiler-plugin.version updated to 3.3
- maven-javadoc-plugin.version updated to 2.10.3
- nexus-staging-maven-plugin version updated to version 1.6.5
- Refactoring from method parameters and made method parameters final

Version 3.11.0
-------------

ADDED:

- added flattr image for donations
- added .travis.yml file and build-status image
- moved jaulp.random project as new module project randomizer in parent project mystic-crypt

CHANGED:

- update of lombok version to 1.16.4
- javadoc extended and improved

Version 3.10.0
-------------

ADDED:

- initial version of mystic-crypt
- moved from project jaulp.core
- adoption of version from jaulp.core

CHANGED:

- javadoc extended and improved

-------------

Notable links:
[keep a changelog](http://keepachangelog.com/en/1.0.0/) Don’t let your friends dump git logs into changelogs
