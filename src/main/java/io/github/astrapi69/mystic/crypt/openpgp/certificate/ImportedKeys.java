/*
 * The MIT License
 *
 * Copyright (C) 2015 Asterios Raptis
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package io.github.astrapi69.mystic.crypt.openpgp.certificate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPImplementation;

import io.github.astrapi69.throwable.RuntimeExceptionDecorator;

/**
 * The public keys of a file as an import into a key ring leaves them there: every key once, with
 * the signatures of all its copies. A file can hold a key several times, and a copy one of its
 * subkeys several times, each time with other signatures behind it. A revocation counts for the key
 * it verifies against, wherever in the file it stands
 */
public final class ImportedKeys
{

	private static final HexFormat UPPER_CASE_HEX = HexFormat.of().withUpperCase();

	private final List<OpenPGPCertificate> certificates;

	/**
	 * The signatures of blocks that hold no key, the revocations behind every copy of every key,
	 * and the keys themselves: a designated revoker is one of them, or not at hand
	 */
	private final RestOfTheFile file;

	/** What the keys that were asked say of themselves */
	private final Map<OpenPGPCertificate, KeySelfSignatures> selfSignatures = new HashMap<>();

	/**
	 * Puts the copies of every key together
	 *
	 * @param read
	 *            the keys as they were read, in the order of the file
	 * @param looseSignatures
	 *            the signatures of blocks that hold no key, a revocation certificate for example
	 * @param implementation
	 *            what the merged keys are made with
	 */
	public ImportedKeys(final List<OpenPGPCertificate> read,
		final List<PGPSignature> looseSignatures, final OpenPGPImplementation implementation)
	{
		this(joined(read, implementation), Stream.concat(looseSignatures.stream(),
			// as they were read: Bouncy Castle keeps one of two copies that differ in a part nobody
			// signed, whichever comes first
			read.stream()
				.flatMap(copy -> KeyRevocations.behind(copy.getPGPPublicKeyRing()).stream()))
			.toList());
	}

	private ImportedKeys(final List<OpenPGPCertificate> certificates,
		final List<PGPSignature> signatures)
	{
		this.certificates = certificates;
		this.file = new RestOfTheFile(signatures, RestOfTheFile.byFingerprint(
			certificates.stream().map(OpenPGPCertificate::getPGPPublicKeyRing).toList()));
	}

	/**
	 * The keys of a key ring, where an import has been done: every key stands there once and every
	 * revocation with the key it is of, so none is looked for behind the others. A designated
	 * revoker is
	 *
	 * @param certificates
	 *            the keys as the key ring holds them
	 * @return these keys
	 */
	public static ImportedKeys ofAKeyRing(final List<OpenPGPCertificate> certificates)
	{
		return new ImportedKeys(List.copyOf(certificates), List.of());
	}

	private static List<OpenPGPCertificate> joined(final List<OpenPGPCertificate> read,
		final OpenPGPImplementation implementation)
	{
		Map<Object, List<OpenPGPCertificate>> copies = new LinkedHashMap<>();
		read.forEach(certificate -> copies.computeIfAbsent(canCertify(certificate)
			? nameOf(certificate.getPrimaryKey().getPGPPublicKey())
			: certificate, anotherKey -> new ArrayList<>()).add(certificate));
		return copies.values().stream().map(copiesOfOne -> asOne(copiesOfOne, implementation))
			.toList();
	}

	/**
	 * Every key of the file once
	 *
	 * @return the keys in the order in which the file names them first
	 */
	public List<OpenPGPCertificate> certificates()
	{
		return certificates;
	}

	/**
	 * What a key of the file says of itself. It is one answer however often it is asked for, so
	 * that the signatures of the key are verified once
	 *
	 * @param certificate
	 *            one of {@link #certificates()}
	 * @return its self-signatures, read with everything the file holds
	 */
	public KeySelfSignatures selfSignaturesOf(final OpenPGPCertificate certificate)
	{
		return selfSignatures.computeIfAbsent(certificate,
			asked -> new KeySelfSignatures(asked, file));
	}

	/**
	 * One key with the signatures of all its copies: its primary key and its subkeys, each once. A
	 * primary key that stands among its own subkeys as well is another key there
	 */
	private static OpenPGPCertificate asOne(final List<OpenPGPCertificate> copies,
		final OpenPGPImplementation implementation)
	{
		int read = 0;
		Map<String, List<PGPPublicKey>> copiesOfKeys = new LinkedHashMap<>();
		for (OpenPGPCertificate copy : copies)
		{
			for (PGPPublicKey key : copy.getPGPPublicKeyRing())
			{
				copiesOfKeys.computeIfAbsent(key.isMasterKey() + nameOf(key),
					anotherKey -> new ArrayList<>()).add(key);
				read++;
			}
		}
		// made again it would be the same key, and Bouncy Castle takes long for one that somebody
		// filled with user IDs
		return read == copiesOfKeys.size() || !canCertify(copies.getFirst())
			? copies.getFirst()
			: new OpenPGPCertificate(
				new PGPPublicKeyRing(
					copiesOfKeys.values().stream().map(ImportedKeys::joined).toList()),
				implementation, implementation.policy());
	}

	/**
	 * Whether the primary key is one that can sign. One that can only encrypt vouches for nothing,
	 * itself included, so every copy of it stays as it was read: Bouncy Castle puts no key together
	 * that begins with such a one
	 */
	private static boolean canCertify(final OpenPGPCertificate certificate)
	{
		return certificate.getPrimaryKey().getPGPPublicKey().isMasterKey();
	}

	/**
	 * The copies of a key as one, joined by halves: each step reads every signature that was
	 * collected so far, and a file can hold thousands of copies
	 */
	private static PGPPublicKey joined(final List<PGPPublicKey> copies)
	{
		int half = copies.size() / 2;
		return half == 0
			? copies.getFirst()
			: joined(joined(copies.subList(0, half)), joined(copies.subList(half, copies.size())));
	}

	/** Leaving out a copy that cannot be joined could leave out its revocation: it ends the read */
	private static PGPPublicKey joined(final PGPPublicKey known, final PGPPublicKey copy)
	{
		return RuntimeExceptionDecorator
			.decorate(() -> PGPPublicKey.join(known, copy, false, false));
	}

	/** Its fingerprint, and the key ID as well: the fingerprint of version 3 does not cover it */
	private static String nameOf(final PGPPublicKey key)
	{
		return UPPER_CASE_HEX.formatHex(key.getFingerprint())
			+ UPPER_CASE_HEX.toHexDigits(key.getKeyID());
	}
}
