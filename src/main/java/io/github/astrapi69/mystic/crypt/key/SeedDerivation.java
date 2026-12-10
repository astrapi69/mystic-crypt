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
package io.github.astrapi69.mystic.crypt.key;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.KeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.util.Arrays;

import io.github.astrapi69.crypt.api.algorithm.MacAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.key.PrivateKeyExtensions;
import io.github.astrapi69.mystic.crypt.mac.HmacExtensions;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * Hierarchical key derivation from a seed after SLIP-0010, hardened only, for ed25519 and
 * curve25519 (#163).
 * <p>
 * One seed, many keys: every key is a path below the same master node, so the seed is the only
 * thing that has to be backed up. A derivation is a recovery format - a key restored in ten years
 * has to be the same key - which is why this follows a published standard with test vectors instead
 * of an own construction, and why it lives here, once, instead of in every consumer.
 * <p>
 * The only primitive is HMAC-SHA512 ({@link HmacExtensions}); there is no curve arithmetic, because
 * SLIP-0010 defines only hardened children for these two curves. Every index is therefore taken as
 * hardened and a path is given as plain numbers: {@code 44, 0, 0} is {@code m/44'/0'/0'}.
 *
 * @see <a href="https://github.com/satoshilabs/slips/blob/master/slip-0010.md">SLIP-0010</a>
 */
public final class SeedDerivation
{

	/** The shortest seed BIP-32 allows, 128 bits */
	public static final int SEED_MINIMUM = 16;

	/** The longest seed BIP-32 allows, 512 bits */
	public static final int SEED_MAXIMUM = 64;

	private static final int HARDENED = 0x8000_0000;

	private static final int HALF = 32;

	/**
	 * Which tree a key comes from. The name is the HMAC key of the master node, so the same seed
	 * gives unrelated keys on the two curves
	 */
	public enum Curve
	{
		/** signing keys, Ed25519 */
		ED25519("ed25519 seed", KeyPairGeneratorAlgorithm.Ed25519, NamedParameterSpec.ED25519),

		/** key agreement keys, X25519 */
		CURVE25519("curve25519 seed", KeyPairGeneratorAlgorithm.X25519, NamedParameterSpec.X25519);

		private final byte[] masterKey;

		private final KeyPairGeneratorAlgorithm algorithm;

		private final NamedParameterSpec parameters;

		Curve(final String masterKey, final KeyPairGeneratorAlgorithm algorithm,
			final NamedParameterSpec parameters)
		{
			this.masterKey = masterKey.getBytes(StandardCharsets.US_ASCII);
			this.algorithm = algorithm;
			this.parameters = parameters;
		}
	}

	/**
	 * A point in the tree: a private key and the chain code that derives its children. Both are
	 * handed out as copies, so no caller can change what another one reads.
	 * <p>
	 * A node keeps its own copy of both until it is closed, which overwrites them (#422):
	 *
	 * <pre>
	 * try (SecretCopies copies = SecretCopies.open();
	 * 	SeedDerivation.Node node = SeedDerivation.derive(curve, seed, 44, 0, 0))
	 * {
	 * 	byte[] key = copies.hold(node.privateKey());
	 * 	// use the key
	 * }
	 * </pre>
	 *
	 * A closed node hands out nothing, because zeros in the place of a key would be taken for a
	 * key. A node that is never closed behaves as before 14.0: its copies stay until the garbage
	 * collector takes them. A key is handed out whole or refused, also when another thread closes
	 * the node meanwhile. A test that watches with {@link SecretCopies#watch} is shown a node's
	 * copies on the thread that closes it.
	 */
	public static final class Node implements AutoCloseable
	{

		private final SecretCopies copies = SecretCopies.open();

		private final byte[] privateKey;

		private final byte[] chainCode;

		private boolean closed;

		private Node(final byte[] privateKey, final byte[] chainCode)
		{
			this.privateKey = copies.hold(privateKey);
			this.chainCode = copies.hold(chainCode);
		}

		/**
		 * The 32 bytes of the private key at this point
		 *
		 * @return a copy, which is the caller's to overwrite
		 * @throws IllegalStateException
		 *             if the node is closed
		 */
		public synchronized byte[] privateKey()
		{
			return unlessClosed(privateKey).clone();
		}

		/**
		 * The 32 bytes that, with the key, derive the children
		 *
		 * @return a copy, which is the caller's to overwrite
		 * @throws IllegalStateException
		 *             if the node is closed
		 */
		public synchronized byte[] chainCode()
		{
			return unlessClosed(chainCode).clone();
		}

		/**
		 * Overwrites the private key and the chain code this node holds. Closing a closed node does
		 * nothing
		 */
		@Override
		public synchronized void close()
		{
			if (closed)
			{
				return;
			}
			closed = true;
			copies.close();
		}

		private byte[] unlessClosed(final byte[] part)
		{
			if (closed)
			{
				throw new IllegalStateException(
					"this node is closed: its private key and its chain code are overwritten");
			}
			return part;
		}
	}

	private SeedDerivation()
	{
	}

	/**
	 * The node at a path below the master node of a seed.
	 * <p>
	 * Of what the derivation computes, only the returned node is left when this returns: each
	 * digest, each child's input, which holds its parent's key, and every node above the returned
	 * one are overwritten (#422). A seed or a path that is refused is refused before anything is
	 * computed, and the path is read once, so a caller that changes its array meanwhile changes
	 * nothing here. Out of reach are the copies the JDK makes inside {@code Mac} and
	 * {@code SecretKeySpec}.
	 *
	 * @param curve
	 *            the tree
	 * @param seed
	 *            16 to 64 bytes
	 * @param path
	 *            the child indices, each one hardened; none means the master node
	 * @return the node, to be closed once its key is taken
	 * @throws IllegalArgumentException
	 *             for a seed of the wrong length or a negative index
	 */
	public static Node derive(final Curve curve, final byte[] seed, final int... path)
	{
		if (seed.length < SEED_MINIMUM || seed.length > SEED_MAXIMUM)
		{
			throw new IllegalArgumentException("a seed is " + SEED_MINIMUM + " to " + SEED_MAXIMUM
				+ " bytes, and this one is " + seed.length + " bytes");
		}
		final int[] indices = path.clone();
		for (int index : indices)
		{
			requireChildIndex(index);
		}
		Node node = split(HmacExtensions.hmac(MacAlgorithm.HmacSHA512, curve.masterKey, seed));
		for (int index : indices)
		{
			try (Node parent = node)
			{
				node = child(parent, index);
			}
		}
		return node;
	}

	/**
	 * The key pair at a path below the master node of a seed: Ed25519 on the ed25519 tree, X25519
	 * on the curve25519 tree. The node the key is taken from is closed, so nothing this class holds
	 * is left of the derivation. Out of reach, besides the copies {@link #derive} names, are the
	 * copy of the 32 bytes the JDK's key spec makes and the encoding of the private key the public
	 * key is computed from.
	 *
	 * @param curve
	 *            the tree
	 * @param seed
	 *            16 to 64 bytes
	 * @param path
	 *            the child indices, each one hardened
	 * @return the key pair
	 * @throws IllegalArgumentException
	 *             for a seed of the wrong length or a negative index
	 */
	public static KeyPair keyPairOf(final Curve curve, final byte[] seed, final int... path)
	{
		try (Node node = derive(curve, seed, path))
		{
			KeySpec spec = curve == Curve.ED25519
				? new EdECPrivateKeySpec(curve.parameters, node.privateKey)
				: new XECPrivateKeySpec(curve.parameters, node.privateKey);
			PrivateKey privateKey = KeyFactory.getInstance(curve.algorithm.getAlgorithm())
				.generatePrivate(spec);
			return new KeyPair(PrivateKeyExtensions.generatePublicKey(privateKey), privateKey);
		}
		catch (GeneralSecurityException missing)
		{
			// both are part of every JDK since 15, and the key was just made from 32 bytes
			throw new IllegalStateException(
				"this Java runtime cannot make a " + curve.algorithm + " key pair", missing);
		}
	}

	private static void requireChildIndex(final int index)
	{
		if (index < 0)
		{
			throw new IllegalArgumentException("a child index counts from 0 to " + Integer.MAX_VALUE
				+ " and is hardened by the derivation itself, unlike " + index);
		}
	}

	/** The child of a node; its input, which holds the parent's key, is overwritten once hashed */
	private static Node child(final Node parent, final int index)
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			byte[] material = copies.hold(ByteBuffer.allocate(1 + HALF + Integer.BYTES).put((byte)0)
				.put(parent.privateKey).putInt(index | HARDENED).array());
			return split(HmacExtensions.hmac(MacAlgorithm.HmacSHA512, parent.chainCode, material));
		}
	}

	/** The node of a digest: its halves are copied into the node, and the digest is overwritten */
	private static Node split(final byte[] digest)
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			copies.hold(digest);
			return new Node(Arrays.copyOfRange(digest, 0, HALF),
				Arrays.copyOfRange(digest, HALF, 2 * HALF));
		}
	}
}
