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
package io.github.astrapi69.mystic.crypt.pw;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The reader of every format a file sealed with a passphrase comes in across this family (#306,
 * astrapi69/mystic-crypt-ui#877): the window's {@code MCFILE1}, the command line's {@code MCFILE},
 * and the released {@code MCRYPT}. It starts with what the window really wrote.
 */
class PassphraseFileFormatTest
{

	private static final char[] PASSPHRASE = "a passphrase for the reader".toCharArray();

	private static final byte[] PLAINTEXT = "what was sealed".getBytes(StandardCharsets.UTF_8);

	private static final byte[] MCFILE_MAGIC = "MCFILE".getBytes(StandardCharsets.US_ASCII);

	private static final byte[] MCFILE1_MAGIC = "MCFILE1".getBytes(StandardCharsets.US_ASCII);

	@Test
	void aFileTheWindowWrote_isAnMcfile1AndOpens() throws Exception
	{
		byte[] windowFile = WindowFixtures.fileBytes();

		assertEquals(List.of(PassphraseFileFormat.MCFILE1),
			PassphraseFileFormat.readingsOf(windowFile));
		assertArrayEquals(WindowFixtures.filePlaintext(),
			PassphraseFileFormat.open(windowFile, WindowFixtures.PASSPHRASE.toCharArray()));
	}

	@Test
	void aFileTheWindowWrote_isNotTriedAsAnMcfile() throws Exception
	{
		// read as an MCFILE its count is 1 124 075 815: develop's decrypt derived that long, 269.6
		// s
		// with the right passphrase and 274.2 s with a wrong one, and then said it was wrong
		assertEquals(List.of(PassphraseFileFormat.MCFILE1),
			PassphraseFileFormat.readingsOf(WindowFixtures.fileBytes()));
	}

	@Test
	void aTextTheWindowWrote_isAnMcfile1AndOpens() throws Exception
	{
		byte[] windowText = WindowFixtures.textBytes();

		assertEquals(List.of(PassphraseFileFormat.MCFILE1),
			PassphraseFileFormat.readingsOf(windowText));
		assertEquals(WindowFixtures.TEXT_PLAINTEXT,
			new String(
				PassphraseFileFormat.open(windowText, WindowFixtures.PASSPHRASE.toCharArray()),
				StandardCharsets.UTF_8));
	}

	/**
	 * Content in one format, sealed the way its writer seals it
	 *
	 * @param format
	 *            the format
	 * @param content
	 *            the sealed bytes
	 */
	record Sealed(PassphraseFileFormat format, byte[] content) {
		@Override
		public String toString()
		{
			return format.name();
		}
	}

	static Stream<Sealed> sealedInEveryFormat() throws Exception
	{
		return Stream.of(
			new Sealed(PassphraseFileFormat.MCFILE,
				PassphraseEnvelope.encrypt(MCFILE_MAGIC, PLAINTEXT, PASSPHRASE)),
			new Sealed(PassphraseFileFormat.MCFILE1,
				PassphraseEnvelope.encrypt(MCFILE1_MAGIC, PLAINTEXT, PASSPHRASE)),
			new Sealed(PassphraseFileFormat.MCRYPT,
				PassphraseCryptor.encrypt(PASSPHRASE.clone(), PLAINTEXT)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("sealedInEveryFormat")
	void contentInEveryFormat_isToldByItsHeaderAndOpens(final Sealed sealed) throws Exception
	{
		assertEquals(sealed.format(), PassphraseFileFormat.readingsOf(sealed.content()).get(0),
			"tried first as the format it was sealed in");
		assertArrayEquals(PLAINTEXT, PassphraseFileFormat.open(sealed.content(), PASSPHRASE));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("sealedInEveryFormat")
	void aWrongPassphrase_isRefusedAsOursButNotOpening(final Sealed sealed)
	{
		assertThrows(SecurityException.class,
			() -> PassphraseFileFormat.open(sealed.content(), "wrong".toCharArray()));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("sealedInEveryFormat")
	void thePassphrase_isReadAndLeftAsItWas(final Sealed sealed) throws Exception
	{
		char[] passphrase = PASSPHRASE.clone();

		PassphraseFileFormat.open(sealed.content(), passphrase);

		assertArrayEquals(PASSPHRASE, passphrase,
			"the caller owns the array, as with PassphraseEnvelope, also for MCRYPT");
	}

	/**
	 * The one format both writers of the family write since mystic-crypt-ui#983: the command line's
	 * {@code MCFILE}, which opens read as an {@code MCFILE} and nothing else
	 */
	@Test
	void seal_writesAnMcfile() throws Exception
	{
		byte[] sealed = PassphraseFileFormat.seal(PLAINTEXT, PASSPHRASE);

		assertArrayEquals(MCFILE_MAGIC, Arrays.copyOf(sealed, MCFILE_MAGIC.length));
		assertArrayEquals(PLAINTEXT, PassphraseEnvelope.decrypt(MCFILE_MAGIC, sealed, PASSPHRASE));
	}

	@ParameterizedTest(name = "{0} bytes")
	@ValueSource(ints = { 0, 1, 1 << 20 })
	void whatSealWrites_opensThroughOpen(final int length) throws Exception
	{
		byte[] plaintext = new byte[length];
		Arrays.fill(plaintext, (byte)'x');

		assertArrayEquals(plaintext, PassphraseFileFormat
			.open(PassphraseFileFormat.seal(plaintext, PASSPHRASE), PASSPHRASE));
	}

	@Test
	void seal_readsThePassphraseAndLeavesItAsItWas() throws Exception
	{
		char[] passphrase = PASSPHRASE.clone();

		PassphraseFileFormat.seal(PLAINTEXT, passphrase);

		assertArrayEquals(PASSPHRASE, passphrase, "the caller owns the array, as with open");
	}

	static Stream<Arguments> passphrasesThatProtectNothing()
	{
		return Stream.of(
			Arguments.of(Named.of("empty", new char[0]), IllegalArgumentException.class),
			Arguments.of(Named.of("null", null), NullPointerException.class));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("passphrasesThatProtectNothing")
	void seal_refusesAPassphraseThatProtectsNothing(final char[] passphrase,
		final Class<? extends RuntimeException> refusal)
	{
		assertThrows(refusal, () -> PassphraseFileFormat.seal(PLAINTEXT, passphrase));
	}

	static Stream<byte[]> notSealed()
	{
		return Stream.of(null, new byte[0], "MCFIL".getBytes(StandardCharsets.US_ASCII),
			"just a text file".getBytes(StandardCharsets.US_ASCII),
			"MCRDB2 is the vault, not a file".getBytes(StandardCharsets.US_ASCII));
	}

	@ParameterizedTest
	@MethodSource("notSealed")
	void contentInNoFormat_hasNoFormatAndIsRefusedNamingTheMarkers(final byte[] content)
	{
		assertEquals(List.of(), PassphraseFileFormat.readingsOf(content));

		IllegalArgumentException refusal = assertThrows(IllegalArgumentException.class,
			() -> PassphraseFileFormat.open(content, PASSPHRASE));

		assertTrue(
			refusal.getMessage().contains("marker")
				&& refusal.getMessage().contains("MCFILE, MCFILE1 or MCRYPT"),
			refusal.getMessage());
	}

	/**
	 * Content of one format cut short behind its marker
	 *
	 * @param format
	 *            the format whose marker it starts with
	 * @param content
	 *            the bytes
	 * @param refusalNames
	 *            what the refusal says
	 */
	record CutShort(PassphraseFileFormat format, byte[] content, String refusalNames) {
		@Override
		public String toString()
		{
			return format.name() + ", " + content.length + " bytes";
		}
	}

	static Stream<CutShort> cutShortInEveryFormat()
	{
		return Stream.of(new CutShort(PassphraseFileFormat.MCFILE, MCFILE_MAGIC, "truncated"),
			new CutShort(PassphraseFileFormat.MCFILE1, MCFILE1_MAGIC, "truncated"),
			// PassphraseCryptor's own refusal: its header check also covers the length
			new CutShort(PassphraseFileFormat.MCRYPT,
				ByteBuffer.allocate(PassphraseCryptor.MAGIC.length + 1).put(PassphraseCryptor.MAGIC)
					.put(PassphraseCryptor.FORMAT_VERSION).array(),
				"'MCRYPT' and format version 1"));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("cutShortInEveryFormat")
	void contentCutShortBehindItsMarker_isRefusedAsNotOpenableAtAll(final CutShort cutShort)
	{
		IllegalArgumentException refusal = assertThrows(IllegalArgumentException.class,
			() -> PassphraseFileFormat.open(cutShort.content(), PASSPHRASE));

		assertTrue(refusal.getMessage().contains(cutShort.refusalNames()), refusal.getMessage());
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("sealedInEveryFormat")
	void alteredContent_isRefusedAsOursButNotOpening(final Sealed sealed)
	{
		byte[] altered = sealed.content().clone();
		altered[altered.length - 1] ^= 0x01;

		SecurityException refusal = assertThrows(SecurityException.class,
			() -> PassphraseFileFormat.open(altered, PASSPHRASE));

		assertTrue(refusal.getMessage().contains("the passphrase is wrong or the data was altered"),
			refusal.getMessage());
	}

	/**
	 * A null passphrase is refused with the NullPointerException open documents, before the content
	 * is looked at: content in none of the formats does not turn it into another refusal
	 */
	@Test
	void aNullPassphrase_isRefusedBeforeTheContentIsLookedAt()
	{
		final byte[] notSealed = "not sealed".getBytes(StandardCharsets.US_ASCII);

		assertThrows(NullPointerException.class, () -> PassphraseFileFormat.open(notSealed, null));
	}

	@Test
	void theMarkerOfMcrypt_isPassphraseCryptorsOwn()
	{
		byte[] sealed = PassphraseCryptor.encrypt(PASSPHRASE.clone(), PLAINTEXT);

		assertArrayEquals(PassphraseCryptor.MAGIC, Arrays.copyOf(sealed, 6));
		assertEquals(List.of(PassphraseFileFormat.MCRYPT), PassphraseFileFormat.readingsOf(sealed));
	}

	/**
	 * An {@code MCFILE} whose salt begins with the byte {@code '1'} starts with {@code MCFILE1}:
	 * one file in 256 that {@code encrypt} writes. Read as an {@code MCFILE1}, its iteration count
	 * is the real one shifted by a byte, 600 000 * 256 plus a byte of the payload
	 */
	@Test
	void anMcfileWhoseSaltBeginsWithOne_isAnMcfileAndOpens() throws Exception
	{
		byte[] salt = saltWith(0, (byte)'1');
		byte[] sealed = PassphraseEnvelope.seal(MCFILE_MAGIC, PLAINTEXT, PASSPHRASE, salt,
			PassphraseEnvelope.ITERATIONS);
		assertArrayEquals(MCFILE1_MAGIC, Arrays.copyOf(sealed, 7), "the header reads MCFILE1");

		assertEquals(List.of(PassphraseFileFormat.MCFILE), PassphraseFileFormat.readingsOf(sealed));
		assertArrayEquals(PLAINTEXT, PassphraseFileFormat.open(sealed, PASSPHRASE));
		assertThrows(SecurityException.class,
			() -> PassphraseFileFormat.open(sealed, "wrong".toCharArray()));
	}

	/**
	 * Every {@code MCFILE1} starts with {@code MCFILE}. Read as an {@code MCFILE}, its iteration
	 * count is {@code salt[15] * 2^24 + 2343}: beyond belief unless the last salt byte is 0
	 */
	@Test
	void anMcfile1WhoseSaltEndsWithZero_isTriedAsAnMcfile1First() throws Exception
	{
		byte[] sealed = PassphraseEnvelope.seal(MCFILE1_MAGIC, PLAINTEXT, PASSPHRASE,
			saltWith(15, (byte)0), PassphraseEnvelope.ITERATIONS);

		assertEquals(List.of(PassphraseFileFormat.MCFILE1, PassphraseFileFormat.MCFILE),
			PassphraseFileFormat.readingsOf(sealed));
		assertArrayEquals(PLAINTEXT, PassphraseFileFormat.open(sealed, PASSPHRASE));
		assertThrows(SecurityException.class,
			() -> PassphraseFileFormat.open(sealed, "wrong".toCharArray()));
	}

	@Test
	void anMcfile1WhoseSaltEndsWithOne_isNotTriedAsAnMcfileAtAll() throws Exception
	{
		byte[] sealed = PassphraseEnvelope.seal(MCFILE1_MAGIC, PLAINTEXT, PASSPHRASE,
			saltWith(15, (byte)1), PassphraseEnvelope.ITERATIONS);

		assertEquals(List.of(PassphraseFileFormat.MCFILE1),
			PassphraseFileFormat.readingsOf(sealed));
	}

	@Test
	void aHeaderWhereNeitherReadingIsBelievable_isTriedAsWhatItsMarkerSays()
	{
		byte[] header = ByteBuffer.allocate(40).put(MCFILE1_MAGIC).put(saltWith(15, (byte)0x7f))
			.putInt(Integer.MAX_VALUE).array();

		assertEquals(List.of(PassphraseFileFormat.MCFILE1, PassphraseFileFormat.MCFILE),
			PassphraseFileFormat.readingsOf(header));
	}

	@Test
	void aHeaderTooShortToCompareTheReadings_isTriedAsWhatItsMarkerSays()
	{
		assertEquals(List.of(PassphraseFileFormat.MCFILE1, PassphraseFileFormat.MCFILE),
			PassphraseFileFormat.readingsOf(MCFILE1_MAGIC));
	}

	@Test
	void aReadingAtExactlyTheBound_isStillTried()
	{
		// the MCFILE1 reading records MAXIMUM_ITERATIONS exactly; the MCFILE reading,
		// whose last salt byte is 1, records more than 16 million
		byte[] header = ByteBuffer.allocate(40).put(MCFILE1_MAGIC).put(saltWith(15, (byte)1))
			.putInt(PassphraseEnvelope.MAXIMUM_ITERATIONS).array();

		assertEquals(List.of(PassphraseFileFormat.MCFILE1),
			PassphraseFileFormat.readingsOf(header));
	}

	@Test
	void aReadingOneAboveTheBound_isNotTriedWhereTheOtherReadingIsWithin()
	{
		// the MCFILE1 reading records one above the bound; the MCFILE reading, whose last salt
		// byte is 0, reads the count shifted by a byte: 7 812
		byte[] header = ByteBuffer.allocate(40).put(MCFILE1_MAGIC).put(saltWith(15, (byte)0))
			.putInt(PassphraseEnvelope.MAXIMUM_ITERATIONS + 1).array();

		assertEquals(List.of(PassphraseFileFormat.MCFILE), PassphraseFileFormat.readingsOf(header));
	}

	@Test
	void aHeaderExactlyAsLongAsItsLayout_isReadNotTakenAsTooShort()
	{
		// 27 bytes, all an MCFILE1 header has: its recorded count, 100 000 000, cannot be believed;
		// read as an MCFILE, with the last salt byte 0, the count is 100 000 000 >> 8 = 390 625
		byte[] header = ByteBuffer.allocate(PassphraseEnvelope.headerLength(MCFILE1_MAGIC))
			.put(MCFILE1_MAGIC).put(saltWith(15, (byte)0)).putInt(100_000_000).array();

		assertEquals(List.of(PassphraseFileFormat.MCFILE), PassphraseFileFormat.readingsOf(header));
	}

	private static byte[] saltWith(final int position, final byte value)
	{
		byte[] salt = new byte[PassphraseEnvelope.SALT_LENGTH];
		Arrays.fill(salt, (byte)0x55);
		salt[position] = value;
		return salt;
	}
}
