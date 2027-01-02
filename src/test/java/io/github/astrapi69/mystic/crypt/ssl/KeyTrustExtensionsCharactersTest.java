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
package io.github.astrapi69.mystic.crypt.ssl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.io.IOException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509KeyManager;
import javax.net.ssl.X509TrustManager;

import org.bouncycastle.asn1.x500.X500Name;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.api.type.KeystoreType;
import io.github.astrapi69.crypt.data.factory.CertFactory;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.key.KeyStoreExtensions;
import io.github.astrapi69.mystic.crypt.provider.SecurityProviderSupport;
import io.github.astrapi69.mystic.crypt.secret.EmptiedCharacters;
import io.github.astrapi69.mystic.crypt.secret.SecretCopies;
import io.github.astrapi69.mystic.crypt.secret.SecretRandom;

/**
 * Unit tests for the methods of {@link KeyTrustExtensions} that take the password as characters
 */
class KeyTrustExtensionsCharactersTest
{

	private static final String TYPE = KeystoreType.PKCS12.getType();

	@TempDir
	File directory;

	private String password;

	private File storeFile;

	private X509Certificate certificate;

	@BeforeAll
	static void registerBouncyCastle()
	{
		SecurityProviderSupport.ensureBouncyCastle();
	}

	@BeforeEach
	void makeAKeyStoreWithAKeyAndATrustedCertificate() throws Exception
	{
		password = UUID.randomUUID().toString();
		storeFile = new File(directory, "store.p12");
		KeyPair keyPair = KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.EC);
		X500Name name = new X500Name("CN=key-trust");
		Instant now = Instant.now();
		certificate = CertFactory.newX509CertificateV3(keyPair, name,
			SecretRandom.certificateSerialNumber(), Date.from(now),
			Date.from(now.plus(1, ChronoUnit.DAYS)), name, "SHA256withECDSA");
		KeyStore keyStore = KeyStore.getInstance(TYPE);
		keyStore.load(null, null);
		keyStore.setKeyEntry("key", keyPair.getPrivate(), password.toCharArray(),
			new Certificate[] { certificate });
		keyStore.setCertificateEntry("trusted", certificate);
		KeyStoreExtensions.store(keyStore, storeFile, password.toCharArray());
	}

	@Test
	void theKeyManagers_holdTheKeyOfTheStore_andThePasswordStaysTheCallers() throws Exception
	{
		char[] typed = password.toCharArray();

		X509KeyManager keyManager = (X509KeyManager)KeyTrustExtensions.resolveKeyManagers(TYPE,
			typed, storeFile, KeyManagerFactory.getDefaultAlgorithm())[0];

		String alias = keyManager.getServerAliases("EC", null)[0];
		assertEquals(certificate, keyManager.getCertificateChain(alias)[0]);
		assertEquals("EC", keyManager.getPrivateKey(alias).getAlgorithm());
		assertArrayEquals(password.toCharArray(), typed);
	}

	@Test
	void theTrustManagers_trustTheCertificateOfTheStore_andThePasswordStaysTheCallers()
		throws Exception
	{
		char[] typed = password.toCharArray();

		X509TrustManager trustManager = (X509TrustManager)KeyTrustExtensions.resolveTrustManagers(
			TYPE, typed, storeFile, TrustManagerFactory.getDefaultAlgorithm())[0];

		assertArrayEquals(new X509Certificate[] { certificate }, trustManager.getAcceptedIssuers());
		assertArrayEquals(password.toCharArray(), typed);
	}

	@Test
	void aWrongPassword_opensNeither()
	{
		char[] wrong = (password + "x").toCharArray();

		assertThrows(IOException.class, () -> KeyTrustExtensions.resolveKeyManagers(TYPE, wrong,
			storeFile, KeyManagerFactory.getDefaultAlgorithm()));
		assertThrows(IOException.class, () -> KeyTrustExtensions.resolveTrustManagers(TYPE, wrong,
			storeFile, TrustManagerFactory.getDefaultAlgorithm()));
	}

	@Test
	@SuppressWarnings("deprecation")
	void theMethodsThatTakeAText_overwriteTheCharactersTheyMakeOfIt() throws Exception
	{
		List<Object> shown = new ArrayList<>();

		try (SecretCopies.Watch _ = SecretCopies.watch(shown::add))
		{
			KeyTrustExtensions.resolveKeyManagers(TYPE, password, storeFile,
				KeyManagerFactory.getDefaultAlgorithm());
			KeyTrustExtensions.resolveTrustManagers(TYPE, password, storeFile,
				TrustManagerFactory.getDefaultAlgorithm());
		}

		assertEquals(2, EmptiedCharacters.count(shown, password.length()));
	}
}
