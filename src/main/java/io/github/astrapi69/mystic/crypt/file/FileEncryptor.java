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
package io.github.astrapi69.mystic.crypt.file;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;

import org.apache.commons.io.FilenameUtils;

import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.crypt.data.model.CryptObjectDecorator;
import io.github.astrapi69.mystic.crypt.core.AbstractFileEncryptor;
import io.github.astrapi69.mystic.crypt.decorator.CryptObjectDecoratorExtensions;
import io.github.astrapi69.mystic.crypt.io.CryptoCipherInputStream;
import io.github.astrapi69.mystic.crypt.io.EncryptedFiles;
import io.github.astrapi69.mystic.crypt.io.SourceFiles;

/**
 * The class {@link FileEncryptor} can encrypt files with the given crypt model.
 * <p>
 * A file is never encrypted into itself: where the target is the file to encrypt, as the default
 * target of a file that already ends with the extension of the encrypted file is, it is refused
 * with an {@link IllegalArgumentException} and stays as it is. How the encrypted file is written,
 * and what happens to one that is there, says {@link EncryptedFiles#write}.
 */
public class FileEncryptor extends AbstractFileEncryptor
{

	/** The Constant serialVersionUID. */
	private static final long serialVersionUID = 1L;

	/** The target this encryptor was made with, or null to name one after each file */
	private final File encryptedFile;

	/**
	 * Instantiates a new {@link FileEncryptor} object with the given {@link CryptModel}
	 *
	 * @param model
	 *            the model
	 * @throws InvalidKeyException
	 *             the invalid key exception
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             the no such padding exception
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public FileEncryptor(final CryptModel<Cipher, String, String> model)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		this(model, null);
	}

	@Override
	public byte[] encrypt(byte[] toEncrypt) throws Exception
	{
		throw new UnsupportedOperationException("");
	}

	@Override
	protected Cipher newCipher(String key, String algorithm, byte[] salt, int iterationCount,
		int operationMode)
		throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException,
		InvalidKeyException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		return CipherFactory.newCipher(key, algorithm, salt, iterationCount, operationMode);
	}

	/**
	 * Instantiates a new {@link FileEncryptor} object with the given {@link CryptModel} and the
	 * given file
	 *
	 * @param model
	 *            the model
	 * @param encryptedFile
	 *            The file that is the target of the result from the encryption, if null the default
	 *            file will be created. If null the name convention is given name of the file that
	 *            has to be encrypted with the extension '.enc'.
	 * @throws InvalidKeyException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws NoSuchAlgorithmException
	 *             is thrown if instantiation of the SecretKeyFactory object fails.
	 * @throws InvalidKeySpecException
	 *             is thrown if generation of the SecretKey object fails.
	 * @throws NoSuchPaddingException
	 *             the no such padding exception
	 * @throws InvalidAlgorithmParameterException
	 *             is thrown if initialization of the cipher object fails.
	 * @throws UnsupportedEncodingException
	 *             is thrown if the named charset is not supported.
	 */
	public FileEncryptor(final CryptModel<Cipher, String, String> model, final File encryptedFile)
		throws InvalidKeyException, NoSuchAlgorithmException, InvalidKeySpecException,
		NoSuchPaddingException, InvalidAlgorithmParameterException, UnsupportedEncodingException
	{
		super(model);
		this.encryptedFile = encryptedFile;
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public File encrypt(final File toEncrypt) throws Exception
	{
		File target = targetOf(toEncrypt);
		SourceFiles.refuseAsTarget(toEncrypt, target);
		List<CryptObjectDecorator<String>> decorators = getModel().getDecorators();
		InputStream source;
		if (decorators != null && !decorators.isEmpty())
		{
			// Decorate in memory and encrypt the decorated content, in list order (last decorator
			// outermost); FileDecryptor#onAfterDecrypt strips them in reverse order. The source
			// file
			// itself is never modified. (Previously the decorated string returned by decorateFile
			// was discarded and the raw file encrypted, so decorators silently had no effect.)
			// read through FileInputStream so a missing file or a directory still surfaces as
			// FileNotFoundException, exactly as on the undecorated path
			String content;
			try (InputStream in = new FileInputStream(toEncrypt))
			{
				content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
			}
			for (CryptObjectDecorator<String> decorator : decorators)
			{
				content = CryptObjectDecoratorExtensions.decorateWithStringDecorator(content,
					decorator);
			}
			source = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));
		}
		else
		{
			source = new FileInputStream(toEncrypt);
		}
		try (CryptoCipherInputStream ciphertext = new CryptoCipherInputStream(source,
			getModel().getCipher()))
		{
			EncryptedFiles.write(target, ciphertext::transferTo);
		}
		return target;
	}

	/** The target this encryptor was made with, or the one named after the file to encrypt */
	private File targetOf(final File toEncrypt)
	{
		return encryptedFile != null
			? encryptedFile
			: newEncryptedFile(toEncrypt.getParent(),
				FilenameUtils.getBaseName(toEncrypt.getName()) + ".enc");
	}

	/**
	 * Names the encrypted file of a file that is encrypted without a given target file. This method
	 * is invoked for every such file and can be overridden to name it otherwise
	 *
	 * @param parent
	 *            the parent directory
	 * @param child
	 *            the file name
	 * @return the new {@link File} object
	 */
	protected File newEncryptedFile(final String parent, final String child)
	{
		return new File(parent, child);
	}

}
