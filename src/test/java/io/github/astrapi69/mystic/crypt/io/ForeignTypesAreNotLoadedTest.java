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
package io.github.astrapi69.mystic.crypt.io;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamConstants;
import java.io.Serial;
import java.io.Serializable;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.data.model.CryptModel;
import io.github.astrapi69.mystic.crypt.file.GenericObjectDecryptor;
import io.github.astrapi69.mystic.crypt.file.GenericObjectEncryptor;
import io.github.astrapi69.mystic.crypt.key.PrivateKeyDecryptor;
import io.github.astrapi69.mystic.crypt.key.PrivateKeyGenericDecryptor;
import io.github.astrapi69.mystic.crypt.key.PublicKeyGenericEncryptor;

/**
 * What a stream's names become, and when. A filter alone is asked late: the JDK first resolves the
 * class a stream names, which loads it and for a dynamic proxy defines a class, and asks the filter
 * afterwards. The reader binds every name itself, to the class its allow-list holds under that
 * name, and refuses every other name before a class loader is asked for it. To see that, a reader
 * runs here in a class loader of its own that notes every class it is asked for; the first test
 * shows that the note catches what a plain filtered stream does. Every crafted stream is harmless:
 * types that do nothing, and names of types that do not exist.
 */
class ForeignTypesAreNotLoadedTest
{

	/** A type no allow-list here names by default; it does nothing */
	public static class Foreign implements Serializable
	{
		@Serial
		private static final long serialVersionUID = 1L;
	}

	/** An enum no allow-list here names */
	public enum ForeignEnum
	{
		/** its one constant */
		ONE
	}

	/** An interface no allow-list here names by default, for a dynamic proxy */
	public interface ForeignInterface
	{
	}

	/** The handler of the proxies here; it answers nothing */
	public static class IdleHandler implements InvocationHandler, Serializable
	{
		@Serial
		private static final long serialVersionUID = 1L;

		@Override
		public Object invoke(final Object proxy, final Method method, final Object[] arguments)
		{
			return null;
		}
	}

	/** A serializable superclass, which a crafted stream leaves out */
	public static class LeftOutParent implements Serializable
	{
		@Serial
		private static final long serialVersionUID = 1L;
	}

	/** The class such a stream names */
	public static class Child extends LeftOutParent
	{
		@Serial
		private static final long serialVersionUID = 1L;
	}

	/**
	 * What runs inside a {@link RecordingLoader}: each method reads the way one reader does. Only
	 * JDK types go in and come out, since every other class exists twice, once per class loader
	 */
	public static final class Reads
	{
		private Reads()
		{
		}

		/** A plain stream with a filter that rejects every class, which is all a filter can do */
		public static Object throughAFilterAlone(final byte[] stream) throws Exception
		{
			try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(stream)))
			{
				in.setObjectInputFilter(info -> info.serialClass() == null
					? ObjectInputFilter.Status.UNDECIDED
					: ObjectInputFilter.Status.REJECTED);
				return in.readObject();
			}
		}

		/** The reader with an allow-list that names {@link String} alone */
		public static Object throughTheAllowList(final byte[] stream) throws Exception
		{
			return FilteredDeserialization.deserialize(stream, Object.class,
				FilteredDeserialization.allowing(List.of(String.class)));
		}

		/** The reader of the hybrid envelope, which names its model and byte arrays */
		public static Object throughTheEnvelopeReader(final PrivateKey privateKey,
			final byte[] envelope) throws Exception
		{
			return new PrivateKeyDecryptor(privateKey).decrypt(envelope);
		}

		/** The reader of a decrypted object, which names {@link String} alone by default */
		public static Object throughThePayloadReader(final PrivateKey privateKey,
			final byte[] encrypted) throws Exception
		{
			return new PrivateKeyGenericDecryptor<Serializable>(privateKey).decrypt(encrypted);
		}

		/** The reader of an encrypted file, which names {@link String} alone by default */
		public static Object throughTheFileReader(final String key, final byte[] salt,
			final File encrypted) throws Exception
		{
			return new GenericObjectDecryptor<Serializable, String>(fileModel(key, salt))
				.decrypt(encrypted);
		}

		/**
		 * The model of the file encryptor and of its decryptor, for a key and a salt made up for
		 * one run. Both sides are given the salt: a model without one gets a random salt from
		 * whoever uses it first, which the other side would not know
		 */
		public static CryptModel<Cipher, String, String> fileModel(final String key,
			final byte[] salt)
		{
			return CryptModel.<Cipher, String, String> builder().key(key).salt(salt)
				.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).build();
		}
	}

	/**
	 * A class loader over the class path of this test run, with the platform class loader as its
	 * parent: it defines every class of this build and of its libraries anew, and notes every name
	 * it is asked for. Whatever reads inside it asks it for the classes a stream names, and while a
	 * read runs it is the context class loader of the thread, too, so a lookup through that is
	 * noted as well
	 */
	static final class RecordingLoader extends URLClassLoader
	{
		private final Set<String> askedFor = ConcurrentHashMap.newKeySet();

		RecordingLoader()
		{
			super("recording", classPath(), ClassLoader.getPlatformClassLoader());
		}

		private static URL[] classPath()
		{
			List<URL> entries = new ArrayList<>();
			for (String entry : System.getProperty("java.class.path").split(File.pathSeparator))
			{
				try
				{
					entries.add(new File(entry).toURI().toURL());
				}
				catch (MalformedURLException exception)
				{
					throw new IllegalStateException(entry, exception);
				}
			}
			return entries.toArray(URL[]::new);
		}

		@Override
		protected Class<?> loadClass(final String name, final boolean resolve)
			throws ClassNotFoundException
		{
			askedFor.add(name);
			return super.loadClass(name, resolve);
		}

		boolean wasAskedFor(final String name)
		{
			return askedFor.contains(name);
		}

		/** Runs one method of {@link Reads} inside this loader and throws what the read threw */
		Object read(final String reader, final Object... arguments) throws Throwable
		{
			Class<?> reads = loadClass(Reads.class.getName());
			assertSame(this, reads.getClassLoader(),
				"precondition: this loader defines the reading class itself");
			Method method = Stream.of(reads.getMethods())
				.filter(candidate -> candidate.getName().equals(reader)).findFirst().orElseThrow();
			Thread thread = Thread.currentThread();
			ClassLoader contextLoaderBefore = thread.getContextClassLoader();
			thread.setContextClassLoader(this);
			try
			{
				return method.invoke(null, arguments);
			}
			catch (InvocationTargetException thrown)
			{
				throw thrown.getCause();
			}
			finally
			{
				thread.setContextClassLoader(contextLoaderBefore);
			}
		}
	}

	private static KeyPair keyPair;

	@TempDir
	File directory;

	@BeforeAll
	static void generateAKeyPair() throws Exception
	{
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		keyPair = generator.generateKeyPair();
	}

	/** Eight random bytes for one run: a salt, or the stuff of a password */
	private static byte[] eightRandomBytes()
	{
		byte[] random = new byte[8];
		new SecureRandom().nextBytes(random);
		return random;
	}

	/** A password made up for one run */
	private static String madeUpKey()
	{
		return HexFormat.of().withUpperCase().formatHex(eightRandomBytes());
	}

	private static byte[] serialized(final Object object) throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ObjectOutputStream out = new ObjectOutputStream(bytes))
		{
			out.writeObject(object);
		}
		return bytes.toByteArray();
	}

	private static Object proxyOf(final Class<?>... interfaces)
	{
		return Proxy.newProxyInstance(ForeignTypesAreNotLoadedTest.class.getClassLoader(),
			interfaces, new IdleHandler());
	}

	/**
	 * A stream written by hand: one object whose class descriptor carries the given name and
	 * version, no fields and no superclass. A class of that name need not exist
	 */
	private static byte[] naming(final String className, final long serialVersionUID)
		throws IOException
	{
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (DataOutputStream out = new DataOutputStream(bytes))
		{
			out.writeShort(ObjectStreamConstants.STREAM_MAGIC);
			out.writeShort(ObjectStreamConstants.STREAM_VERSION);
			out.writeByte(ObjectStreamConstants.TC_OBJECT);
			out.writeByte(ObjectStreamConstants.TC_CLASSDESC);
			out.writeUTF(className);
			out.writeLong(serialVersionUID);
			out.writeByte(ObjectStreamConstants.SC_SERIALIZABLE);
			out.writeShort(0);
			out.writeByte(ObjectStreamConstants.TC_ENDBLOCKDATA);
			out.writeByte(ObjectStreamConstants.TC_NULL);
		}
		return bytes.toByteArray();
	}

	/** Each stream with the type a class loader is asked for when the stream is resolved */
	static Stream<Arguments> foreignStreams() throws IOException
	{
		return Stream.of(
			arguments("an object of a foreign type", serialized(new Foreign()),
				Foreign.class.getName()),
			arguments("an array of a foreign type", serialized(new Foreign[0]),
				Foreign.class.getName()),
			arguments("the class object of a foreign type", serialized(Foreign.class),
				Foreign.class.getName()),
			arguments("a constant of a foreign enum", serialized(ForeignEnum.ONE),
				ForeignEnum.class.getName()),
			arguments("a dynamic proxy of a foreign interface",
				serialized(proxyOf(ForeignInterface.class)), ForeignInterface.class.getName()));
	}

	/**
	 * The reader itself refused the type, by its name, and the class loader was never asked for it.
	 * Asked now, the loader finds the type, and notes that it was asked
	 */
	private static void assertNeverLoaded(final InvalidClassException refused,
		final RecordingLoader loader, final String type) throws ClassNotFoundException
	{
		assertTrue(refused.getMessage().contains("not on the allow-list"), refused.getMessage());
		assertFalse(loader.wasAskedFor(type), "the class loader was asked for " + type);
		assertEquals(type, loader.loadClass(type).getName(),
			"precondition: the loader finds the type when it is asked");
		assertTrue(loader.wasAskedFor(type), "precondition: the loader notes what it is asked for");
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("foreignStreams")
	@DisplayName("a filter alone is asked only after the JDK has loaded the type the stream names")
	void aFilterAlone_isAskedAfterTheTypeIsLoaded(final String what, final byte[] stream,
		final String foreignType) throws Exception
	{
		try (RecordingLoader loader = new RecordingLoader())
		{
			assertThrows(InvalidClassException.class,
				() -> loader.read("throughAFilterAlone", stream));

			assertTrue(loader.wasAskedFor(foreignType),
				"the class loader was not asked for " + foreignType);
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("foreignStreams")
	@DisplayName("the reader with an allow-list refuses the type before a class loader is asked for it")
	void theReader_refusesTheType_beforeItIsLoaded(final String what, final byte[] stream,
		final String foreignType) throws Exception
	{
		try (RecordingLoader loader = new RecordingLoader())
		{
			InvalidClassException refused = assertThrows(InvalidClassException.class,
				() -> loader.read("throughTheAllowList", stream));

			assertNeverLoaded(refused, loader, foreignType);
		}
	}

	@Test
	@DisplayName("the reader of the hybrid envelope refuses a foreign type before it is loaded")
	void theEnvelopeReader_refusesAForeignType_beforeItIsLoaded() throws Exception
	{
		byte[] crafted = serialized(new Foreign());

		try (RecordingLoader loader = new RecordingLoader())
		{
			InvalidClassException refused = assertThrows(InvalidClassException.class,
				() -> loader.read("throughTheEnvelopeReader", keyPair.getPrivate(), crafted));

			assertNeverLoaded(refused, loader, Foreign.class.getName());
		}
	}

	@Test
	@DisplayName("the reader of a decrypted object refuses a foreign type before it is loaded")
	void thePayloadReader_refusesAForeignType_beforeItIsLoaded() throws Exception
	{
		byte[] encrypted = new PublicKeyGenericEncryptor<Serializable>(keyPair.getPublic())
			.encrypt(new Foreign());

		try (RecordingLoader loader = new RecordingLoader())
		{
			InvalidClassException refused = assertThrows(InvalidClassException.class,
				() -> loader.read("throughThePayloadReader", keyPair.getPrivate(), encrypted));

			assertNeverLoaded(refused, loader, Foreign.class.getName());
		}
	}

	@Test
	@DisplayName("the reader of an encrypted file refuses a foreign type before it is loaded")
	void theFileReader_refusesAForeignType_beforeItIsLoaded() throws Exception
	{
		String key = madeUpKey();
		byte[] salt = eightRandomBytes();
		File encrypted = new GenericObjectEncryptor<Foreign, String>(Reads.fileModel(key, salt),
			new File(directory, "foreign.enc")).encrypt(new Foreign());

		try (RecordingLoader loader = new RecordingLoader())
		{
			InvalidClassException refused = assertThrows(InvalidClassException.class,
				() -> loader.read("throughTheFileReader", key, salt, encrypted));

			assertNeverLoaded(refused, loader, Foreign.class.getName());
		}
	}

	@Test
	@DisplayName("a type that does not exist is refused by its name: nothing searches the class path for it")
	void deserialize_aTypeThatDoesNotExist_isRefusedByItsName() throws Exception
	{
		byte[] stream = naming("no.such.Type", 0L);

		InvalidClassException refused = assertThrows(InvalidClassException.class,
			() -> FilteredDeserialization.deserialize(stream, String.class,
				FilteredDeserialization.allowing(List.of(String.class))));

		assertTrue(refused.getMessage().startsWith("no.such.Type; "), refused.getMessage());
	}

	@Test
	@DisplayName("the refusal shows a name with control characters on one line, a ? for each of them")
	void deserialize_aNameWithControlCharacters_isShownOnOneLine() throws Exception
	{
		byte[] stream = naming("no.such\u001B\n.Type", 0L);

		InvalidClassException refused = assertThrows(InvalidClassException.class,
			() -> FilteredDeserialization.deserialize(stream, String.class,
				FilteredDeserialization.allowing(List.of(String.class))));

		assertTrue(refused.getMessage().startsWith("no.such??.Type; "), refused.getMessage());
	}

	@Test
	@DisplayName("an allow-list with two different classes of one name is refused: a stream names a class by its name, so the list could not say which of the two it means")
	void allowing_twoClassesOfOneName_isRefused() throws Exception
	{
		try (RecordingLoader other = new RecordingLoader())
		{
			Class<?> twin = other.loadClass(Foreign.class.getName());
			assertNotSame(Foreign.class, twin, "precondition: the same name, another class");

			IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
				() -> FilteredDeserialization.allowing(List.of(Foreign.class, twin)));

			assertTrue(refused.getMessage().contains(Foreign.class.getName()),
				refused.getMessage());
		}
	}

	@Test
	@DisplayName("an allow-list with two proxy classes of the same interfaces is refused: a stream names a proxy by its interfaces, so the list could not say which of the two it means")
	void allowing_twoProxyClassesOfTheSameInterfaces_isRefused() throws Exception
	{
		Class<?> listed = proxyOf(ForeignInterface.class).getClass();

		try (RecordingLoader other = new RecordingLoader())
		{
			Class<?> twin = Proxy.newProxyInstance(other,
				new Class<?>[] { other.loadClass(ForeignInterface.class.getName()) },
				new IdleHandler()).getClass();
			assertNotSame(listed, twin, "precondition: the same interface names, another class");

			IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
				() -> FilteredDeserialization.allowing(List.of(listed, twin)));

			assertTrue(refused.getMessage().contains(ForeignInterface.class.getName()),
				refused.getMessage());
		}
	}

	@Test
	@DisplayName("the reader of an encrypted file refuses such a list when it is built, not when it first reads")
	void theFileReader_builtWithTwoClassesOfOneName_refusesThem() throws Exception
	{
		CryptModel<Cipher, String, String> model = Reads.fileModel(madeUpKey(), eightRandomBytes());

		try (RecordingLoader other = new RecordingLoader())
		{
			Class<?> twin = other.loadClass(Foreign.class.getName());

			assertThrows(IllegalArgumentException.class,
				() -> new GenericObjectDecryptor<Serializable, String>(model,
					List.of(Foreign.class, twin)));
		}
	}

	@Test
	@DisplayName("a name in the stream is bound to the class the allow-list holds under it, whatever a class loader would find")
	void deserialize_aNameOfAListedClass_isBoundToThatClass() throws Exception
	{
		byte[] stream = serialized(new Foreign());

		try (RecordingLoader other = new RecordingLoader())
		{
			Class<?> listed = other.loadClass(Foreign.class.getName());
			assertNotSame(Foreign.class, listed, "precondition: the same name, another class");

			Object read = FilteredDeserialization.deserialize(stream, Object.class,
				FilteredDeserialization.allowing(List.of(listed)));

			assertSame(listed, read.getClass());
		}
	}

	@Test
	@DisplayName("a dynamic proxy is read when its own class is on the allow-list, with its interface, Proxy and its handler")
	void deserialize_aProxyWhoseClassIsListed_isReadBack() throws Exception
	{
		Object proxy = proxyOf(ForeignInterface.class);

		Object read = FilteredDeserialization.deserialize(serialized(proxy), Object.class,
			FilteredDeserialization.allowing(
				List.of(proxy.getClass(), ForeignInterface.class, Proxy.class, IdleHandler.class)));

		assertSame(proxy.getClass(), read.getClass());
	}

	@Test
	@DisplayName("a proxy of the listed proxy's interfaces in another order is another class, and refused")
	void deserialize_aProxyOfTheSameInterfacesInAnotherOrder_isRefused() throws Exception
	{
		Object listed = proxyOf(ForeignInterface.class, Runnable.class);
		byte[] reordered = serialized(proxyOf(Runnable.class, ForeignInterface.class));

		InvalidClassException refused = assertThrows(InvalidClassException.class,
			() -> FilteredDeserialization.deserialize(reordered, Object.class,
				FilteredDeserialization.allowing(List.of(listed.getClass(), ForeignInterface.class,
					Runnable.class, Proxy.class, IdleHandler.class))));

		assertTrue(
			refused.getMessage()
				.startsWith("a dynamic proxy (interfaces: 2, first: java.lang.Runnable); "),
			refused.getMessage());
	}

	@Test
	@DisplayName("a proxy without interfaces is refused like any other, unless its own class is listed")
	void deserialize_aProxyWithoutInterfaces_isRefusedUnlessListed() throws Exception
	{
		Object proxy = proxyOf();
		byte[] stream = serialized(proxy);

		InvalidClassException refused = assertThrows(InvalidClassException.class,
			() -> FilteredDeserialization.deserialize(stream, Object.class,
				FilteredDeserialization.allowing(List.of(Proxy.class, IdleHandler.class))));

		assertTrue(refused.getMessage().startsWith("a dynamic proxy (interfaces: 0); "),
			refused.getMessage());

		Object read = FilteredDeserialization.deserialize(stream, Object.class,
			FilteredDeserialization
				.allowing(List.of(proxy.getClass(), Proxy.class, IdleHandler.class)));

		assertSame(proxy.getClass(), read.getClass());
	}

	@Test
	@DisplayName("a string is a value of the stream, not an object of a class it names: it is read whatever the allow-list holds, and no limit sees it")
	void deserialize_aString_isReadWhateverTheListHolds() throws Exception
	{
		byte[] stream = serialized("more than one byte");

		assertEquals("more than one byte", FilteredDeserialization.deserialize(stream, String.class,
			FilteredDeserialization.allowing(List.of(Foreign.class), 1)));
	}

	@Test
	@DisplayName("a serializable superclass that the stream leaves out is still asked of the allow-list")
	void deserialize_aSuperclassTheStreamLeavesOut_isRefusedUnlessListed() throws Exception
	{
		byte[] stream = naming(Child.class.getName(), 1L);

		assertThrows(InvalidClassException.class, () -> FilteredDeserialization.deserialize(stream,
			Child.class, FilteredDeserialization.allowing(List.of(Child.class))));
		assertNotNull(FilteredDeserialization.deserialize(stream, Child.class,
			FilteredDeserialization.allowing(List.of(Child.class, LeftOutParent.class))));
	}

	@Test
	@DisplayName("an array type that a listed class allocates while it is read is asked of the allow-list, although the stream never names it")
	void deserialize_anArrayAListedClassAllocates_isRefusedUnlessListed() throws Exception
	{
		ArrayList<Object> holdingOne = new ArrayList<>(List.of(new ArrayList<>()));
		byte[] stream = serialized(holdingOne);

		assertThrows(InvalidClassException.class, () -> FilteredDeserialization.deserialize(stream,
			ArrayList.class, FilteredDeserialization.allowing(List.of(ArrayList.class))));
		assertEquals(holdingOne, FilteredDeserialization.deserialize(stream, ArrayList.class,
			FilteredDeserialization.allowing(List.of(ArrayList.class, Object[].class))));
	}

	@Test
	@DisplayName("a filter that does not come from allowing() reads through a plain stream, and is asked the JDK's way")
	void open_withAFilterOfTheCallersOwn_readsThroughAPlainStream() throws Exception
	{
		ArrayList<Object> holdingOne = new ArrayList<>(List.of(new ArrayList<>()));
		List<Class<?>> asked = new ArrayList<>();

		try (ObjectInputStream in = FilteredDeserialization
			.open(new ByteArrayInputStream(serialized(holdingOne)), info -> {
				asked.add(info.serialClass());
				return ObjectInputFilter.Status.ALLOWED;
			}))
		{
			assertEquals(holdingOne, in.readObject());
		}
		assertTrue(asked.contains(ArrayList.class), asked.toString());
	}
}
