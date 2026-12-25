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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.astrapi69.mystic.crypt.text.PrintableText;

/**
 * Java deserialization through an allow-list. A plain {@link ObjectInputStream} builds whatever
 * class the bytes name, as long as it is on the class path, so whoever supplies the bytes chooses
 * the code that runs while they are read. The filter here admits exactly the named classes and
 * bounds depth, references, array length and stream size, and it is set on the one stream it reads,
 * never JVM-wide.
 * <p>
 * A filter alone is asked late: the JDK first resolves the class a stream names, which loads it,
 * and for a dynamic proxy defines a class, and asks the filter afterwards. So the stream that
 * {@link #open(InputStream, ObjectInputFilter)} gives for a filter of {@link #allowing(Collection)}
 * binds every name itself, to the class the allow-list holds under that name, and refuses every
 * other name before a class loader is asked for it. That holds for the filter as {@code allowing}
 * returned it: wrapped or merged into another filter, or set on a stream of the caller's own, it is
 * a filter alone. The filter still judges the limits, and the classes a stream does not name, among
 * them a serializable superclass it leaves out, an array a class allocates while it is read, and
 * what a listed class puts in its own place when it is read.
 * <p>
 * Two things are outside its reach. A listed class is used as it is: the types its own fields and
 * methods name are loaded when the JDK looks at it. And a string is a value of the stream, not an
 * object of a class it names: the JDK reads it without asking a filter, so the list does not see
 * it, and the limits see it only once the filter is asked about what follows it.
 */
public final class FilteredDeserialization
{

	/** How deep a stream may nest; the formats read here are two or three levels deep */
	public static final long MAXIMUM_DEPTH = 16;

	/** How many objects and references a stream may hold */
	public static final long MAXIMUM_REFERENCES = 10_000;

	/** The longest array a stream may declare, in elements: a 64 MiB byte array */
	public static final long MAXIMUM_ARRAY_LENGTH = 64L * 1024 * 1024;

	/** The most bytes a stream may consume */
	public static final long MAXIMUM_STREAM_BYTES = 2 * MAXIMUM_ARRAY_LENGTH;

	private FilteredDeserialization()
	{
	}

	/**
	 * A filter that admits exactly the given classes - not their subclasses, not the classes their
	 * fields name - within the default limits
	 *
	 * @param allowed
	 *            the classes a stream may hold, array classes included, for example
	 *            {@code byte[].class}
	 * @return the filter, to be passed as it is to {@link #open(InputStream, ObjectInputFilter)} or
	 *         {@link #deserialize(byte[], Class, ObjectInputFilter)}
	 * @throws IllegalArgumentException
	 *             when the collection holds two different classes that a stream could not tell
	 *             apart, as {@link #allowing(Collection, long)} describes
	 */
	public static ObjectInputFilter allowing(final Collection<Class<?>> allowed)
	{
		return allowing(allowed, MAXIMUM_STREAM_BYTES);
	}

	/**
	 * A filter that admits exactly the given classes, with a limit of its own for the stream size.
	 * A dynamic proxy is admitted when its own class is given, together with its interfaces,
	 * {@link Proxy} and the class of its handler
	 *
	 * @param allowed
	 *            the classes a stream may hold, array classes included
	 * @param maximumStreamBytes
	 *            the most bytes a stream may consume
	 * @return the filter, to be passed as it is to {@link #open(InputStream, ObjectInputFilter)} or
	 *         {@link #deserialize(byte[], Class, ObjectInputFilter)}: they bind the names of a
	 *         stream only for a filter that comes from here unchanged
	 * @throws IllegalArgumentException
	 *             when the collection holds two different classes of one name, or two proxy classes
	 *             of the same interfaces: a stream names a class by its name and a proxy by its
	 *             interfaces, so the list could not say which of the two it means
	 */
	public static ObjectInputFilter allowing(final Collection<Class<?>> allowed,
		final long maximumStreamBytes)
	{
		return new AllowList(Set.copyOf(allowed), maximumStreamBytes);
	}

	/** Whether the stream, as far as it was read, stays within every limit */
	private static boolean isWithinLimits(final ObjectInputFilter.FilterInfo info,
		final long maximumStreamBytes)
	{
		return info.depth() <= MAXIMUM_DEPTH && info.references() <= MAXIMUM_REFERENCES
			&& info.arrayLength() <= MAXIMUM_ARRAY_LENGTH
			&& info.streamBytes() <= maximumStreamBytes;
	}

	/**
	 * Reads one object of the expected type from the given bytes through the given filter. What it
	 * returns is never null: a stream can hold null in the place of an object, and an allowed type
	 * can put null in its own place when it is read, and both are refused
	 *
	 * @param <T>
	 *            the expected type
	 * @param bytes
	 *            the serialized object
	 * @param expected
	 *            the type the object must have
	 * @param filter
	 *            the filter the stream reads through
	 * @return the object, never null
	 * @throws java.io.InvalidClassException
	 *             when the stream names a class that is not on the allow-list, or the filter
	 *             refuses a class or a limit
	 * @throws InvalidObjectException
	 *             when the stream gives null, holds an allowed object of another type than the
	 *             expected one, or holds a value of another type than the field it stands for
	 * @throws IOException
	 *             when the bytes are not a serialized object
	 * @throws ClassNotFoundException
	 *             when the stream names a class that is not on the class path and the filter does
	 *             not come from {@link #allowing(Collection)}; with an allow-list no name of the
	 *             stream is searched for
	 */
	public static <T> T deserialize(final byte[] bytes, final Class<T> expected,
		final ObjectInputFilter filter) throws IOException, ClassNotFoundException
	{
		try (ObjectInputStream in = open(new ByteArrayInputStream(bytes), filter))
		{
			Object object = readOne(in);
			if (!expected.isInstance(object))
			{
				throw new InvalidObjectException("expected a " + expected.getName()
					+ " but the stream "
					+ (object == null ? "gives null" : "holds a " + object.getClass().getName()));
			}
			return expected.cast(object);
		}
	}

	/**
	 * Reads the next object of the stream. A stream can hold a value of another type than the field
	 * it stands for: a string, which no filter is asked about, or an object of an allowed class.
	 * The JDK assigns the field while it reads and answers that with a {@link ClassCastException};
	 * here it is refused like every other stream that does not hold what was expected
	 */
	private static Object readOne(final ObjectInputStream in)
		throws IOException, ClassNotFoundException
	{
		try
		{
			return in.readObject();
		}
		catch (ClassCastException ofAnotherType)
		{
			throw new InvalidObjectException(
				"the stream holds a value of another type than the field it stands for",
				ofAnotherType);
		}
	}

	/**
	 * Opens an object stream that reads through the given filter. For a filter of
	 * {@link #allowing(Collection)}, passed as that method returned it, the stream binds the names
	 * it reads to the classes of that allow-list and asks no class loader for any of them; for any
	 * other filter, one that wraps such a filter or is merged with it included, it is a plain
	 * stream, which loads the class a name stands for before it asks the filter
	 *
	 * @param in
	 *            the bytes to read
	 * @param filter
	 *            the filter, set on this stream only
	 * @return the stream
	 * @throws IOException
	 *             when the stream header cannot be read
	 */
	public static ObjectInputStream open(final InputStream in, final ObjectInputFilter filter)
		throws IOException
	{
		if (filter instanceof AllowList allowList)
		{
			return new AllowListStream(in, allowList);
		}
		ObjectInputStream objects = new ObjectInputStream(in);
		objects.setObjectInputFilter(filter);
		return objects;
	}

	/**
	 * The allow-list as a filter. It also knows its classes the way a stream names them: a class by
	 * its name, a dynamic proxy class by the names of its interfaces in their order
	 */
	private static final class AllowList implements ObjectInputFilter
	{

		private final Map<String, Class<?>> classesByName = new HashMap<>();

		private final Map<List<String>, Class<?>> proxiesByInterfaces = new HashMap<>();

		private final long maximumStreamBytes;

		AllowList(final Set<Class<?>> allowed, final long maximumStreamBytes)
		{
			this.maximumStreamBytes = maximumStreamBytes;
			for (Class<?> type : allowed)
			{
				bind(classesByName, type.getName(), type);
				if (Proxy.isProxyClass(type))
				{
					bind(proxiesByInterfaces,
						Arrays.stream(type.getInterfaces()).map(Class::getName).toList(), type);
				}
			}
		}

		/** Binds the name to the class, and refuses a second class for a name that has one */
		private static <N> void bind(final Map<N, Class<?>> bound, final N name,
			final Class<?> type)
		{
			if (bound.putIfAbsent(name, type) != null)
			{
				throw new IllegalArgumentException("the allow-list holds two different classes for "
					+ name + ", and a stream could mean either");
			}
		}

		@Override
		public Status checkInput(final FilterInfo info)
		{
			return isWithinLimits(info, maximumStreamBytes) && isAllowed(info.serialClass())
				? Status.ALLOWED
				: Status.REJECTED;
		}

		/**
		 * Whether the class is one of the allowed ones. A call without a class only reports how far
		 * the stream got, which the limits judge
		 */
		private boolean isAllowed(final Class<?> serialClass)
		{
			return serialClass == null || classesByName.get(serialClass.getName()) == serialClass;
		}
	}

	/**
	 * An object stream that binds the names it reads to the classes of its allow-list. It asks no
	 * class loader for a name of the stream, so a name that is not on the list is refused before
	 * anything is loaded for it
	 */
	private static final class AllowListStream extends ObjectInputStream
	{

		private final AllowList allowList;

		AllowListStream(final InputStream in, final AllowList allowList) throws IOException
		{
			super(in);
			this.allowList = allowList;
			setObjectInputFilter(allowList);
		}

		@Override
		protected Class<?> resolveClass(final ObjectStreamClass description)
			throws InvalidClassException
		{
			return listed(allowList.classesByName, description.getName(), description.getName());
		}

		@Override
		protected Class<?> resolveProxyClass(final String[] interfaces) throws InvalidClassException
		{
			return listed(allowList.proxiesByInterfaces, List.of(interfaces),
				proxyAsShown(interfaces));
		}

		/**
		 * What a refusal says of a proxy: how many interfaces the stream named and the first of
		 * them. Not all of them, since a stream can name tens of thousands
		 */
		private static String proxyAsShown(final String[] interfaces)
		{
			return "a dynamic proxy (interfaces: " + interfaces.length
				+ (interfaces.length == 0 ? "" : ", first: " + interfaces[0]) + ")";
		}

		/**
		 * The class the allow-list holds under the name, or the refusal, which shows the name the
		 * stream chose on one line
		 */
		private static <N> Class<?> listed(final Map<N, Class<?>> bound, final N name,
			final String shown) throws InvalidClassException
		{
			Class<?> type = bound.get(name);
			if (type == null)
			{
				throw new InvalidClassException(PrintableText.neutralize(shown),
					"not on the allow-list of this reader, so nothing is loaded for it");
			}
			return type;
		}
	}
}
