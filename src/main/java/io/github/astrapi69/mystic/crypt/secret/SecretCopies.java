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
package io.github.astrapi69.mystic.crypt.secret;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

import javax.crypto.spec.PBEKeySpec;

/**
 * Holds the copies of secret material a method makes on its way - the characters of a passphrase,
 * derived key bytes, the buffers of a charset coder, a key spec - and overwrites every one of them
 * when it is closed:
 *
 * <pre>
 * try (SecretCopies copies = SecretCopies.open())
 * {
 * 	byte[] keyBytes = copies.hold(derived.getEncoded());
 * 	return new SecretKeySpec(keyBytes, "AES");
 * }
 * </pre>
 *
 * A copy that never leaves the method cannot be read by a test through the method's result, and
 * without its wipe the secret stays in memory longer - a change of behaviour no assertion on the
 * result can see. So every copy goes through here, and after the wipe a test can look at each one
 * (#227): {@link #watch(Consumer)} shows them to it, in this library's tests and in a consumer's
 * (#416).
 */
public final class SecretCopies implements AutoCloseable
{

	/**
	 * The innermost open {@link #watch(Consumer)} block of a thread: after closing, every copy is
	 * shown to its watcher, already overwritten. Empty outside such a block
	 */
	private static final ThreadLocal<Watching> WATCHING = new ThreadLocal<>();

	private final List<Held> held = new ArrayList<>();

	private SecretCopies()
	{
	}

	/**
	 * Lets a test watch on the current thread: until the handle it returns is closed, every copy a
	 * {@link SecretCopies} of this thread held is shown to the given watcher when that holder is
	 * closed, already overwritten. A consumer that routes its own copies through here asserts with
	 * it, from its own tests, that each one was overwritten (#416):
	 *
	 * <pre>
	 * List&lt;Object&gt; shown = new ArrayList&lt;&gt;();
	 * try (SecretCopies.Watch watching = SecretCopies.watch(shown::add))
	 * {
	 * 	methodThatHoldsItsCopies();
	 * }
	 * </pre>
	 *
	 * The watcher never sees a secret: a copy is shown after it was overwritten. Blocks nest: the
	 * innermost one watches, and closing it gives the watching back to the one around it. Handles
	 * are closed in the reverse order they were opened, as try-with-resources does, and on the
	 * thread that opened them
	 *
	 * @param watcher
	 *            what every overwritten copy is shown to
	 * @return the handle that ends the watching when it is closed
	 * @throws NullPointerException
	 *             if the watcher is null
	 */
	public static Watch watch(final Consumer<Object> watcher)
	{
		Objects.requireNonNull(watcher, "watcher");
		Watching watching = new Watching(watcher, WATCHING.get());
		WATCHING.set(watching);
		return watching;
	}

	/**
	 * Opens a new, empty holder
	 *
	 * @return a new, empty holder, to be closed when the method is done with its copies, or, kept
	 *         by an object that holds secret material as long as it lives, when that object is
	 *         closed
	 */
	public static SecretCopies open()
	{
		return new SecretCopies();
	}

	/**
	 * Holds a copy of secret bytes until this is closed
	 *
	 * @param copy
	 *            the copy; null is accepted and ignored
	 * @return the same array, to be used
	 */
	public byte[] hold(final byte[] copy)
	{
		return remember(copy, () -> SecretBuffers.wipe(copy));
	}

	/**
	 * Holds a copy of secret characters until this is closed
	 *
	 * @param copy
	 *            the copy; null is accepted and ignored
	 * @return the same array, to be used
	 */
	public char[] hold(final char[] copy)
	{
		return remember(copy, () -> SecretBuffers.wipe(copy));
	}

	/**
	 * Holds a buffer whose backing array holds secret bytes, such as a charset encoder's output
	 *
	 * @param copy
	 *            the buffer; null is accepted and ignored
	 * @return the same buffer, to be used
	 */
	public ByteBuffer hold(final ByteBuffer copy)
	{
		return remember(copy, () -> SecretBuffers.wipeBackingArrayOf(copy));
	}

	/**
	 * Holds a buffer whose backing array holds secret characters, such as a charset decoder's
	 * output
	 *
	 * @param copy
	 *            the buffer; null is accepted and ignored
	 * @return the same buffer, to be used
	 */
	public CharBuffer hold(final CharBuffer copy)
	{
		return remember(copy, () -> SecretBuffers.wipeBackingArrayOf(copy));
	}

	/**
	 * Holds a key spec, whose own copy of the password is cleared on close
	 *
	 * @param copy
	 *            the key spec; null is accepted and ignored
	 * @return the same key spec, to be used
	 */
	public PBEKeySpec hold(final PBEKeySpec copy)
	{
		return remember(copy, () -> copy.clearPassword());
	}

	/**
	 * Overwrites every copy held, then shows each one to a watching test
	 */
	@Override
	public void close()
	{
		held.forEach(copy -> copy.overwrite().run());
		Watching watching = WATCHING.get();
		if (watching != null)
		{
			held.forEach(copy -> watching.watcher.accept(copy.copy()));
		}
	}

	private <T> T remember(final T copy, final Runnable overwrite)
	{
		if (copy != null)
		{
			held.add(new Held(copy, overwrite));
		}
		return copy;
	}

	/** A copy held, and how it is overwritten: each kind brings its own, so no kind is unknown */
	private record Held(Object copy, Runnable overwrite) {
	}

	/**
	 * The handle of a {@link SecretCopies#watch(Consumer)} block: closing it ends the watching
	 */
	public interface Watch extends AutoCloseable
	{

		/**
		 * Ends the watching and gives it back to the block around this one, if there is one.
		 * Closing a second time does nothing
		 *
		 * @throws IllegalStateException
		 *             if a block opened inside this one is still open, or if this is another thread
		 *             than the one that opened the block; the watching then goes on unchanged
		 */
		@Override
		void close();
	}

	/** One open block: its watcher, and the block around it, null if there is none */
	private static final class Watching implements Watch
	{

		private final Consumer<Object> watcher;

		private final Watching around;

		private boolean closed;

		private Watching(final Consumer<Object> watcher, final Watching around)
		{
			this.watcher = watcher;
			this.around = around;
		}

		@Override
		public void close()
		{
			if (closed)
			{
				return;
			}
			if (WATCHING.get() != this)
			{
				throw new IllegalStateException(
					"a watch is closed in the reverse order it was opened, on the thread that opened it");
			}
			closed = true;
			if (around == null)
			{
				WATCHING.remove();
			}
			else
			{
				WATCHING.set(around);
			}
		}
	}
}
