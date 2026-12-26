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
package io.github.astrapi69.mystic.crypt.consumer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.mystic.crypt.secret.SecretCopies;

/**
 * A consumer that routes its own copies of secret material through {@link SecretCopies} asserts
 * from its own tests that each one was overwritten. This test lives outside the package of
 * {@link SecretCopies} on purpose: it reaches only what a consumer reaches (#416).
 */
class SecretCopiesWatchConsumerTest
{

	@Test
	@DisplayName("a watcher outside the package is shown every copy, each one already overwritten")
	void watch_showsEveryCopy_alreadyOverwritten()
	{
		byte[] bytes = "key bytes".getBytes(StandardCharsets.UTF_8);
		char[] chars = "characters".toCharArray();
		List<Object> shown = new ArrayList<>();
		List<Boolean> overwrittenWhenShown = new ArrayList<>();

		try (SecretCopies.Watch watching = SecretCopies.watch(copy -> {
			shown.add(copy);
			overwrittenWhenShown.add(isOverwritten(copy));
		}))
		{
			holdAndClose(bytes, chars);
		}

		assertEquals(2, shown.size(), "every copy is shown: " + shown);
		assertSame(bytes, shown.get(0), "the copy itself is shown, not a copy of it");
		assertSame(chars, shown.get(1));
		assertEquals(List.of(true, true), overwrittenWhenShown,
			"a copy is overwritten before it is shown, so the watcher never sees a secret");
	}

	@Test
	@DisplayName("after the block nothing is shown any more, and the copies are still overwritten")
	void afterTheBlock_nothingIsShown_andTheCopiesAreStillOverwritten()
	{
		List<Object> shown = new ArrayList<>();
		try (SecretCopies.Watch watching = SecretCopies.watch(shown::add))
		{
			holdAndClose("inside".getBytes(StandardCharsets.UTF_8), "inside".toCharArray());
		}
		byte[] bytes = "outside".getBytes(StandardCharsets.UTF_8);
		char[] chars = "outside".toCharArray();

		holdAndClose(bytes, chars);

		assertEquals(2, shown.size(), "only the copies of the block were shown: " + shown);
		assertArrayEquals(new byte[bytes.length], bytes);
		assertArrayEquals(new char[chars.length], chars);
	}

	/**
	 * On a thread of its own, because a block that did not give up its thread would hand the
	 * watching on to the next one there: a test after another one on the same thread would then see
	 * nothing wrong
	 */
	@Test
	@DisplayName("after the first block of a thread nothing is shown any more")
	void afterTheFirstBlockOfAThread_nothingIsShown() throws InterruptedException
	{
		List<Object> shown = new ArrayList<>();
		byte[] outside = "outside".getBytes(StandardCharsets.UTF_8);

		Thread fresh = new Thread(() -> {
			try (SecretCopies.Watch watching = SecretCopies.watch(shown::add))
			{
				holdAndClose("inside".getBytes(StandardCharsets.UTF_8), "inside".toCharArray());
			}
			holdAndClose(outside, new char[0]);
		});
		fresh.start();
		fresh.join();

		assertEquals(2, shown.size(), "only the copies of the block were shown: " + shown);
		assertArrayEquals(new byte[outside.length], outside);
	}

	@Test
	@DisplayName("blocks nest: the innermost one watches, and closing it gives the watching back")
	void nestedBlocks_theInnermostWatches_andClosingItGivesTheWatchingBack()
	{
		List<Object> outer = new ArrayList<>();
		List<Object> inner = new ArrayList<>();
		byte[] first = "first".getBytes(StandardCharsets.UTF_8);
		byte[] second = "second".getBytes(StandardCharsets.UTF_8);
		byte[] third = "third".getBytes(StandardCharsets.UTF_8);

		try (SecretCopies.Watch watchingOutside = SecretCopies.watch(outer::add))
		{
			holdAndClose(first, new char[0]);
			try (SecretCopies.Watch watchingInside = SecretCopies.watch(inner::add))
			{
				holdAndClose(second, new char[0]);
			}
			holdAndClose(third, new char[0]);
		}

		assertEquals(4, outer.size(), "the outer block sees what is closed around the inner one");
		assertSame(first, outer.get(0));
		assertSame(third, outer.get(2));
		assertEquals(2, inner.size(), "the inner block sees what is closed inside it");
		assertSame(second, inner.get(0));
	}

	@Test
	@DisplayName("a holder closed on another thread is not shown to this thread's watcher")
	void holderOfAnotherThread_isNotShown() throws InterruptedException
	{
		List<Object> shown = new ArrayList<>();
		byte[] bytes = "elsewhere".getBytes(StandardCharsets.UTF_8);

		try (SecretCopies.Watch watching = SecretCopies.watch(shown::add))
		{
			Thread other = new Thread(() -> holdAndClose(bytes, new char[0]));
			other.start();
			other.join();
		}

		assertTrue(shown.isEmpty(),
			"the watching belongs to the thread that asked for it: " + shown);
		assertArrayEquals(new byte[bytes.length], bytes, "the other thread's copy is overwritten");
	}

	@Test
	@DisplayName("a null watcher is refused, and nothing is watched afterwards")
	void watch_refusesNull()
	{
		NullPointerException refused = assertThrows(NullPointerException.class,
			() -> SecretCopies.watch(null));

		assertEquals("watcher", refused.getMessage());
		assertDoesNotThrow(
			() -> holdAndClose("after".getBytes(StandardCharsets.UTF_8), new char[0]));
	}

	@Test
	@DisplayName("closing a handle a second time changes nothing")
	void closingAHandleTwice_changesNothing()
	{
		List<Object> outer = new ArrayList<>();
		List<Object> inner = new ArrayList<>();

		try (SecretCopies.Watch watchingOutside = SecretCopies.watch(outer::add))
		{
			SecretCopies.Watch watchingInside = SecretCopies.watch(inner::add);
			watchingInside.close();
			watchingInside.close();

			holdAndClose("after".getBytes(StandardCharsets.UTF_8), new char[0]);
		}

		assertEquals(2, outer.size(), "the outer block watches again: " + outer);
		assertTrue(inner.isEmpty(), "the closed block watches nothing: " + inner);
	}

	@Test
	@DisplayName("a handle closed before the one opened inside it is refused, and keeps watching")
	void closingTheOuterHandleFirst_isRefused()
	{
		List<Object> outer = new ArrayList<>();
		List<Object> inner = new ArrayList<>();
		SecretCopies.Watch watchingOutside = SecretCopies.watch(outer::add);
		SecretCopies.Watch watchingInside = SecretCopies.watch(inner::add);
		try
		{
			IllegalStateException refused = assertThrows(IllegalStateException.class,
				watchingOutside::close);

			assertTrue(refused.getMessage().contains("reverse order"), refused.getMessage());
			holdAndClose("still inside".getBytes(StandardCharsets.UTF_8), new char[0]);
			assertEquals(2, inner.size(), "the inner block still watches: " + inner);
		}
		finally
		{
			watchingInside.close();
			watchingOutside.close();
		}

		holdAndClose("after".getBytes(StandardCharsets.UTF_8), new char[0]);
		assertTrue(outer.isEmpty(), "nothing was closed while only the outer block watched");
		assertEquals(2, inner.size(), "and nothing is watched after both are closed: " + inner);
	}

	@Test
	@DisplayName("two blocks with the same watcher are two blocks: the outer handle is refused first")
	void sameWatcherInBothBlocks_theOuterHandleIsStillRefusedFirst()
	{
		List<Object> shown = new ArrayList<>();
		Consumer<Object> watcher = shown::add;
		SecretCopies.Watch watchingOutside = SecretCopies.watch(watcher);
		SecretCopies.Watch watchingInside = SecretCopies.watch(watcher);
		try
		{
			assertThrows(IllegalStateException.class, watchingOutside::close);
		}
		finally
		{
			watchingInside.close();
			watchingOutside.close();
		}

		holdAndClose("after".getBytes(StandardCharsets.UTF_8), new char[0]);
		assertTrue(shown.isEmpty(), "nothing is watched after both are closed: " + shown);
	}

	@Test
	@DisplayName("a handle closed on another thread is refused, and the block keeps watching")
	void closingOnAnotherThread_isRefused() throws InterruptedException
	{
		List<Object> shown = new ArrayList<>();
		List<IllegalStateException> refused = new ArrayList<>();

		try (SecretCopies.Watch watching = SecretCopies.watch(shown::add))
		{
			Thread other = new Thread(() -> {
				try
				{
					watching.close();
				}
				catch (IllegalStateException refusal)
				{
					refused.add(refusal);
				}
			});
			other.start();
			other.join();

			holdAndClose("still watched".getBytes(StandardCharsets.UTF_8), new char[0]);
		}

		assertEquals(1, refused.size(), "the other thread is refused");
		assertEquals(2, shown.size(), "the block of this thread kept watching: " + shown);
	}

	private static void holdAndClose(final byte[] bytes, final char[] chars)
	{
		try (SecretCopies copies = SecretCopies.open())
		{
			copies.hold(bytes);
			copies.hold(chars);
		}
	}

	private static boolean isOverwritten(final Object copy)
	{
		if (copy instanceof byte[] bytes)
		{
			return Arrays.equals(bytes, new byte[bytes.length]);
		}
		if (copy instanceof char[] chars)
		{
			return Arrays.equals(chars, new char[chars.length]);
		}
		return false;
	}
}
