/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.AbstractMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Set;
import java.util.Vector;

import junit.framework.TestCase;

import org.apache.log4j.AppenderSkeleton;
import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().contains("collection"));
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /** how long a single deserialization may run before it counts as a DoS, in milliseconds */
    private static final long MAX_READ_MILLIS = 10000;

    /**
     * Collects the events a SocketNode hands over to its hierarchy.
     */
    static class CountingAppender extends AppenderSkeleton {
        final Vector events = new Vector();

        protected void append(LoggingEvent event) {
            events.addElement(event);
        }

        public void close() {
        }

        public boolean requiresLayout() {
            return false;
        }
    }

    /**
     * Builds the CVE-2023-26464 payload: HashSets nested <code>depth</code>
     * levels deep where every level holds both sets of the level below, so
     * computing the hashCode() of the root costs O(2^depth).
     */
    private static Set nestedHashSets(int depth) {
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < depth; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        return root;
    }

    /**
     * Reads one object on a separate thread so that a payload which still
     * triggers the exponential computation fails the test instead of hanging
     * the build. Returns what the read threw, or null if it succeeded.
     */
    private static Throwable readAdaptedObjectWithin(final HardenedObjectInputStream hois, long millis)
            throws InterruptedException {
        final Throwable[] failure = new Throwable[1];
        Thread reader = new Thread() {
            public void run() {
                try {
                    hois.readAdaptedObject();
                } catch (Throwable t) {
                    failure[0] = t;
                }
            }
        };
        reader.setDaemon(true);
        reader.start();
        reader.join(millis);
        assertFalse("deserialization still running after " + millis + " ms", reader.isAlive());
        return failure[0];
    }

    private static LoggingEvent newEvent(String message, Hashtable properties) {
        Logger logger = Logger.getLogger(HardenedObjectInputStreamTest.class);
        return new LoggingEvent(Logger.class.getName(), logger, System.currentTimeMillis(), Level.WARN,
                message, "main", null, null, null, properties);
    }

    /**
     * Connects a client to a SocketNode, sends the given events over the
     * connection and closes it. Returns the thread running the SocketNode.
     */
    private static Thread sendToSocketNode(CountingAppender appender, LoggingEvent[] events) throws Exception {
        ServerSocket serverSocket = new ServerSocket(0);
        try {
            Socket client = new Socket("localhost", serverSocket.getLocalPort());
            try {
                Socket accepted = serverSocket.accept();
                ObjectOutputStream oos = new ObjectOutputStream(client.getOutputStream());
                // the SocketNode constructor blocks until it reads the stream header
                oos.flush();

                Hierarchy hierarchy = new Hierarchy(new RootLogger(Level.ALL));
                hierarchy.getRootLogger().addAppender(appender);
                Thread node = new Thread(new SocketNode(accepted, hierarchy));
                node.setDaemon(true);
                node.start();

                try {
                    for (int i = 0; i < events.length; i++) {
                        oos.writeObject(events[i]);
                    }
                    oos.flush();
                } catch (SocketException e) {
                    // the SocketNode dropped the connection while we were
                    // still writing; the assertions decide the outcome
                }
                return node;
            } finally {
                client.close();
            }
        } finally {
            serverSocket.close();
        }
    }

    /**
     * CVE-2023-26464 variant: the exponential hashCode() chain is built from
     * java.util.AbstractMap$SimpleEntry objects held by a single HashSet, so
     * only one collection is involved. Map.Entry instances must count against
     * the same budget.
     */
    public void testDeeplyNestedMapEntriesRejected() throws Exception {
        Object e1 = "foo";
        Object e2 = "bar";
        for (int i = 0; i < 100; i++) {
            Object t1 = new AbstractMap.SimpleEntry(e1, e2);
            Object t2 = new AbstractMap.SimpleEntry(e2, e1);
            e1 = t1;
            e2 = t2;
        }
        // hash the top entry while it is still shallow, then hang the chain off it
        AbstractMap.SimpleEntry top = new AbstractMap.SimpleEntry("top", null);
        Set root = new HashSet();
        root.add(top);
        top.setValue(e1);
        byte[] serialized = serialize(root);

        HardenedObjectInputStream hois =
                new HardenedObjectInputStream(new ByteArrayInputStream(serialized), new String[0]);
        try {
            Throwable failure = readAdaptedObjectWithin(hois, MAX_READ_MILLIS);
            assertTrue("nested Map.Entry payload should be rejected, got " + failure,
                    failure instanceof InvalidObjectException);
        } finally {
            hois.close();
        }
    }

    /**
     * The collection budget applies to each object read with
     * readAdaptedObject, so a long-lived stream carrying many objects, each
     * holding a collection, keeps working.
     */
    public void testCollectionBudgetIsPerAdaptedRead() throws Exception {
        int objectCount = HardenedObjectInputStream.MAX_COLLECTION_COUNT * 2;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < objectCount; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("index", String.valueOf(i));
            oos.writeObject(mdc);
        }
        oos.close();

        HardenedObjectInputStream hois =
                new HardenedObjectInputStream(new ByteArrayInputStream(bos.toByteArray()), new String[0]);
        try {
            for (int i = 0; i < objectCount; i++) {
                Hashtable mdc = (Hashtable) hois.readAdaptedObject();
                assertEquals(String.valueOf(i), mdc.get("index"));
            }
        } finally {
            hois.close();
        }
    }

    /**
     * End to end: a client connected to a socket server sends a logging event
     * whose MDC carries the nested HashSet payload. The SocketNode must drop
     * the connection instead of spinning on hashCode() forever.
     */
    public void testSocketNodeDropsDeeplyNestedPayload() throws Exception {
        Hashtable properties = new Hashtable();
        properties.put("payload", nestedHashSets(100));
        CountingAppender appender = new CountingAppender();

        Thread node = sendToSocketNode(appender,
                new LoggingEvent[] { newEvent("carrying nested sets", properties) });
        node.join(MAX_READ_MILLIS);

        assertFalse("SocketNode still deserializing the nested payload", node.isAlive());
        assertEquals(0, appender.events.size());
    }

    /**
     * A SocketNode reading many legitimate events with an MDC over one
     * connection must deliver all of them: the collection budget is per event.
     */
    public void testSocketNodeAcceptsManyEventsWithMDC() throws Exception {
        int eventCount = HardenedObjectInputStream.MAX_COLLECTION_COUNT * 2;
        LoggingEvent[] events = new LoggingEvent[eventCount];
        for (int i = 0; i < eventCount; i++) {
            Hashtable properties = new Hashtable();
            properties.put("index", String.valueOf(i));
            events[i] = newEvent("event " + i, properties);
        }
        CountingAppender appender = new CountingAppender();

        Thread node = sendToSocketNode(appender, events);
        node.join(MAX_READ_MILLIS);

        assertFalse("SocketNode did not finish reading the events", node.isAlive());
        assertEquals(eventCount, appender.events.size());
        LoggingEvent last = (LoggingEvent) appender.events.lastElement();
        assertEquals(String.valueOf(eventCount - 1), last.getMDC("index"));
    }
}
