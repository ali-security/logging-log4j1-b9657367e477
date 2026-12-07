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
package org.apache.log4j.chainsaw;

import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Tests that the chainsaw <code>LoggingReceiver</code> only deserializes
 * logging events and refuses arbitrary serialized classes (CVE-2022-23307).
 */
public class LoggingReceiverTest extends TestCase {

    /** how long to wait for the receiver to react, in milliseconds **/
    private static final int WAIT_MILLIS = 10000;

    /**
     * Serializable class standing in for a deserialization gadget: it records
     * whether its <code>readObject</code> method was ever invoked.
     */
    public static class Gadget implements Serializable {
        private static final long serialVersionUID = 1L;

        static volatile boolean deserialized = false;

        final String data;

        public Gadget(String data) {
            this.data = data;
        }

        private void readObject(ObjectInputStream in)
            throws IOException, ClassNotFoundException {
            in.defaultReadObject();
            deserialized = true;
        }
    }

    public LoggingReceiverTest(String name) {
        super(name);
    }

    protected void setUp() {
        Gadget.deserialized = false;
    }

    private static int findFreePort() throws IOException {
        ServerSocket probe = new ServerSocket(0);
        try {
            return probe.getLocalPort();
        } finally {
            probe.close();
        }
    }

    private static int startReceiver(MyTableModel model) throws IOException {
        int port = findFreePort();
        LoggingReceiver receiver = new LoggingReceiver(model, port);
        receiver.start();
        return port;
    }

    /**
     * Blocks until the receiver closes the connection, or the wait times out.
     *
     * @return true if the receiver closed the connection, false on timeout
     */
    private static boolean awaitConnectionClosed(Socket socket) throws IOException {
        socket.setSoTimeout(WAIT_MILLIS);
        InputStream in = socket.getInputStream();
        try {
            while (in.read() != -1) {
                // the receiver never sends data, keep draining until EOF
            }
            return true;
        } catch (SocketTimeoutException e) {
            // connection left open, the assertions decide the outcome
            return false;
        } catch (IOException e) {
            // connection reset by the receiver: it has been closed
            return true;
        }
    }

    /**
     * Sends a payload the receiver is expected to refuse. The receiver may
     * drop the connection before the whole payload was written, which shows
     * up on this side as a broken pipe or connection reset.
     */
    private static void sendRejectedPayload(Socket socket, Object payload)
        throws IOException {
        try {
            ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(payload);
            oos.flush();
        } catch (SocketException e) {
            // connection dropped by the receiver mid-write, the assertions
            // decide the outcome
        }
    }

    /**
     * An attacker connecting to chainsaw sends a serialized object of a class
     * that is not a logging event. The receiver must refuse to deserialize it
     * and drop the connection.
     */
    public void testUnauthorizedClassIsNotDeserialized() throws Exception {
        MyTableModel model = new MyTableModel();
        int port = startReceiver(model);

        Socket socket = new Socket("localhost", port);
        try {
            sendRejectedPayload(socket, new Gadget("exploit"));
            awaitConnectionClosed(socket);
        } finally {
            socket.close();
        }

        assertFalse("chainsaw LoggingReceiver deserialized an unauthorized class",
                    Gadget.deserialized);
        assertEquals(0, model.getRowCount());
    }

    /**
     * A gadget nested inside a legitimate logging event (as an MDC value)
     * must not be deserialized either.
     */
    public void testUnauthorizedClassNestedInLoggingEventIsNotDeserialized()
        throws Exception {
        MyTableModel model = new MyTableModel();
        int port = startReceiver(model);

        Map properties = new HashMap();
        properties.put("payload", new Gadget("exploit"));
        LoggingEvent event =
            new LoggingEvent(Logger.class.getName(),
                             Logger.getLogger(LoggingReceiverTest.class),
                             System.currentTimeMillis(), Level.WARN,
                             "carrying a gadget", "main", null, null, null,
                             properties);

        Socket socket = new Socket("localhost", port);
        try {
            sendRejectedPayload(socket, event);
            awaitConnectionClosed(socket);
        } finally {
            socket.close();
        }

        assertFalse("chainsaw LoggingReceiver deserialized an unauthorized class",
                    Gadget.deserialized);
    }

    /**
     * Legitimate logging events sent by a SocketAppender must still be
     * received and shown in the table.
     */
    public void testLoggingEventIsReceived() throws Exception {
        MyTableModel model = new MyTableModel();
        int port = startReceiver(model);

        Socket socket = new Socket("localhost", port);
        try {
            ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(newEvent("hello chainsaw"));
            oos.flush();

            long deadline = System.currentTimeMillis() + WAIT_MILLIS;
            while (model.getRowCount() == 0
                   && System.currentTimeMillis() < deadline) {
                Thread.sleep(100);
            }
        } finally {
            socket.close();
        }

        assertEquals(1, model.getRowCount());
        EventDetails details = model.getEventDetails(0);
        assertEquals("hello chainsaw", details.getMessage());
        assertEquals(Level.WARN, details.getPriority());
        assertEquals(LoggingReceiverTest.class.getName(),
                     details.getCategoryName());
        assertNotNull(details.getThrowableStrRep());
    }

    /**
     * CVE-2023-26464: a logging event whose MDC carries deeply nested
     * HashSets, where every level holds both sets of the level below, costs
     * O(2^depth) hashCode() calls to deserialize. The receiver must reject it
     * and drop the connection instead of spinning forever.
     */
    public void testDeeplyNestedCollectionsAreRejected() throws Exception {
        MyTableModel model = new MyTableModel();
        int port = startReceiver(model);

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
        Map properties = new HashMap();
        properties.put("payload", root);
        LoggingEvent event =
            new LoggingEvent(Logger.class.getName(),
                             Logger.getLogger(LoggingReceiverTest.class),
                             System.currentTimeMillis(), Level.WARN,
                             "carrying nested sets", "main", null, null, null,
                             properties);

        boolean closed;
        Socket socket = new Socket("localhost", port);
        try {
            sendRejectedPayload(socket, event);
            closed = awaitConnectionClosed(socket);
        } finally {
            socket.close();
        }

        assertTrue("chainsaw LoggingReceiver kept deserializing nested collections",
                   closed);
        assertEquals(0, model.getRowCount());
    }

    /**
     * Many legitimate events carrying an MDC sent over a single connection
     * must all be received: the collection budget applies per event.
     */
    public void testManyEventsWithMDCAreReceived() throws Exception {
        MyTableModel model = new MyTableModel();
        int port = startReceiver(model);
        int eventCount = 64;

        Socket socket = new Socket("localhost", port);
        try {
            ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            for (int i = 0; i < eventCount; i++) {
                Map properties = new HashMap();
                properties.put("index", String.valueOf(i));
                oos.writeObject(
                    new LoggingEvent(Logger.class.getName(),
                                     Logger.getLogger(LoggingReceiverTest.class),
                                     System.currentTimeMillis(), Level.WARN,
                                     "event " + i, "main", null, null, null,
                                     properties));
            }
            oos.flush();

            long deadline = System.currentTimeMillis() + WAIT_MILLIS;
            while (model.getRowCount() < eventCount
                   && System.currentTimeMillis() < deadline) {
                Thread.sleep(100);
            }
        } finally {
            socket.close();
        }

        assertEquals(eventCount, model.getRowCount());
    }

    private static LoggingEvent newEvent(String message) {
        Logger logger = Logger.getLogger(LoggingReceiverTest.class);
        return new LoggingEvent(Logger.class.getName(), logger, Level.WARN,
                                message, new Exception("test exception"));
    }
}
