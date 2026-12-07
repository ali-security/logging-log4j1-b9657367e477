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
import java.net.SocketTimeoutException;
import java.util.HashMap;
import java.util.Map;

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
     */
    private static void awaitConnectionClosed(Socket socket) throws IOException {
        socket.setSoTimeout(WAIT_MILLIS);
        InputStream in = socket.getInputStream();
        try {
            while (in.read() != -1) {
                // the receiver never sends data, keep draining until EOF
            }
        } catch (SocketTimeoutException e) {
            // connection left open, the assertions decide the outcome
        } catch (IOException e) {
            // connection reset by the receiver: it has been closed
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
            ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(new Gadget("exploit"));
            oos.flush();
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
            ObjectOutputStream oos =
                new ObjectOutputStream(socket.getOutputStream());
            oos.writeObject(event);
            oos.flush();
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

    private static LoggingEvent newEvent(String message) {
        Logger logger = Logger.getLogger(LoggingReceiverTest.class);
        return new LoggingEvent(Logger.class.getName(), logger, Level.WARN,
                                message, new Exception("test exception"));
    }
}
