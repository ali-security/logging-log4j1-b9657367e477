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

import junit.framework.TestCase;

import javax.jms.Topic;
import javax.jms.TopicConnectionFactory;
import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.spi.InitialContextFactory;
import javax.naming.spi.InitialContextFactoryBuilder;
import javax.naming.spi.NamingManager;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Hashtable;
import java.util.Vector;

/**
 * Tests that {@link JMSSink} only performs JNDI lookups of names in the
 * java: namespace (CVE-2022-23302).
 *
 * Every InitialContext created in this (forked) JVM is routed to a
 * recording naming context, so the tests can tell whether an attacker
 * supplied ldap:// or rmi:// binding name ever reached Context.lookup.
 */
public class JMSSinkTest extends TestCase {

  static final String TCF_NAME = "java:comp/env/jms/TopicConnectionFactory";
  static final String TOPIC_NAME = "java:comp/env/jms/Topic";
  static final String LDAP_NAME = "ldap://127.0.0.1:1389/Exploit";
  static final String RMI_NAME = "rmi://127.0.0.1:1099/Exploit";

  /** Names that reached Context.lookup, in call order. */
  static final Vector lookups = new Vector();

  static Context recordingContext;

  private static boolean builderInstalled = false;

  public JMSSinkTest(String name) {
    super(name);
  }

  protected void setUp() throws Exception {
    installInitialContextFactoryBuilder();
    lookups.removeAllElements();
  }

  public void testJavaNamespaceNamesAreLookedUp() {
    new JMSSink(TCF_NAME, TOPIC_NAME, "user", "password");
    assertEquals(2, lookups.size());
    assertEquals(TCF_NAME, lookups.elementAt(0));
    assertEquals(TOPIC_NAME, lookups.elementAt(1));
  }

  public void testLdapTopicConnectionFactoryNameIsNotLookedUp() {
    new JMSSink(LDAP_NAME, TOPIC_NAME, "user", "password");
    assertFalse("JNDI lookup performed for " + LDAP_NAME,
                lookups.contains(LDAP_NAME));
    assertTrue(lookups.isEmpty());
  }

  public void testRmiTopicConnectionFactoryNameIsNotLookedUp() {
    new JMSSink(RMI_NAME, TOPIC_NAME, "user", "password");
    assertFalse("JNDI lookup performed for " + RMI_NAME,
                lookups.contains(RMI_NAME));
    assertTrue(lookups.isEmpty());
  }

  public void testLdapTopicNameIsNotLookedUp() {
    new JMSSink(TCF_NAME, LDAP_NAME, "user", "password");
    assertFalse("JNDI lookup performed for " + LDAP_NAME,
                lookups.contains(LDAP_NAME));
    assertEquals(1, lookups.size());
    assertEquals(TCF_NAME, lookups.elementAt(0));
  }

  public void testLookupRejectsNonJavaName() {
    try {
      JMSSink.lookup(recordingContext, LDAP_NAME);
      fail("Expected NamingException for " + LDAP_NAME);
    } catch (NamingException e) {
      assertTrue(e.getMessage(),
                 e.getMessage().startsWith(JNDIUtil.RESTRICTION_MSG));
    }
    assertTrue(lookups.isEmpty());
  }

  public void testLookupAllowsJavaName() throws NamingException {
    Object tcf = JMSSink.lookup(recordingContext, TCF_NAME);
    assertTrue(tcf instanceof TopicConnectionFactory);
    assertEquals(1, lookups.size());
    assertEquals(TCF_NAME, lookups.elementAt(0));
  }

  static synchronized void installInitialContextFactoryBuilder()
      throws NamingException {
    if (builderInstalled) {
      return;
    }
    recordingContext = (Context) newStub(Context.class);
    NamingManager.setInitialContextFactoryBuilder(
        new InitialContextFactoryBuilder() {
          public InitialContextFactory createInitialContextFactory(
              Hashtable environment) {
            return new InitialContextFactory() {
              public Context getInitialContext(Hashtable env) {
                return recordingContext;
              }
            };
          }
        });
    builderInstalled = true;
  }

  static Object newStub(Class type) {
    return Proxy.newProxyInstance(JMSSinkTest.class.getClassLoader(),
                                  new Class[] { type }, new StubHandler());
  }

  /**
   * Records Context.lookup calls and serves stub JMS objects for the
   * legitimate java: names; any other JMS method returning an interface
   * returns a further stub so that JMSSink can complete its setup.
   */
  static class StubHandler implements InvocationHandler {
    public Object invoke(Object proxy, Method method, Object[] args)
        throws Throwable {
      String methodName = method.getName();
      if (method.getDeclaringClass() == Object.class) {
        if ("equals".equals(methodName)) {
          return (proxy == args[0]) ? Boolean.TRUE : Boolean.FALSE;
        }
        if ("hashCode".equals(methodName)) {
          return new Integer(System.identityHashCode(proxy));
        }
        return "stub";
      }
      if (proxy instanceof Context && "lookup".equals(methodName)) {
        String name = String.valueOf(args[0]);
        lookups.addElement(name);
        if (TCF_NAME.equals(name)) {
          return newStub(TopicConnectionFactory.class);
        }
        if (TOPIC_NAME.equals(name)) {
          return newStub(Topic.class);
        }
        throw new NameNotFoundException(name);
      }
      Class returnType = method.getReturnType();
      if (returnType.isInterface()) {
        return newStub(returnType);
      }
      return null;
    }
  }
}
