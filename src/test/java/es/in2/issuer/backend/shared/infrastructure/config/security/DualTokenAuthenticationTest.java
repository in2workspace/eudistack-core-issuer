package es.in2.issuer.backend.shared.infrastructure.config.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;

import static org.junit.jupiter.api.Assertions.*;

class DualTokenAuthenticationTest {

    @Test
    void constructor_setsFieldsAndDefaultAuthenticationState() {
        DualTokenAuthentication auth = new DualTokenAuthentication("access-123");

        assertEquals("access-123", auth.getCredentials());
        assertEquals("N/A", auth.getPrincipal());
        assertNull(auth.getRequestExchange());
        assertFalse(auth.isAuthenticated(), "New DualTokenAuthentication should be unauthenticated by default");

        assertNotNull(auth.getAuthorities());
        assertTrue(auth.getAuthorities().isEmpty(), "Authorities should be empty when constructed");
    }

    @Test
    void constructor_withExchange_carriesTheExchange() {
        ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/resource"));

        DualTokenAuthentication auth = new DualTokenAuthentication("access-123", exchange);

        assertEquals("access-123", auth.getCredentials());
        assertSame(exchange, auth.getRequestExchange());
    }

    @Test
    void canChangeAuthenticatedFlag() {
        DualTokenAuthentication auth = new DualTokenAuthentication("a");
        assertFalse(auth.isAuthenticated());

        auth.setAuthenticated(true);
        assertTrue(auth.isAuthenticated());

        auth.setAuthenticated(false);
        assertFalse(auth.isAuthenticated());
    }

    @Test
    void equals_reflexive_symmetric_transitive_and_hashCode_consistent_forSameToken() {
        DualTokenAuthentication a1 = new DualTokenAuthentication("acc");
        DualTokenAuthentication a2 = new DualTokenAuthentication("acc");
        DualTokenAuthentication a3 = new DualTokenAuthentication("acc");

        assertEquals(a1, a1);
        assertEquals(a1, a2);
        assertEquals(a2, a1);
        assertEquals(a2, a3);
        assertEquals(a1, a3);

        assertEquals(a1.hashCode(), a2.hashCode());
        assertEquals(a2.hashCode(), a3.hashCode());
    }

    @Test
    void equals_returnsFalse_whenComparedWithNullOrDifferentType() {
        DualTokenAuthentication a = new DualTokenAuthentication("acc");
        assertNotEquals(null, a);
        assertNotEquals("not-an-auth-object", a);
    }

    @Test
    void equals_returnsFalse_whenAccessTokenDiffers() {
        assertNotEquals(new DualTokenAuthentication("acc1"), new DualTokenAuthentication("acc2"));
    }

    @Test
    void equals_returnsFalse_whenExchangeDiffers() {
        ServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/resource"));

        assertNotEquals(new DualTokenAuthentication("acc", exchange), new DualTokenAuthentication("acc"));
        assertEquals(new DualTokenAuthentication("acc", exchange), new DualTokenAuthentication("acc", exchange));
    }

    @Test
    void equals_accountsForSuperFields_authenticatedFlagDiffers() {
        DualTokenAuthentication a = new DualTokenAuthentication("acc");
        DualTokenAuthentication b = new DualTokenAuthentication("acc");

        assertEquals(a, b);

        a.setAuthenticated(true);
        assertNotEquals(a, b);

        b.setAuthenticated(true);
        assertEquals(a, b);
    }

    @Test
    void equals_accountsForSuperFields_detailsDiffer() {
        DualTokenAuthentication a = new DualTokenAuthentication("acc");
        DualTokenAuthentication b = new DualTokenAuthentication("acc");

        assertEquals(a, b);

        a.setDetails("some-details");
        assertNotEquals(a, b);

        b.setDetails("some-details");
        assertEquals(a, b);
    }

    @Test
    void hashCode_changesWhenTokenOrSuperStateChange() {
        DualTokenAuthentication a = new DualTokenAuthentication("acc");
        int base = a.hashCode();

        assertNotEquals(base, new DualTokenAuthentication("acc2").hashCode());

        a.setAuthenticated(true);
        int afterAuth = a.hashCode();
        assertNotEquals(base, afterAuth);

        a.setDetails("d1");
        assertNotEquals(afterAuth, a.hashCode());
    }

    @Test
    void toString_includesClassNameAndAuthenticatedFlag() {
        DualTokenAuthentication a = new DualTokenAuthentication("acc");
        String s1 = a.toString();
        assertTrue(s1.contains("DualTokenAuthentication"), "toString should include simple class name");
        assertTrue(s1.contains("authenticated=false"), "toString should reflect unauthenticated state");

        a.setAuthenticated(true);
        assertTrue(a.toString().contains("authenticated=true"), "toString should reflect authenticated state");
    }
}
