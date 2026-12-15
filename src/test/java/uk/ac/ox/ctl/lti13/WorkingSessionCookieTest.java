package uk.ac.ox.ctl.lti13;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import uk.ac.ox.ctl.lti13.security.oauth2.client.lti.web.OptimisticAuthorizationRequestRepository;
import uk.ac.ox.ctl.lti13.security.oauth2.client.lti.web.StateAuthorizationRequestRepository;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

class WorkingSessionCookieTest {

    @Test
    void defaultCookieIsNotPartitioned() {
        assertCookie(new Lti13Configurer().configureRequestRepository(), false);
    }

    @Test
    void configurerEnablesAndDisablesPartitioning() {
        Lti13Configurer configurer = new Lti13Configurer().partitionWorkingSessionCookie(true);
        assertCookie(configurer.configureRequestRepository(), true);
        assertCookie(configurer.partitionWorkingSessionCookie(false).configureRequestRepository(), false);
    }

    @Test
    void repositoryCanEnableAndDisablePartitioning() {
        OptimisticAuthorizationRequestRepository repository = new OptimisticAuthorizationRequestRepository(
                new HttpSessionOAuth2AuthorizationRequestRepository(),
                new StateAuthorizationRequestRepository(Duration.ofMinutes(1)));
        assertCookie(repository, false);
        repository.setPartitioned(true);
        assertCookie(repository, true);
        repository.setPartitioned(false);
        assertCookie(repository, false);
    }

    private void assertCookie(OptimisticAuthorizationRequestRepository repository, boolean partitioned) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        repository.setWorkingSession(request, response);

        Cookie cookie = response.getCookie("WORKING_COOKIES");
        assertNotNull(cookie);
        assertEquals(partitioned, cookie.getAttributes().containsKey("Partitioned"));
        assertEquals("true", cookie.getValue());
        assertTrue(cookie.isHttpOnly());
        assertTrue(cookie.getSecure());
        assertEquals("/", cookie.getPath());
        assertEquals("None", cookie.getAttribute("SameSite"));
        assertEquals(60 * 60 * 24 * 365, cookie.getMaxAge());
        assertTrue(repository.hasWorkingSession(request));
    }
}
