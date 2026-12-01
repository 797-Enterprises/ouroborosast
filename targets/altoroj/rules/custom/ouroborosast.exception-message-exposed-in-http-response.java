import java.io.IOException;
import java.sql.SQLException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.core.Response;

public class ErrorLeakTest {

    public void filter(ContainerRequestContext requestContext, String user, String pass) {
        try {
            DBUtil.isValidUser(user, pass);
        } catch (SQLException e) {
            // ruleid: ouroborosast.exception-message-exposed-in-http-response
            requestContext.abortWith(Response.status(Response.Status.INTERNAL_SERVER_ERROR).entity("An error has occurred: " + e.getLocalizedMessage()).build());
        }
    }

    public void servletSendError(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            DBUtil.query(req.getParameter("id"));
        } catch (SQLException ex) {
            // ruleid: ouroborosast.exception-message-exposed-in-http-response
            resp.sendError(500, ex.getMessage());
        }
    }

    public void servletWriter(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            DBUtil.query(req.getParameter("id"));
        } catch (Exception ex) {
            // ruleid: ouroborosast.exception-message-exposed-in-http-response
            resp.getWriter().println("Error: " + ex.toString());
        }
    }

    public void safeGeneric(ContainerRequestContext requestContext, String user, String pass) {
        try {
            DBUtil.isValidUser(user, pass);
        } catch (SQLException e) {
            logger.error("DB failure: " + e.getMessage(), e);
            // ok: ouroborosast.exception-message-exposed-in-http-response
            requestContext.abortWith(Response.status(Response.Status.INTERNAL_SERVER_ERROR).entity("An internal error has occurred").build());
        }
    }

    public void safeSendError(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        try {
            DBUtil.query(req.getParameter("id"));
        } catch (SQLException ex) {
            logger.warn(ex.getMessage());
            // ok: ouroborosast.exception-message-exposed-in-http-response
            resp.sendError(500, "Internal server error");
        }
    }

    public void safeNoException(HttpServletResponse resp, String name) throws IOException {
        // ok: ouroborosast.exception-message-exposed-in-http-response
        resp.getWriter().println("Hello " + name);
    }
}
