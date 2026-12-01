import javax.servlet.http.*;
import java.util.Objects;

public class Test {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String password = request.getParameter("password");
        // ruleid: ouroborosast.hardcoded-password-comparison
        if (!password.equals("Altoro1234")) {
            return;
        }
    }

    public static boolean isValidUser(String user, String password) {
        // ruleid: ouroborosast.hardcoded-password-comparison
        if (user.equalsIgnoreCase("jsmith") && password.equalsIgnoreCase("demo1234")) {
            return true;
        }
        return false;
    }

    protected void other(HttpServletRequest request) {
        // ruleid: ouroborosast.hardcoded-password-comparison
        if (request.getParameter("password").equals("letmein")) {
            return;
        }
        String pwd = request.getParameter("pwd");
        // ruleid: ouroborosast.hardcoded-password-comparison
        if ("s3cret!".equals(pwd)) {
            return;
        }
    }

    public boolean safe(String user, String password, String storedHash) {
        // ok: ouroborosast.hardcoded-password-comparison
        if (user.equalsIgnoreCase("jsmith")) {
            return true;
        }
        // ok: ouroborosast.hardcoded-password-comparison
        if (password.equals(storedHash)) {
            return true;
        }
        // ok: ouroborosast.hardcoded-password-comparison
        if (password.equals("")) {
            return false;
        }
        String mode = "x";
        // ok: ouroborosast.hardcoded-password-comparison
        return mode.equals("admin");
    }
}
