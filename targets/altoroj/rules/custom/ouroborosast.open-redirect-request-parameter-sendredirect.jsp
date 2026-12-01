<%@ page language="java" contentType="text/html; charset=ISO-8859-1" %>
<%
// ruleid: ouroborosast.open-redirect-request-parameter-sendredirect
String content = request.getParameter("content");
if (content != null && !content.equalsIgnoreCase("customize.jsp")) {
    if (content.startsWith("http://") || content.startsWith("https://")) {
        response.sendRedirect(content);
    }
}
%>
<%
// ruleid: ouroborosast.open-redirect-request-parameter-sendredirect
response.sendRedirect(request.getParameter("url"));
%>
<%
// ruleid: ouroborosast.open-redirect-request-parameter-sendredirect
String next = request.getParameter("next");
response.sendRedirect(next);
%>
<%
// ok: ouroborosast.open-redirect-request-parameter-sendredirect
response.sendRedirect("/bank/main.jsp");
%>
<%
// ok: ouroborosast.open-redirect-request-parameter-sendredirect
String lang = request.getParameter("lang");
out.println(lang);
response.sendRedirect("/bank/login.jsp");
%>
<%
// ok: ouroborosast.open-redirect-request-parameter-sendredirect
String target = request.getParameter("target");
if (!allowedTargets.contains(target)) {
    target = "/bank/main.jsp";
}
response.sendRedirect(target);
%>
