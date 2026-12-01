<%@ page language="java" contentType="text/html; charset=UTF-8" %>
<%
    String content = request.getParameter("content");
    content = "static/" + content;
%>
<!-- ruleid: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:include page="<%= content %>"/>

<!-- ruleid: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:include page="<%= request.getParameter("page") %>"></jsp:include>

<!-- ruleid: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:forward page="<%= "/pages/" + request.getParameter("p") %>"/>

<!-- ruleid: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:include page="${param.content}"/>

<!-- ok: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:include page="footer.jspf"/>

<!-- ok: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:include page="static/welcome.html"/>

<!-- ok: ouroborosast.jsp-dynamic-include-path-traversal -->
<jsp:forward page="/login.jsp"/>
