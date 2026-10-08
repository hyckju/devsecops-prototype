import java.io.*;
import javax.servlet.http.*;

public class FileController extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        // 취약: 경로 조작 (CWE-22), 반사형 XSS (CWE-79), 명령어 인젝션 (CWE-78)
        File f = new File("/data/files/" + name);
        resp.getWriter().println("<p>요청 파일: " + req.getParameter("name") + "</p>");
        Runtime.getRuntime().exec("file " + name);
    }
}
