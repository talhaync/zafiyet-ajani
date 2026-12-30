import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ReportServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String title = request.getParameter("title").replaceAll("[\\r\\n]", "");
        response.setContentType("text/csv");
        response.setHeader("Content-Disposition", "attachment; filename=" + title + ".csv");
        response.getWriter().println("month,total");
    }
}
