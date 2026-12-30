import java.util.logging.Logger;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SearchServlet extends HttpServlet {

    private static final Logger LOGGER = Logger.getLogger("search");

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) {
        String term = request.getParameter("term");
        term = term.replaceAll("[\\r\\n]", "_");
        LOGGER.info("search for " + term);
        response.setStatus(204);
    }
}
