import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.HashMap;

public class PreferenceServer {

    public static void main(String[] args) throws IOException {
        try (ServerSocket server = new ServerSocket(9000)) {
            while (true) {
                Socket client = server.accept();
                handle(client);
            }
        }
    }

    private static void handle(Socket client) {
        try (ObjectInputStream in = new ObjectInputStream(client.getInputStream());
             PrintWriter out = new PrintWriter(client.getOutputStream(), true)) {

            Object received = in.readObject();
            if (received instanceof HashMap) {
                HashMap<?, ?> prefs = (HashMap<?, ?>) received;
                out.println("Saved " + prefs.size() + " preferences");
            } else {
                out.println("Unsupported format");
            }
        } catch (Exception e) {
            System.err.println("Client error: " + e.getMessage());
        }
    }
}
