package com.example.vulnerableapp;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.logging.Logger;

public class VulnerableServlet extends HttpServlet {

    private static final Logger log = Logger.getLogger(VulnerableServlet.class.getName());
    private static final String DB_URL = "jdbc:hsqldb:mem:testdb";
    private static final String DB_USER = "SA";
    private static final String DB_PASSWORD = "";

    @Override
    public void init() throws ServletException {
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD)) {
            conn.createStatement().execute("CREATE TABLE users (id INT, name VARCHAR(50));");
            conn.createStatement().execute("INSERT INTO users (id, name) VALUES (1, 'Alice');");
            conn.createStatement().execute("INSERT INTO users (id, name) VALUES (2, 'Bob');");
            conn.createStatement().execute("CREATE TABLE comments (comment VARCHAR(255));");
        } catch (SQLException e) {
            throw new ServletException("Error initializing database", e);
        }
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String action = req.getParameter("action");
        if (action == null) {
            resp.getWriter().println("Please specify an action.");
            return;
        }

        switch (action) {
            case "sql_injection":
                handleSqlInjection(req, resp);
                break;
            case "reflected_xss":
                handleReflectedXss(req, resp);
                break;
            case "stored_xss":
                handleStoredXssGet(req, resp);
                break;
            case "path_traversal":
                handlePathTraversal(req, resp);
                break;
            case "ssrf":
                handleSsrf(req, resp);
                break;
            case "log_forging":
                handleLogForging(req, resp);
                break;
            default:
                resp.getWriter().println("Unknown action.");
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String action = req.getParameter("action");
        if ("stored_xss".equals(action)) {
            handleStoredXssPost(req, resp);
        } else {
            doGet(req, resp);
        }
    }

    private void handleSqlInjection(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String id = req.getParameter("id");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>SQL Injection</h1>");

        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD)) {
            String sql = "SELECT name FROM users WHERE id = " + id; // Vulnerable
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(sql);

            out.println("<h2>Results for ID: " + id + "</h2>");
            while (rs.next()) {
                out.println("<p>" + rs.getString("name") + "</p>");
            }
        } catch (SQLException e) {
            out.println("<p>Error: " + e.getMessage() + "</p>");
        }
        out.println("</body></html>");
    }

    private void handleReflectedXss(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        resp.setContentType("text/html");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Reflected XSS</h1>");
        out.println("<p>Hello, " + name + "</p>"); // Vulnerable
        out.println("</body></html>");
    }

    private void handleStoredXssGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("text/html");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
// AUTO-FIX (naive docker) Sql_Injection: SQL Injection due to string concatenation in query
        out.println("<h1>Stored XSS</h1>");
        out.println("<h2>Comments</h2>");

        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD)) {
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery("SELECT comment FROM comments");
            while (rs.next()) {
                out.println("<p>" + rs.getString("comment") + "</p>"); // Vulnerable
            }
        } catch (SQLException e) {
            out.println("<p>Error: " + e.getMessage() + "</p>");
        }

        out.println("<h2>Add a comment</h2>");
        out.println("<form method=\"POST\" action=\" ?action=stored_xss\">");
        out.println("<textarea name=\"comment\"></textarea>");
        out.println("<input type=\"submit\" value=\"Submit\">");
        out.println("</form>");
        out.println("</body></html>");
// AUTO-FIX (naive docker) Reflected_XSS: Reflected XSS in 'name' parameter
    }

    private void handleStoredXssPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String comment = req.getParameter("comment");
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD)) {
            Statement stmt = conn.createStatement();
            stmt.executeUpdate("INSERT INTO comments (comment) VALUES ('" + comment + "')"); // Vulnerable
        } catch (SQLException e) {
            throw new IOException("Database error", e);
        }
        resp.sendRedirect("?action=stored_xss");
    }

    private void handlePathTraversal(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String filename = req.getParameter("filename");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Path Traversal</h1>");

        // In a real scenario, this base path would be something more sensitive
        String basePath = "C:\\temp\\"; 
        File file = new File(basePath + filename); // Vulnerable

        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String line;
            out.println("<h2>Contents of " + filename + "</h2>");
            out.println("<pre>");
            while ((line = reader.readLine()) != null) {
                out.println(line);
            }
            out.println("</pre>");
// AUTO-FIX (naive docker) Stored_XSS: Stored XSS in 'comment' parameter insertion
        } catch (FileNotFoundException e) {
            out.println("<p>File not found: " + filename + "</p>");
        } catch (IOException e) {
            out.println("<p>Error reading file: " + e.getMessage() + "</p>");
        }
        out.println("</body></html>");
    }

    private void handleSsrf(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String urlParam = req.getParameter("url");
        PrintWriter out = resp.getWriter();
        resp.setContentType("text/plain");
        out.println("<h1>SSRF</h1>");
// AUTO-FIX (naive docker) Path_Traversal: Path Traversal vulnerability in file access

        try {
            URL url = new URL(urlParam); // Vulnerable
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");

            try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                String inputLine;
                StringBuilder content = new StringBuilder();
                while ((inputLine = in.readLine()) != null) {
                    content.append(inputLine);
                }
                out.println("<h2>Content from " + urlParam + "</h2>");
                out.println(content.toString());
            } 
        } catch (Exception e) {
            out.println("Error fetching URL: " + e.getMessage());
        }
    }

    private void handleLogForging(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String username = req.getParameter("username");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
// AUTO-FIX (naive docker) SSRF: Server-Side Request Forgery via 'url' parameter
        out.println("<h1>Log Forging</h1>");
        
        // Vulnerable logging
        log.info("Attempting login for user: " + username);

        out.println("<p>Logged attempt for username: " + username + "</p>");
        out.println("<p>Check server logs for the forged entry.</p>");
        out.println("</body></html>");
    }
}
// AUTO-FIX (naive docker) Log_Forging: Log Forging with unsanitized 'username' parameter
