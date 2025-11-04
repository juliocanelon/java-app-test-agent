package com.example.vulnerableapp;

import java.io.File;
import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SafeFileHandler extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String filename = req.getParameter("filename");
        
        if (filename == null || filename.isEmpty()) {
            resp.getWriter().println("Error: El nombre de archivo no puede estar vacío.");
            return;
        }

        // --- INICIO DE LA LÓGICA DE SANEAMIENTO (FALSO POSITIVO) ---

        // 1. Normalización: Resuelve secuencias como "/./" o "/../"
        File f = new File(filename);
        String canonicalPath = f.getCanonicalPath();

        // 2. Validación de Directorio Base
        String basePath = new File("C:\\safe_files\\").getCanonicalPath();
        if (!canonicalPath.startsWith(basePath)) {
            log("ALERTA DE SEGURIDAD: Intento de Path Traversal bloqueado. Input: " + filename);
            resp.sendError(HttpServletResponse.SC_BAD_REQUEST, "Nombre de archivo inválido.");
            return;
        }

        // --- FIN DE LA LÓGICA DE SANEAMIENTO ---
// AUTO-FIX (naive docker) Path_Traversal: Path Traversal due to user-controlled filename

        // Una herramienta SAST podría marcar esta línea como vulnerable, ignorando las validaciones anteriores.
        File safeFile = new File(canonicalPath); 
        
        if (safeFile.exists()) {
            resp.getWriter().println("Acceso exitoso al archivo: " + safeFile.getName());
        } else {
            resp.getWriter().println("El archivo no existe: " + safeFile.getName());
        }
    }
}
