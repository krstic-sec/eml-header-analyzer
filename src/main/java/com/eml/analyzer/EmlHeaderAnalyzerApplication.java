package com.eml.analyzer;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.web.server.PortInUseException;
import org.springframework.context.event.EventListener;

import java.awt.Desktop;
import java.awt.GraphicsEnvironment;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

@SpringBootApplication
public class EmlHeaderAnalyzerApplication {

    @Value("${server.port:8080}")
    private int serverPort;

    @Value("${app.desktop.open-browser:true}")
    private boolean openBrowserOnReady;

    public static void main(String[] args) {
        boolean desktopMode = isDesktopModeEnabled(args);
        int targetPort = resolvePort(args);
        String targetUrl = "http://localhost:" + targetPort;

        // Single-instance desktop guard: only open browser and exit if an actual EML.FORENSICS desktop instance responds
        if (desktopMode && isRunningEmlForensicsInstance(targetPort)) {
            openBrowser(targetUrl);
            return;
        }

        try {
            SpringApplication app = new SpringApplication(EmlHeaderAnalyzerApplication.class);
            if (desktopMode) {
                app.setHeadless(false);
            }
            app.run(args);
        } catch (Exception ex) {
            if (desktopMode && isPortInUseFailure(ex) && isRunningEmlForensicsInstance(targetPort)) {
                openBrowser(targetUrl);
                return;
            }
            throw ex;
        }
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (openBrowserOnReady && serverPort > 0 && !GraphicsEnvironment.isHeadless()) {
            openBrowser("http://localhost:" + serverPort);
        }
    }

    public static void openBrowser(String url) {
        try {
            if (Desktop.isDesktopSupported()) {
                Desktop desktop = Desktop.getDesktop();
                if (desktop.isSupported(Desktop.Action.BROWSE)) {
                    desktop.browse(URI.create(url));
                    return;
                }
            }
        } catch (Exception ignored) {
            // Fall through to Windows rundll32 handler
        }

        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            try {
                new ProcessBuilder("rundll32", "url.dll,FileProtocolHandler", url).start();
            } catch (Exception ignored) {
            }
        }
    }

    public static boolean isRunningEmlForensicsInstance(int port) {
        if (port <= 0 || port > 65535) {
            return false;
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 350);
            socket.setSoTimeout(500);
            String req = "GET /api/security/csrf HTTP/1.1\r\n"
                    + "Host: localhost:" + port + "\r\n"
                    + "Connection: close\r\n\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            String statusLine = reader.readLine();
            if (statusLine == null || !statusLine.startsWith("HTTP/1.1 200") && !statusLine.startsWith("HTTP/1.0 200")) {
                return false;
            }
            StringBuilder responseBuf = new StringBuilder(512);
            char[] chunk = new char[256];
            int total = 0;
            int n;
            while ((n = reader.read(chunk)) != -1 && total < 4096) {
                responseBuf.append(chunk, 0, n);
                total += n;
            }
            String text = responseBuf.toString();
            return text.contains("\"csrfToken\"") && text.contains("EML-CSRF-TOKEN");
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isDesktopModeEnabled(String[] args) {
        if ("true".equalsIgnoreCase(System.getProperty("java.awt.headless"))) {
            return false;
        }
        String envProfiles = System.getenv("SPRING_PROFILES_ACTIVE");
        if (containsRemoteProfile(envProfiles) || containsRemoteProfile(System.getProperty("spring.profiles.active"))) {
            return false;
        }
        if ("true".equalsIgnoreCase(System.getProperty("app.remote.enabled"))
                || "false".equalsIgnoreCase(System.getProperty("app.desktop.open-browser"))) {
            return false;
        }
        if (args != null) {
            for (String arg : args) {
                if (arg == null) continue;
                String lower = arg.trim().toLowerCase(Locale.ROOT);
                if (lower.startsWith("--spring.profiles.active=")
                        && containsRemoteProfile(lower.substring("--spring.profiles.active=".length()))) {
                    return false;
                }
                if (lower.equals("--app.remote.enabled=true")
                        || lower.equals("--app.desktop.open-browser=false")
                        || lower.equals("--java.awt.headless=true")) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean containsRemoteProfile(String profiles) {
        if (profiles == null || profiles.isBlank()) {
            return false;
        }
        for (String p : profiles.split(",")) {
            if ("remote".equalsIgnoreCase(p.trim())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPortInUseFailure(Throwable t) {
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof PortInUseException || cur instanceof BindException) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    public static int resolvePort(String[] args) {
        if (args != null) {
            for (String arg : args) {
                if (arg != null && arg.startsWith("--server.port=")) {
                    Integer parsed = parseValidPort(arg.substring("--server.port=".length()));
                    if (parsed != null) return parsed;
                }
            }
        }
        Integer sysPort = parseValidPort(System.getProperty("server.port"));
        if (sysPort != null) {
            return sysPort;
        }
        Integer envPort = parseValidPort(System.getenv("SERVER_PORT"));
        if (envPort != null) {
            return envPort;
        }
        return 8080;
    }

    private static Integer parseValidPort(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            int p = Integer.parseInt(raw.trim());
            return (p >= 1 && p <= 65535) ? p : null;
        } catch (NumberFormatException ignored) {
            return null;
        }
    }
}
