package com.eml.analyzer;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.web.server.PortInUseException;
import org.springframework.context.event.EventListener;

import java.awt.Desktop;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;

@SpringBootApplication
public class EmlHeaderAnalyzerApplication {

    @Value("${server.port:8080}")
    private int serverPort;

    @Value("${app.desktop.open-browser:true}")
    private boolean openBrowserOnReady;

    public static void main(String[] args) {
        int targetPort = resolvePort(args);
        String targetUrl = "http://localhost:" + targetPort;

        // Single-instance desktop guard: if port 8080 is already listening, just open browser and exit cleanly
        if (isPortAlreadyListening(targetPort)) {
            openBrowser(targetUrl);
            return;
        }

        try {
            SpringApplication app = new SpringApplication(EmlHeaderAnalyzerApplication.class);
            app.setHeadless(false);
            app.run(args);
        } catch (Exception ex) {
            if (isPortInUseFailure(ex)) {
                openBrowser(targetUrl);
                return;
            }
            throw ex;
        }
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (openBrowserOnReady && serverPort > 0) {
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

        String os = System.getProperty("os.name", "").toLowerCase();
        if (os.contains("win")) {
            try {
                new ProcessBuilder("rundll32", "url.dll,FileProtocolHandler", url).start();
            } catch (Exception ignored) {
            }
        }
    }

    private static boolean isPortAlreadyListening(int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 350);
            return true;
        } catch (Exception e) {
            return false;
        }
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

    private static int resolvePort(String[] args) {
        if (args != null) {
            for (String arg : args) {
                if (arg != null && arg.startsWith("--server.port=")) {
                    try {
                        return Integer.parseInt(arg.substring("--server.port=".length()).trim());
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
        }
        String sysPort = System.getProperty("server.port");
        if (sysPort != null && !sysPort.isBlank()) {
            try {
                return Integer.parseInt(sysPort.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return 8080;
    }
}
