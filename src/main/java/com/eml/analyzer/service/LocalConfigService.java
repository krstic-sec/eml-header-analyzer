package com.eml.analyzer.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Persistent local configuration store (${user.home}/EML-Forensics-Data/config.json)
 * managing Threat Intelligence API keys (VT_API_KEY, ABUSEIPDB_API_KEY) dynamically
 * without requiring an application restart, with automatic fallback to environment variables.
 */
@Service
public class LocalConfigService {

    private static final Logger log = LoggerFactory.getLogger(LocalConfigService.class);

    public record StoredConfig(String vtApiKey, String abuseIpDbApiKey) {}

    public record SettingsStatus(
            boolean vtConfigured,
            String vtSource,
            String vtMasked,
            boolean abuseIpDbConfigured,
            String abuseIpDbSource,
            String abuseIpDbMasked,
            String dataDirectory
    ) {}

    private final Path configFile;
    private final String dataDirectory;
    private final String envVtKey;
    private final String envAbuseKey;
    private final ObjectMapper mapper;
    private volatile StoredConfig cachedConfig;

    @Autowired
    public LocalConfigService(
            @Value("${app.config.file:${user.home}/EML-Forensics-Data/config.json}") String configFilePath,
            @Value("${app.data.dir:${user.home}/EML-Forensics-Data}") String dataDirPath,
            @Value("${virustotal.api.key:}") String envVtKey,
            @Value("${abuseipdb.api.key:}") String envAbuseKey,
            ObjectMapper objectMapper
    ) {
        this.configFile = Path.of(configFilePath).toAbsolutePath().normalize();
        this.dataDirectory = Path.of(dataDirPath).toAbsolutePath().normalize().toString();
        this.envVtKey = clean(envVtKey, System.getenv("VT_API_KEY"));
        this.envAbuseKey = clean(envAbuseKey, System.getenv("ABUSEIPDB_API_KEY"));
        this.mapper = objectMapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        try {
            if (this.configFile.getParent() != null) {
                Files.createDirectories(this.configFile.getParent());
                applyOwnerOnlyPermissions(this.configFile.getParent(), true);
            }
            if (Files.exists(this.configFile)) {
                applyOwnerOnlyPermissions(this.configFile, false);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize config directory: " + this.configFile.getParent(), e);
        }
        this.cachedConfig = readFromDisk();
    }

    public String getVtApiKey() {
        StoredConfig cfg = getStored();
        if (cfg.vtApiKey() != null && !cfg.vtApiKey().isBlank()) {
            return cfg.vtApiKey().trim();
        }
        return envVtKey;
    }

    public String getAbuseIpDbApiKey() {
        StoredConfig cfg = getStored();
        if (cfg.abuseIpDbApiKey() != null && !cfg.abuseIpDbApiKey().isBlank()) {
            return cfg.abuseIpDbApiKey().trim();
        }
        return envAbuseKey;
    }

    public synchronized SettingsStatus updateSettings(
            String newVtKey,
            String newAbuseKey,
            boolean clearVt,
            boolean clearAbuse
    ) {
        StoredConfig current = readFromDisk();
        String vt = current.vtApiKey();
        String abuse = current.abuseIpDbApiKey();

        if (clearVt) {
            vt = "";
        } else if (newVtKey != null && !newVtKey.isBlank()) {
            vt = newVtKey.trim();
        }

        if (clearAbuse) {
            abuse = "";
        } else if (newAbuseKey != null && !newAbuseKey.isBlank()) {
            abuse = newAbuseKey.trim();
        }

        StoredConfig updated = new StoredConfig(vt != null ? vt : "", abuse != null ? abuse : "");
        writeToDisk(updated);
        this.cachedConfig = updated;
        return getStatus();
    }

    public SettingsStatus getStatus() {
        StoredConfig cfg = readFromDisk();
        this.cachedConfig = cfg;

        boolean hasLocalVt = cfg.vtApiKey() != null && !cfg.vtApiKey().isBlank();
        boolean hasEnvVt = !envVtKey.isBlank();
        String effVt = hasLocalVt ? cfg.vtApiKey().trim() : (hasEnvVt ? envVtKey : "");
        String vtSrc = hasLocalVt ? "LOCAL_CONFIG" : (hasEnvVt ? "ENV" : "NOT_SET");

        boolean hasLocalAbuse = cfg.abuseIpDbApiKey() != null && !cfg.abuseIpDbApiKey().isBlank();
        boolean hasEnvAbuse = !envAbuseKey.isBlank();
        String effAbuse = hasLocalAbuse ? cfg.abuseIpDbApiKey().trim() : (hasEnvAbuse ? envAbuseKey : "");
        String abuseSrc = hasLocalAbuse ? "LOCAL_CONFIG" : (hasEnvAbuse ? "ENV" : "NOT_SET");

        return new SettingsStatus(
                !effVt.isBlank(),
                vtSrc,
                maskKey(effVt),
                !effAbuse.isBlank(),
                abuseSrc,
                maskKey(effAbuse),
                redactHomePath(dataDirectory)
        );
    }

    private StoredConfig getStored() {
        if (Files.exists(configFile)) {
            StoredConfig disk = readFromDisk();
            this.cachedConfig = disk;
            return disk;
        }
        return cachedConfig != null ? cachedConfig : new StoredConfig("", "");
    }

    private StoredConfig readFromDisk() {
        if (!Files.exists(configFile)) {
            return new StoredConfig("", "");
        }
        try {
            StoredConfig c = mapper.readValue(configFile.toFile(), StoredConfig.class);
            return new StoredConfig(
                    c.vtApiKey() != null ? c.vtApiKey().trim() : "",
                    c.abuseIpDbApiKey() != null ? c.abuseIpDbApiKey().trim() : ""
            );
        } catch (IOException e) {
            log.warn("Failed to read config.json, falling back to empty stored keys: {}", e.toString());
            return new StoredConfig("", "");
        }
    }

    private void writeToDisk(StoredConfig cfg) {
        Path tmp = configFile.resolveSibling(configFile.getFileName().toString() + ".tmp");
        try {
            if (configFile.getParent() != null) {
                Files.createDirectories(configFile.getParent());
                applyOwnerOnlyPermissions(configFile.getParent(), true);
            }
            Files.deleteIfExists(tmp);
            Files.createFile(tmp);
            applyOwnerOnlyPermissions(tmp, false);
            mapper.writeValue(tmp.toFile(), cfg);
            try {
                Files.move(tmp, configFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicEx) {
                Files.move(tmp, configFile, StandardCopyOption.REPLACE_EXISTING);
            }
            applyOwnerOnlyPermissions(configFile, false);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to write config.json", ex);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException cleanupEx) {
                log.debug("Failed to clean temporary config file {}: {}", tmp.getFileName(), cleanupEx.toString());
            }
        }
    }

    static void applyOwnerOnlyPermissions(Path path, boolean directory) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try {
            PosixFileAttributeView posixView = Files.getFileAttributeView(path, PosixFileAttributeView.class);
            if (posixView != null) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
                return;
            }
        } catch (UnsupportedOperationException | IOException | SecurityException ex) {
            log.debug("POSIX permission restriction skipped for {}: {}", path.getFileName(), ex.toString());
        }
        try {
            File f = path.toFile();
            f.setReadable(false, false);
            f.setReadable(true, true);
            f.setWritable(false, false);
            f.setWritable(true, true);
            if (directory) {
                f.setExecutable(false, false);
                f.setExecutable(true, true);
            }
        } catch (SecurityException ex) {
            log.debug("Owner-only file attribute restriction skipped for {}: {}", path.getFileName(), ex.toString());
        }
    }

    private static String redactHomePath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) return "~/EML-Forensics-Data";
        Path targetNorm = Path.of(rawPath).toAbsolutePath().normalize();
        String userHome = System.getProperty("user.home");
        if (userHome != null && !userHome.isBlank()) {
            Path homeNorm = Path.of(userHome).toAbsolutePath().normalize();
            if (targetNorm.startsWith(homeNorm)) {
                Path rel = homeNorm.relativize(targetNorm);
                String relStr = rel.toString().replace('\\', '/');
                return relStr.isEmpty() ? "~" : ("~/" + relStr);
            }
        }
        Path leaf = targetNorm.getFileName();
        return leaf != null ? ("[DATA_DIR]/" + leaf) : "[DATA_DIR]";
    }

    private static String clean(String propVal, String envFallback) {
        if (propVal != null && !propVal.isBlank()) return propVal.trim();
        if (envFallback != null && !envFallback.isBlank()) return envFallback.trim();
        return "";
    }

    private static String maskKey(String key) {
        if (key == null || key.isBlank()) return "";
        String t = key.trim();
        if (t.length() <= 6) return "••••••";
        return "••••••••" + t.substring(t.length() - 4);
    }
}
