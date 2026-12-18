# Stage 1: Build with Maven & JDK 21
FROM maven:3.9.9-eclipse-temurin-21-alpine AS builder
WORKDIR /app
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B clean package -DskipTests

# Stage 2: Minimal JRE 21 Runtime
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app

# Create non-root SOC service user and persistent data volume directory
RUN addgroup -S soc && adduser -S soc -G soc && mkdir -p /app/data && chown -R soc:soc /app

COPY --from=builder /app/target/eml-header-analyzer-*.jar app.jar

USER soc
EXPOSE 8080

# Isolated remote profile: requires EML_REMOTE_API_TOKEN (>=24 chars) at runtime
ENV SPRING_PROFILES_ACTIVE="remote"
ENV EML_REMOTE_API_TOKEN=""
ENV JAVA_OPTS="-XX:+UseContainerSupport -XX:MaxRAMPercentage=75.0 -Dapp.data.dir=/app/data"
ENV VT_API_KEY=""
ENV ABUSEIPDB_API_KEY=""

ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -jar /app/app.jar"]
