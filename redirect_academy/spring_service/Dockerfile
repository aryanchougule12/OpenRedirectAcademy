FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY redirect_academy/spring_service/pom.xml ./pom.xml
COPY redirect_academy/spring_service/src ./src
RUN mvn --batch-mode --no-transfer-progress -DskipTests package

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /src/target/open-redirect-academy-spring.jar ./app.jar
ENV SPRING_BIND=0.0.0.0 \
    SPRING_PORT=8188 \
    ACADEMY_ORIGIN=http://localhost:8188 \
    ACADEMY_ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8188
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 CMD ["java", "-jar", "/app/app.jar", "--healthcheck"]
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
