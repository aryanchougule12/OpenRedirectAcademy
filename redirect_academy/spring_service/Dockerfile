FROM maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build
WORKDIR /src
COPY redirect_academy/spring_service/pom.xml ./pom.xml
COPY redirect_academy/spring_service/src ./src
RUN mvn --batch-mode --no-transfer-progress -DskipTests package

FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
WORKDIR /app
COPY --from=build /src/target/open-redirect-academy-spring.jar ./app.jar
ENV SPRING_BIND=0.0.0.0 \
    SPRING_PORT=8188 \
    ACADEMY_ORIGIN=http://localhost:8188 \
    ACADEMY_ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8188
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 CMD ["java", "-jar", "/app/app.jar", "--healthcheck"]
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
