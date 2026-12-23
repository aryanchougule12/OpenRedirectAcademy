FROM eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS build
WORKDIR /src
COPY redirect_academy/java_service/RedirectParserServer.java ./RedirectParserServer.java
RUN javac --add-modules jdk.httpserver RedirectParserServer.java

FROM eclipse-temurin:21-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
WORKDIR /app
COPY --from=build /src/*.class ./
ENV JAVA_BIND=0.0.0.0 JAVA_PORT=8186 JAVA_ORIGIN=http://localhost:8186 ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8186
CMD ["java", "--add-modules", "jdk.httpserver", "-cp", "/app", "RedirectParserServer"]
