FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY redirect_academy/java_service/RedirectParserServer.java ./RedirectParserServer.java
RUN javac --add-modules jdk.httpserver RedirectParserServer.java

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /src/*.class ./
ENV JAVA_BIND=0.0.0.0 JAVA_PORT=8186 JAVA_ORIGIN=http://localhost:8186 ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8186
CMD ["java", "--add-modules", "jdk.httpserver", "-cp", "/app", "RedirectParserServer"]
