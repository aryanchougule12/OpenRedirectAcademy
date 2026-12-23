FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e AS build
WORKDIR /src
COPY redirect_academy/aspnet_service/Academy.AspNet.csproj ./
RUN dotnet restore Academy.AspNet.csproj
COPY redirect_academy/aspnet_service/ ./
RUN dotnet publish Academy.AspNet.csproj --configuration Release --no-restore --output /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:48d998547a4ababd526e52f9d11420393ca8671648025978813ec7f46feae8b4
WORKDIR /app
COPY --from=build /app/publish ./
ENV ASPNETCORE_URLS=http://0.0.0.0:8187 \
    ASPNET_PORT=8187 \
    ASPNET_ORIGIN=http://localhost:8187 \
    ATTACKER_ORIGIN=http://localhost:8183 \
    ASPNETCORE_ENVIRONMENT=Production
EXPOSE 8187
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 CMD ["dotnet", "/app/Academy.AspNet.dll", "--healthcheck"]
ENTRYPOINT ["dotnet", "Academy.AspNet.dll"]
