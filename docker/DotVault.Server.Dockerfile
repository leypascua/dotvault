FROM node:22-alpine AS onboarding-ui
WORKDIR /src/src/DotVault.UI.OnBoarding
COPY src/DotVault.UI.OnBoarding/package*.json ./
RUN npm ci
COPY src/DotVault.UI.OnBoarding/ ./
RUN npm run build

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY nuget.config ./
COPY src/DotVault.Cli.Core/DotVault.Cli.Core.csproj src/DotVault.Cli.Core/
COPY src/DotVault.Server/DotVault.Server.csproj src/DotVault.Server/
RUN dotnet restore src/DotVault.Server/DotVault.Server.csproj
COPY src/DotVault.Cli.Core/ src/DotVault.Cli.Core/
COPY src/DotVault.Server/ src/DotVault.Server/
COPY --from=onboarding-ui /src/src/DotVault.Server/wwwroot/onboarding/ src/DotVault.Server/wwwroot/onboarding/
RUN dotnet publish src/DotVault.Server/DotVault.Server.csproj \
    -c Release \
    -o /app/publish \
    --no-restore \
    -p:SkipOnboardingUiBuild=true

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app/publish/ ./
COPY docker/dotvault-entrypoint.sh /app/dotvault-entrypoint.sh
RUN chmod +x /app/dotvault-entrypoint.sh
USER app
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080
ENTRYPOINT ["/app/dotvault-entrypoint.sh"]
