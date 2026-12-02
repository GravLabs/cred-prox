# The gateway image for the Azure deploy: one host, no modes - every fact comes
# from config and env, like the AzureContainerApps page. Build context is the
# repository root; pack first and run ./generate-certs.sh once (the image bakes
# the public sample CA so the gateway can verify the stand-ins):
#   dotnet pack src/CredProx -c Release -o artifacts/packages
#   dotnet pack src/CredProx.Abstractions -c Release -o artifacts/packages
#   dotnet pack src/CredProx.Identity -c Release -o artifacts/packages
#   dotnet pack src/CredProx.Operations -c Release -o artifacts/packages
#   samples/DataFactory/generate-certs.sh
#   docker build -f samples/DataFactory/Dockerfile -t <registry>/credprox-factory-host .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props ./
COPY build/Version.props build/
COPY samples/nuget.config samples/nuget.config
COPY samples/DataFactory samples/DataFactory
COPY artifacts/packages artifacts/packages
RUN dotnet publish samples/DataFactory -c Release -o /app
FROM mcr.microsoft.com/dotnet/aspnet:10.0
# Trust the sample CA that signs the stand-ins. It goes into the SYSTEM store:
# SSL_CERT_FILE is deliberately not used, because on Linux .NET it REPLACES the
# system bundle and would then break TLS to Entra (the caller-token metadata)
# and to storage. The runtime stage runs as root (no USER directive), so
# update-ca-certificates can write the store.
COPY samples/DataFactory/certs/ca.crt \
  /usr/local/share/ca-certificates/credprox-sample-ca.crt
RUN update-ca-certificates
WORKDIR /app
COPY --from=build /app /app
# The shipped appsettings.json pins "Urls" to http://localhost:5109 for the offline
# run. The plain config key "Urls" set here overrides it (env beats the file);
# ASPNETCORE_URLS alone would not - the appsettings key beats that env var
# (measured on the AzureContainerApps page). The deploy may override again.
ENV Urls=http://+:8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "/app/DataFactory.dll"]
