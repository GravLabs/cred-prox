# The vendor stand-in behind the SaaSConnector example — a plain ASP.NET app, no
# CredProx packages. Build context is the repository root:
#   docker build -f samples/SaaSConnector/VendorStub/Dockerfile .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props Directory.Packages.props ./
COPY build/Version.props build/
COPY samples/SaaSConnector/VendorStub samples/SaaSConnector/VendorStub
RUN dotnet publish samples/SaaSConnector/VendorStub -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app /app
ENTRYPOINT ["dotnet", "/app/VendorStub.dll"]
