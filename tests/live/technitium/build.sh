#!/bin/bash
# build.sh <work folder>: a real Technitium DNS Server, its Advanced Blocking app and a small
# in-memory query log app, from their public sources, without NuGet (.NET 10 SDK needed:
# apt install dotnet-sdk-10.0). Single sign-on and LDAP are left out. For technitium-live.py.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; mkdir -p "${1:?usage: $0 <work folder>}"; W="$(cd "$1" && pwd)"; cd "$W"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
get() { [ -d "$3" ] || git clone -q --depth 1 ${2:+--branch "$2"} "https://github.com/$1.git" "$3"; }
get TechnitiumSoftware/DnsServer "" DnsServer
get TechnitiumSoftware/TechnitiumLibrary "" TechnitiumLibrary
get bcgit/bc-csharp release-2.7.0 bc-csharp
get codebude/QRCoder v1.8.1 QRCoder
printf '<configuration><packageSources><clear/></packageSources></configuration>\n' > NuGet.config
P='<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><AllowUnsafeBlocks>true</AllowUnsafeBlocks><EnableDefaultItems>false</EnableDefaultItems><LangVersion>latest</LangVersion>'
mkdir -p bc qr
echo "$P<AssemblyName>BouncyCastle.Cryptography</AssemblyName><Version>2.7.0</Version></PropertyGroup><ItemGroup><Compile Include=\"../bc-csharp/crypto/src/**/*.cs\" Exclude=\"../bc-csharp/crypto/src/AssemblyInfo.cs\"/></ItemGroup></Project>" > bc/BouncyCastle.Cryptography.csproj
echo "$P<AssemblyName>QRCoder</AssemblyName><Version>1.8.1</Version><Nullable>enable</Nullable><ImplicitUsings>enable</ImplicitUsings></PropertyGroup><ItemGroup><Using Include=\"System.Collections.BitArray\" Alias=\"BitArray\"/><Using Include=\"System.Globalization\"/><Using Include=\"System.Text\"/><Using Include=\"System.Text.RegularExpressions\"/><Compile Include=\"../QRCoder/QRCoder/**/*.cs\"/></ItemGroup></Project>" > qr/QRCoder.csproj
cp -R "$HERE/MemLogApp" DnsServer/Apps/
python3 "$HERE/patch.py" "$W"
build() { (cd "$1" && dotnet "$2" -c Release -o "$W/out/$3" > "$W/build.log" 2>&1) || { grep ' error ' "$W/build.log" | sort -u | head; exit 1; }; echo "built $3"; }
build bc build bc; build qr build qr
for l in TechnitiumLibrary TechnitiumLibrary.IO TechnitiumLibrary.ByteTree TechnitiumLibrary.Net TechnitiumLibrary.Security.OTP; do
	(cd "TechnitiumLibrary/$l" && dotnet build -c Release > "$W/build.log" 2>&1) || { grep ' error ' "$W/build.log" | sort -u | head; exit 1; }
done
build DnsServer/DnsServerApp publish srv; build DnsServer/Apps/AdvancedBlockingApp publish advblock; build DnsServer/Apps/MemLogApp publish memlog
echo "server: dotnet $W/out/srv/DnsServerApp.dll <config folder>"
