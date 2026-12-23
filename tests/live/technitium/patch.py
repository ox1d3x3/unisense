"""Makes the Technitium sources build without NuGet: single sign-on and LDAP are left out, two libraries come from out/ (see build.sh)"""
import re,glob
import sys
W=sys.argv[1].rstrip('/')+'/'
p=W+'DnsServer/DnsServerCore/DnsWebService.cs'; s=open(p,encoding='utf-8-sig').read()
if 'left out of this test build' not in s:
    s=re.sub(r'^using Microsoft\.(AspNetCore\.Authentication\.OpenIdConnect|IdentityModel\.Protocols(\.OpenIdConnect)?);\r?\n','',s,flags=re.M)
    i=s.index('            if (ssoEnabled)'); j=s.index('            builder.Environment.ContentRootFileProvider',i)
    s=s[:i]+'            if (ssoEnabled)\n                throw new NotSupportedException("SSO is left out of this test build");\n\n'+s[j:]
    open(p,'w',encoding='utf-8').write(s)
p=W+'DnsServer/DnsServerCore/Auth/LdapAuthProvider.cs'; s=open(p,encoding='utf-8-sig').read()
if 'left out of this test build' not in s:
    k=s.index('public readonly struct AuthInfo'); depth=0
    for e in range(s.index('{',k),len(s)):
        depth+= (s[e]=='{')-(s[e]=='}')
        if depth==0: break
    ctor=re.search(r'public LdapAuthProvider\([^)]*\)',s).group(0)
    open(p,'w',encoding='utf-8').write('''using DnsServerCore.Dns;
using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
namespace DnsServerCore.Auth
{
    enum LdapAuthSslOption : byte { None = 0, StartTLS = 1, LDAPS = 2 }
    // LDAP is left out of this test build
    sealed class LdapAuthProvider
    {
        '''+ctor+''' { }
        public Task<AuthInfo> AuthenticateAsync(string username, string password) => throw new NotSupportedException();
        public Task TestConnectionAsync() => throw new NotSupportedException();
        '''+s[k:e+1]+'''
    }
}
''')
p=W+'DnsServer/DnsServerCore/DnsServerCore.csproj'; s=open(p,encoding='utf-8-sig').read()
s=re.sub(r'\s*<PackageReference Include="(Microsoft.AspNetCore.Authentication.OpenIdConnect|System.DirectoryServices.Protocols)"[^>]*/>','',s)
open(p,'w').write(s)
dll={'BouncyCastle.Cryptography':'bc','QRCoder':'qr'}
for p in glob.glob(W+'DnsServer/*/*.csproj')+glob.glob(W+'DnsServer/Apps/AdvancedBlockingApp/*.csproj')+glob.glob(W+'TechnitiumLibrary/*/*.csproj'):
    s=open(p,encoding='utf-8-sig').read()
    s=re.sub(r'<TargetFramework>net[\d.]+</TargetFramework>','<TargetFramework>net10.0</TargetFramework>',s)
    for n,d in dll.items():
        s=re.sub(r'<PackageReference Include="%s"[^>]*/>'%re.escape(n),'<Reference Include="%s"><HintPath>%sout/%s/%s.dll</HintPath></Reference>'%(n,W,d,n),s)
    open(p,'w').write(s)
