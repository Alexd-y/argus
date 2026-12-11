"""Deterministic remediation knowledge base for the Ragnarøk finding view (F2.1).

One place that answers, for a given weakness, "what to fix, step by step, how to
validate it, and where to read more". Keyed by a ragnarok category slug plus title
keywords, with an optional *exact* CWE-number match as a secondary signal.

Why this exists (TIER-ALL-01 / REAL-RR-01 / REAL-ASG-07 / FA-01): production
``Finding`` objects do not carry remediation text, and the legacy rule tables
(:data:`asgard_paid._REMEDIATION_RULES`, :data:`midgard_free._SAFE_FIX_RULES`)
matched on ``cwe_hit OR keyword_hit`` with a *substring* CWE test, so a DMARC
finding tagged CWE-16 hit the security-header recipe and was told to deploy CSP.

Matching rules here, in order (never regress the DMARC bug):
  1. a title-keyword hit selects the first entry whose keyword matches;
  2. only if no keyword matched, an *exact* CWE number (CWE-(\\d+) equality) may
     select an entry — but a generic CWE (16, 200, 693) never selects a specific
     recipe on its own; it must be paired with a keyword.

Every entry is self-contained and safe to show a customer: no attacker payloads,
no reproduction commands. The lookup is pure and deterministic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_CWE_NUM_RE = re.compile(r"cwe-?(\d+)", re.I)
# CWE numbers that are too generic to select a specific recipe without a keyword.
_GENERIC_CWES = frozenset({"16", "200", "693", "284", "1021"})


@dataclass(frozen=True)
class RemediationEntry:
    """A customer-safe remediation recipe for one weakness class."""

    category: str
    solution: str
    steps: tuple[str, ...]
    validation: str
    references: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, object]:
        return {
            "solution": self.solution,
            "steps": list(self.steps),
            "validation": self.validation,
            "references": [{"title": t, "url": u} for t, u in self.references],
        }


# --------------------------------------------------------------------------- #
# Reusable reference links (title, url) — real, stable, vendor/standard docs.
# --------------------------------------------------------------------------- #
_REF_OWASP_HEADERS = (
    "OWASP Secure Headers Project",
    "https://owasp.org/www-project-secure-headers/",
)
_REF_MDN_HSTS = (
    "MDN — Strict-Transport-Security",
    "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security",
)
_REF_MDN_CSP = (
    "MDN — Content-Security-Policy",
    "https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy",
)
_REF_MDN_COOKIES = (
    "MDN — Set-Cookie",
    "https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie",
)
_REF_RFC_SPF = ("RFC 7208 — Sender Policy Framework", "https://www.rfc-editor.org/rfc/rfc7208")
_REF_RFC_DMARC = ("RFC 7489 — DMARC", "https://www.rfc-editor.org/rfc/rfc7489")
_REF_RFC_DKIM = ("RFC 6376 — DKIM", "https://www.rfc-editor.org/rfc/rfc6376")
_REF_RFC_STARTTLS = ("RFC 3207 — SMTP over TLS", "https://www.rfc-editor.org/rfc/rfc3207")
_REF_RFC_DNSSEC = ("RFC 4033 — DNS Security Introduction", "https://www.rfc-editor.org/rfc/rfc4033")
_REF_TLS_BCP = (
    "RFC 9325 — TLS Recommendations (BCP 195)",
    "https://www.rfc-editor.org/rfc/rfc9325",
)
_REF_OWASP_TLS = (
    "OWASP Transport Layer Security Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
)
_REF_CIS = ("CIS Benchmarks", "https://www.cisecurity.org/cis-benchmarks")
_REF_OWASP_ACCESS = (
    "OWASP Access Control Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html",
)
_REF_OWASP_AUTHZ = (
    "OWASP Authorization Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
)


def _net_service(
    name: str, port: str, how: str, references: tuple[tuple[str, str], ...]
) -> RemediationEntry:
    """A network-exposure recipe for a management/data service reachable from the internet."""
    return RemediationEntry(
        category="network-exposure",
        solution=(
            f"The {name} service is reachable from the public internet. Management and "
            f"data-plane services like this should never be internet-facing: restrict it to "
            f"a private network or VPN and expose only what the business genuinely requires."
        ),
        steps=(
            f"Confirm the business need for {name} on this host; if none, stop the service or close port {port} at the perimeter firewall / security group.",
            f"Where remote access is required, bind {name} to an internal interface and reach it over a VPN or bastion, never directly from the internet.",
            how,
            "Enable authentication and transport encryption for the service and keep it patched to a supported version.",
        ),
        validation=(
            f"From an external network, confirm port {port} no longer accepts a connection "
            f"(e.g. a TCP connect attempt times out or is refused)."
        ),
        references=references,
    )


# --------------------------------------------------------------------------- #
# The rule table: (keywords, exact_cwes, entry). First keyword match wins; order
# specific before generic. exact_cwes is a tuple of bare CWE numbers as strings.
# --------------------------------------------------------------------------- #
_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...], RemediationEntry], ...] = (
    # ----- Network exposure: management / data services ---------------------
    (
        ("remote desktop", "rdp"),
        (),
        _net_service(
            "Remote Desktop (RDP)",
            "3389",
            "If RDP must stay reachable, require an RD Gateway with MFA and network-level authentication (NLA).",
            (_REF_CIS,),
        ),
    ),
    (
        ("vnc",),
        (),
        _net_service(
            "VNC remote administration",
            "5900",
            "Replace VNC with an SSH-tunnelled or VPN-gated session; never expose the raw VNC port.",
            (_REF_CIS,),
        ),
    ),
    (
        ("mysql",),
        (),
        _net_service(
            "MySQL database",
            "3306",
            "Bind MySQL to localhost or a private subnet and require TLS plus strong credentials for every account.",
            (_REF_CIS,),
        ),
    ),
    (
        ("postgresql", "postgres"),
        (),
        _net_service(
            "PostgreSQL database",
            "5432",
            "Restrict pg_hba.conf to trusted hosts, bind to a private interface and require TLS client connections.",
            (_REF_CIS,),
        ),
    ),
    (
        ("redis",),
        (),
        _net_service(
            "Redis",
            "6379",
            "Enable requirepass/ACLs, bind to localhost and put Redis behind the application network only.",
            (_REF_CIS,),
        ),
    ),
    (
        ("elasticsearch",),
        (),
        _net_service(
            "Elasticsearch",
            "9200",
            "Enable the security features (authentication + TLS) and bind the HTTP transport to a private interface.",
            (_REF_CIS,),
        ),
    ),
    (
        ("mongodb", "mongo"),
        (),
        _net_service(
            "MongoDB",
            "27017",
            "Enable authorization, bind to a private interface and require TLS for every client.",
            (_REF_CIS,),
        ),
    ),
    (
        ("docker api", "docker"),
        (),
        _net_service(
            "Docker Engine API",
            "2375",
            "Never expose the Docker socket/API to the internet — it is root on the host; use a VPN plus mutual-TLS if remote access is unavoidable.",
            (_REF_CIS,),
        ),
    ),
    (
        ("kubernetes api server", "kubernetes api", "k8s api"),
        (),
        _net_service(
            "Kubernetes API server",
            "6443",
            "Place the API server behind a private endpoint or an authenticating proxy and allow only known administrative source ranges.",
            (_REF_CIS,),
        ),
    ),
    (
        ("ftp",),
        (),
        _net_service(
            "FTP",
            "21",
            "Retire plaintext FTP in favour of SFTP/FTPS over a restricted network; disable anonymous access.",
            (_REF_CIS,),
        ),
    ),
    (
        ("telnet",),
        (),
        _net_service(
            "Telnet",
            "23",
            "Disable Telnet entirely and use SSH; Telnet sends credentials in cleartext.",
            (_REF_CIS,),
        ),
    ),
    (
        ("smb",),
        (),
        _net_service(
            "SMB file sharing",
            "445",
            "Never expose SMB to the internet; require it only on the internal LAN/VPN and disable SMBv1.",
            (_REF_CIS,),
        ),
    ),
    (
        ("ssh",),
        (),
        _net_service(
            "SSH administrative",
            "22",
            "Restrict SSH to a bastion or known admin source ranges, require key-based auth and disable password login.",
            (_REF_CIS,),
        ),
    ),
    # ----- TLS / transport ---------------------------------------------------
    (
        # NB: no bare "deprecated tls" keyword — "SMTP Service Supports Deprecated
        # TLS" is an email-security finding and must fall through to the SMTP rule.
        (
            "tls 1.0",
            "tls 1.1",
            "legacy tls",
            "weak tls cipher",
            "weak cipher",
            "cipher suite",
            "ssl 3",
            "sslv3",
            "protocol supported",
        ),
        (),
        RemediationEntry(
            category="transport-security",
            solution=(
                "The endpoint negotiates a deprecated TLS protocol version or a weak cipher "
                "suite. Serve only modern, forward-secret transport so that recorded traffic "
                "cannot be downgraded or decrypted."
            ),
            steps=(
                "Disable SSLv3, TLS 1.0 and TLS 1.1 at the server / load balancer; offer only TLS 1.2 and TLS 1.3.",
                "Restrict the cipher list to ECDHE key exchange with AEAD ciphers (AES-GCM or ChaCha20-Poly1305); remove RC4, 3DES, CBC-only and export suites.",
                "Prefer server cipher order and enable OCSP stapling.",
            ),
            validation="Re-scan the endpoint (e.g. an SSL Labs / testssl.sh run) and confirm only TLS 1.2+ and strong ciphers are offered.",
            references=(_REF_TLS_BCP, _REF_OWASP_TLS),
        ),
    ),
    (
        ("certificate has expired", "certificate expired", "expires soon", "certificate expir"),
        (),
        RemediationEntry(
            category="transport-security",
            solution=(
                "The TLS certificate is expired or close to expiry. An expired certificate "
                "breaks trust for every client and causes hard browser errors."
            ),
            steps=(
                "Reissue and install a current certificate from a trusted CA for every hostname the service answers on.",
                "Automate renewal (e.g. ACME / certbot) so certificates are replaced well before expiry.",
                "Add monitoring that alerts at least 30 days before any certificate expires.",
            ),
            validation="Confirm the served certificate's notAfter date is in the future and the chain validates from an external client.",
            references=(_REF_OWASP_TLS,),
        ),
    ),
    (
        (
            "hostname mismatch",
            "certificate chain",
            "incomplete tls certificate",
            "certificate public key",
            "weak tls certificate",
            "weak key",
            "weak public key",
        ),
        (),
        RemediationEntry(
            category="transport-security",
            solution=(
                "The TLS certificate is misconfigured — a name mismatch, an incomplete chain, "
                "or a key below current strength — so clients cannot establish trust reliably."
            ),
            steps=(
                "Issue the certificate for the exact hostnames served (SAN entries) from a trusted CA.",
                "Install the full intermediate chain so clients do not have to fetch issuers themselves.",
                "Use a 2048-bit+ RSA or 256-bit+ ECDSA key; reissue any certificate below that.",
            ),
            validation="From an external client confirm the certificate matches the hostname and the chain validates to a trusted root with no warnings.",
            references=(_REF_OWASP_TLS,),
        ),
    ),
    # ----- Web security: HTTP->HTTPS, headers, cookies ----------------------
    (
        ("redirect to https", "does not redirect"),
        (),
        RemediationEntry(
            category="web-security",
            solution="The HTTP service does not redirect to HTTPS, so clients can be served or submit data over cleartext.",
            steps=(
                "Return a 301/308 redirect from every HTTP URL to its HTTPS equivalent.",
                "Once every endpoint is HTTPS-only, add Strict-Transport-Security to lock clients to HTTPS.",
            ),
            validation="Request the site over http:// and confirm it 301/308-redirects to the https:// URL.",
            references=(_REF_MDN_HSTS, _REF_OWASP_HEADERS),
        ),
    ),
    (
        ("hsts", "strict-transport"),
        (),
        RemediationEntry(
            category="web-security",
            solution="The HTTPS endpoint does not send Strict-Transport-Security, so a client's first request can be downgraded to HTTP.",
            steps=(
                "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to every HTTPS response.",
                "Add `preload` only once every subdomain is HTTPS-ready and you intend to join the preload list.",
            ),
            validation="Confirm the HTTPS response carries the Strict-Transport-Security header with a max-age of at least one year.",
            references=(_REF_MDN_HSTS, _REF_OWASP_HEADERS),
        ),
    ),
    (
        ("cookie missing secure", "secure attribute"),
        (),
        RemediationEntry(
            category="web-security",
            solution="A session cookie is set without the Secure attribute, so it can be transmitted over plaintext HTTP.",
            steps=(
                "Set the Secure attribute on every session/authentication cookie so it is only ever sent over HTTPS.",
                "Also set HttpOnly and an appropriate SameSite value on the same cookies.",
            ),
            validation="Inspect the Set-Cookie header and confirm the session cookie carries Secure (and HttpOnly / SameSite).",
            references=(_REF_MDN_COOKIES, _REF_OWASP_HEADERS),
        ),
    ),
    (
        ("httponly",),
        (),
        RemediationEntry(
            category="web-security",
            solution="A session cookie is set without HttpOnly, so client-side script can read it and a cross-site scripting flaw could steal the session.",
            steps=(
                "Set the HttpOnly attribute on every session/authentication cookie.",
                "Also set Secure and an appropriate SameSite value on the same cookies.",
            ),
            validation="Inspect the Set-Cookie header and confirm the session cookie carries HttpOnly.",
            references=(_REF_MDN_COOKIES, _REF_OWASP_HEADERS),
        ),
    ),
    (
        ("content security policy", "content-security-policy", "csp"),
        (),
        RemediationEntry(
            category="web-security",
            solution="No Content-Security-Policy is present, so the browser has no last line of defence against injected script.",
            steps=(
                "Deploy a Content-Security-Policy that pins the allowed script/style/connect origins.",
                "Start in `Content-Security-Policy-Report-Only`, review the reports, then enforce.",
                "Avoid `unsafe-inline`/`unsafe-eval`; use nonces or hashes for any inline script.",
            ),
            validation="Confirm the response carries an enforcing Content-Security-Policy header with no wildcard script source.",
            references=(_REF_MDN_CSP, _REF_OWASP_HEADERS),
        ),
    ),
    (
        ("version information disclosed", "version disclosed", "server version", "banner"),
        (),
        RemediationEntry(
            category="web-security",
            solution="The server discloses its product and version, which helps an attacker target known vulnerabilities for that exact build.",
            steps=(
                "Suppress or genericise Server / X-Powered-By style headers at the web server or reverse proxy.",
                "Remove version strings from default error pages and status endpoints.",
            ),
            validation="Confirm the response headers and error pages no longer reveal a specific product version.",
            references=(_REF_OWASP_HEADERS,),
        ),
    ),
    (
        ("directory listing",),
        (),
        RemediationEntry(
            category="web-security",
            solution="Directory listing is enabled, so anyone can enumerate files that were not meant to be browsed.",
            steps=(
                "Disable automatic directory indexing at the web server (e.g. `Options -Indexes` / `autoindex off`).",
                "Serve an explicit index document or a 403/404 for directory URLs.",
            ),
            validation="Request a directory URL and confirm a file listing is no longer returned.",
            references=(_REF_OWASP_HEADERS,),
        ),
    ),
    (
        ("environment configuration file", ".env", "environment file"),
        (),
        RemediationEntry(
            category="web-security",
            solution="An environment/configuration file is publicly reachable; these commonly contain credentials, API keys and secrets.",
            steps=(
                "Remove the file from the web root and block access to dotfiles / config files at the server.",
                "Rotate every credential that the exposed file contained — assume it is compromised.",
                "Move secrets to a secret manager or environment variables outside the document root.",
            ),
            validation="Request the file path and confirm it returns 403/404, and confirm the leaked secrets have been rotated.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    (
        ("git repository metadata", ".git", "git repository"),
        (),
        RemediationEntry(
            category="web-security",
            solution="A .git repository directory is publicly reachable, allowing an attacker to reconstruct source code, history and any secrets committed to it.",
            steps=(
                "Block access to .git (and other VCS metadata) at the web server, or remove it from the deployed artifact.",
                "Deploy build output only — never the working tree — so VCS metadata is never shipped.",
                "Rotate any secret found in the repository history.",
            ),
            validation="Request /.git/HEAD and confirm it returns 403/404.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    (
        ("backup archive", "backup file", "sensitive source map", "source map"),
        (),
        RemediationEntry(
            category="web-security",
            solution="A backup archive or source-map file is publicly reachable, disclosing source code, internal structure or data.",
            steps=(
                "Remove the artifact from the web root and block the extension at the server.",
                "Do not generate production source maps, or restrict them to authenticated internal use.",
                "Rotate any secret the artifact disclosed.",
            ),
            validation="Request the artifact path and confirm it returns 403/404.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    (
        (
            "debug or diagnostic",
            "debug endpoint",
            "diagnostic endpoint",
            "server status endpoint",
            "server-status",
            "status endpoint",
        ),
        (),
        RemediationEntry(
            category="web-security",
            solution="A debug, diagnostic or server-status endpoint is publicly reachable and can leak internal state, configuration or request data.",
            steps=(
                "Disable the debug/diagnostic/status endpoint in production, or require authentication and restrict it to internal networks.",
                "Confirm framework debug mode is off in production.",
            ),
            validation="Request the endpoint from an external client and confirm it is not reachable without authentication.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    (
        ("default web server page", "default page"),
        (),
        RemediationEntry(
            category="web-security",
            solution="A default web-server welcome page is served, indicating an unconfigured host and disclosing the server software.",
            steps=(
                "Replace or remove the default page and deploy the intended application or an explicit holding page.",
                "Genericise the server banner so the product/version is not disclosed.",
            ),
            validation="Confirm the root URL no longer serves the vendor default page.",
            references=(_REF_OWASP_HEADERS,),
        ),
    ),
    (
        ("api documentation", "swagger", "openapi"),
        (),
        RemediationEntry(
            category="web-security",
            solution="API documentation is publicly reachable, mapping the API surface and parameters for an attacker.",
            steps=(
                "Restrict API documentation (Swagger/OpenAPI UI) to authenticated internal users, or remove it from production.",
                "Ensure the documented endpoints themselves enforce authentication and authorization.",
            ),
            validation="Request the documentation URL and confirm it requires authentication or returns 404 in production.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    (
        ("graphql introspection", "introspection"),
        (),
        RemediationEntry(
            category="web-security",
            solution="GraphQL introspection is enabled on a public endpoint, exposing the full schema, types and operations.",
            steps=(
                "Disable introspection on the production GraphQL endpoint.",
                "Enforce authentication, query depth/complexity limits and field-level authorization.",
            ),
            validation="Send an introspection query and confirm it is rejected in production.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    (
        (
            "administrative web interface",
            "admin interface",
            "admin portal",
            "administrative interface",
        ),
        ("798",),
        RemediationEntry(
            category="web-security",
            solution=(
                "An administrative interface is reachable from the internet (and, where flagged, accepts "
                "default or vendor credentials), giving an attacker a direct path to full control."
            ),
            steps=(
                "Restrict the admin interface to a VPN or known administrative source ranges.",
                "Remove or change every default/vendor credential and enforce strong, unique passwords with MFA.",
                "Enable account lockout / rate limiting on the admin login.",
            ),
            validation="Confirm the admin interface is not reachable from an external network and that no default credentials are accepted.",
            references=(_REF_OWASP_AUTHZ, _REF_OWASP_ACCESS),
        ),
    ),
    (
        ("jenkins", "script console", "ci/cd"),
        (),
        RemediationEntry(
            category="web-security",
            solution=(
                "An unauthenticated Jenkins script console is exposed; the Groovy console runs arbitrary "
                "code on the controller, so this is equivalent to remote code execution."
            ),
            steps=(
                "Enable Jenkins security (authentication + matrix/role authorization) immediately and disable anonymous access.",
                "Restrict the controller to an internal network or VPN; never expose it to the internet.",
                "Rotate any credential stored in Jenkins and audit recent builds/jobs for abuse.",
            ),
            validation="Confirm the script console requires authentication and the controller is unreachable from the internet.",
            references=(_REF_OWASP_AUTHZ,),
        ),
    ),
    (
        ("object storage bucket", "storage bucket", "bucket lists", "public bucket"),
        (),
        RemediationEntry(
            category="web-security",
            solution="A public object-storage bucket lists and serves objects anonymously, disclosing potentially sensitive files.",
            steps=(
                "Remove anonymous/public read access and block public access at the bucket and account level.",
                "Grant access through scoped, signed URLs or authenticated identities only.",
                "Review the object inventory for sensitive data and rotate any exposed secrets.",
            ),
            validation="From an unauthenticated client confirm the bucket no longer lists or serves objects.",
            references=(_REF_OWASP_AUTHZ, _REF_OWASP_ACCESS),
        ),
    ),
    (
        ("database dump", "db dump", "sql dump"),
        (),
        RemediationEntry(
            category="web-security",
            solution="An unauthenticated endpoint serves a database dump, exposing the full dataset to anyone.",
            steps=(
                "Remove the dump endpoint/file from the public surface immediately.",
                "Require authentication and authorization for any data-export function and log its use.",
                "Treat the dumped data as breached: notify as required and rotate affected credentials.",
            ),
            validation="Confirm the dump endpoint returns 403/404 to an unauthenticated client.",
            references=(_REF_OWASP_ACCESS,),
        ),
    ),
    # ----- DNS / domain ------------------------------------------------------
    (
        ("zone transfer", "axfr"),
        (),
        RemediationEntry(
            category="dns-domain-security",
            solution="The authoritative server allows DNS zone transfers (AXFR) to arbitrary clients, disclosing every record in the zone.",
            steps=(
                "Restrict AXFR to the specific secondary name servers by IP (allow-transfer / TSIG).",
                "Disable zone transfer entirely on servers that have no secondaries.",
            ),
            validation="Attempt an AXFR from an unlisted host and confirm it is refused.",
            references=(_REF_RFC_DNSSEC,),
        ),
    ),
    (
        ("dangling cname", "subdomain takeover"),
        (),
        RemediationEntry(
            category="dns-domain-security",
            solution="A CNAME points at a deprovisioned external resource, so an attacker who claims that resource can take over the subdomain.",
            steps=(
                "Remove the dangling CNAME, or re-claim the target resource at the provider.",
                "Add a process that deletes DNS records when the backing resource is decommissioned.",
            ),
            validation="Confirm the subdomain no longer resolves to an unclaimed third-party resource.",
            references=(_REF_RFC_DNSSEC,),
        ),
    ),
    (
        ("dnssec",),
        (),
        RemediationEntry(
            category="dns-domain-security",
            solution="DNSSEC is not enabled, so resolvers cannot detect forged DNS answers for the domain.",
            steps=(
                "Enable DNSSEC signing at the authoritative DNS provider.",
                "Publish the resulting DS record at the registrar to complete the chain of trust.",
                "Verify the chain validates before relying on it.",
            ),
            validation="Confirm the domain returns a valid DNSSEC chain (e.g. `dig +dnssec <domain> DNSKEY` and a validating resolver).",
            references=(_REF_RFC_DNSSEC,),
        ),
    ),
    (
        ("wildcard dns",),
        (),
        RemediationEntry(
            category="dns-domain-security",
            solution="A wildcard DNS record resolves arbitrary subdomains, which can mask dangling records and aid phishing.",
            steps=(
                "Remove the wildcard record if it is not required; publish explicit records for the hosts you operate.",
                "Where a wildcard is required, ensure the backing service rejects unknown host headers.",
            ),
            validation="Resolve a random subdomain and confirm it no longer returns the wildcard answer (or is handled safely).",
            references=(_REF_RFC_DNSSEC,),
        ),
    ),
    # ----- Email security ----------------------------------------------------
    (
        ("spf",),
        (),
        RemediationEntry(
            category="email-security",
            solution="The domain's SPF record is missing or overly permissive, so other hosts can spoof mail from the domain.",
            steps=(
                "Publish a single SPF record authorising exactly the hosts that send mail for the domain.",
                "Terminate it with `~all` (soft-fail), tightening to `-all` once the sender list is confirmed.",
                "Avoid broad `+all` / open `include:` mechanisms.",
            ),
            validation="Query the domain's TXT record and confirm one SPF record ending in ~all or -all with only authorised senders.",
            references=(_REF_RFC_SPF,),
        ),
    ),
    (
        ("dmarc",),
        (),
        RemediationEntry(
            category="email-security",
            solution="The domain's DMARC policy is missing or monitoring-only, so receivers do not reject spoofed mail.",
            steps=(
                "Publish a DMARC record with an aggregate-reporting address (`rua=mailto:…`).",
                "Review aggregate reports for 2–4 weeks and confirm every legitimate sender aligns on SPF/DKIM.",
                "Raise the policy to `p=quarantine` and ultimately `p=reject`.",
            ),
            validation="Query `_dmarc.<domain>` TXT and confirm a policy of quarantine or reject with a rua address.",
            references=(_REF_RFC_DMARC,),
        ),
    ),
    (
        ("dkim",),
        (),
        RemediationEntry(
            category="email-security",
            solution="DKIM signing is not in place, so receivers cannot cryptographically verify mail from the domain.",
            steps=(
                "Enable DKIM signing at the mail provider and publish the public key at the advertised selector.",
                "Confirm SPF and DKIM align, then move DMARC toward quarantine/reject.",
            ),
            validation="Send a test message and confirm it carries a valid DKIM signature that verifies against the published key.",
            references=(_REF_RFC_DKIM,),
        ),
    ),
    (
        ("starttls", "supports deprecated tls", "smtp service supports"),
        (),
        RemediationEntry(
            category="email-security",
            solution="The SMTP service does not offer STARTTLS (or offers only deprecated TLS), so mail in transit can be read or downgraded.",
            steps=(
                "Enable STARTTLS on the SMTP service with a valid certificate.",
                "Offer only TLS 1.2+ with strong ciphers and consider MTA-STS to enforce TLS.",
            ),
            validation="Connect to the SMTP service and confirm STARTTLS is advertised and negotiates TLS 1.2+.",
            references=(_REF_RFC_STARTTLS,),
        ),
    ),
    (
        ("open smtp relay", "open relay", "mail relay"),
        (),
        RemediationEntry(
            category="email-security",
            solution="The SMTP service relays mail for unauthenticated third parties, so it can be abused to send spam and spoofed mail.",
            steps=(
                "Disable open relaying: accept mail for local domains only, or require authentication for relay.",
                "Restrict relay to known internal source ranges.",
            ),
            validation="Attempt to relay mail to an external domain from an unauthenticated external host and confirm it is refused.",
            references=(_REF_RFC_STARTTLS,),
        ),
    ),
    # ----- Vulnerable software ----------------------------------------------
    (
        (
            "version associated with a known vulnerability",
            "known vulnerability",
            "vulnerable version",
            "outdated software",
            "end-of-life",
            "end of life",
        ),
        (),
        RemediationEntry(
            category="vulnerability-management",
            solution=(
                "The service's fingerprinted version is associated with a known vulnerability. Remote "
                "fingerprinting cannot confirm exploitability or backported patches, so confirm and patch."
            ),
            steps=(
                "Confirm the exact installed version and whether the vendor's fix or a backported patch applies.",
                "Apply the vendor update or compensating control, then re-test.",
                "Track the component in a software inventory so future advisories are triaged.",
            ),
            validation="Confirm the service reports a patched version, or that the vendor has confirmed the build is not affected.",
            references=(_REF_CIS,),
        ),
    ),
)


# Per-category fallback (used only when no specific rule matches a real finding;
# the 55 reference titles must all hit a specific rule, so these never apply to them).
_CATEGORY_DEFAULTS: dict[str, RemediationEntry] = {
    "network-exposure": RemediationEntry(
        category="network-exposure",
        solution="A service is reachable from the public internet that should be restricted. Limit it to the networks that genuinely require it.",
        steps=(
            "Confirm the business need; if none, close the port at the perimeter.",
            "Where access is required, gate it behind a VPN/bastion and require authentication.",
        ),
        validation="Confirm the service is no longer reachable from an external network.",
        references=(_REF_CIS,),
    ),
    "web-security": RemediationEntry(
        category="web-security",
        solution="A web-layer weakness was observed. Apply the relevant secure-configuration control and re-test.",
        steps=(
            "Apply the vendor- or OWASP-recommended hardening for this control.",
            "Restrict any sensitive endpoint to authenticated, authorised users.",
        ),
        validation="Re-test the endpoint and confirm the weakness is no longer present.",
        references=(_REF_OWASP_HEADERS,),
    ),
    "transport-security": RemediationEntry(
        category="transport-security",
        solution="A transport-security weakness was observed. Serve only modern, correctly-configured TLS.",
        steps=("Offer only TLS 1.2+ with strong ciphers and a valid, complete certificate chain.",),
        validation="Re-scan the endpoint and confirm only strong TLS is offered.",
        references=(_REF_TLS_BCP,),
    ),
    "email-security": RemediationEntry(
        category="email-security",
        solution="An email-authentication weakness was observed. Publish the missing records so receivers can reject spoofed mail.",
        steps=("Publish/repair the relevant SPF, DKIM or DMARC record.",),
        validation="Re-query the domain's mail-authentication records and confirm they are present and aligned.",
        references=(_REF_RFC_DMARC,),
    ),
    "dns-domain-security": RemediationEntry(
        category="dns-domain-security",
        solution="A DNS/domain weakness was observed. Harden the authoritative configuration.",
        steps=(
            "Apply the recommended DNS hardening (restrict transfers, enable DNSSEC, remove dangling records).",
        ),
        validation="Re-query the domain and confirm the weakness is resolved.",
        references=(_REF_RFC_DNSSEC,),
    ),
    "vulnerability-management": RemediationEntry(
        category="vulnerability-management",
        solution="A potentially vulnerable component was fingerprinted. Confirm the version and patch if affected.",
        steps=(
            "Confirm the installed version and apply the vendor fix or a compensating control, then re-test.",
        ),
        validation="Confirm the component reports a patched version.",
        references=(_REF_CIS,),
    ),
}


def _cwe_numbers(cwe: object) -> set[str]:
    """Extract bare CWE numbers from any CWE representation (str / dict / list)."""
    return {m.group(1) for m in _CWE_NUM_RE.finditer(str(cwe or ""))}


def lookup(
    title: str | None,
    *,
    cwe: object = None,
    category: str | None = None,
) -> tuple[RemediationEntry | None, bool]:
    """Resolve a remediation entry for a weakness.

    Returns ``(entry, matched_specific)``. ``matched_specific`` is True when a
    title keyword or an exact, non-generic CWE selected a specific recipe; False
    when only the per-category default applied (a KB miss worth logging). Returns
    ``(None, False)`` when nothing — not even a category default — matches.

    Matching order: title keyword first across all rules, then an exact,
    non-generic CWE number. A generic CWE (16/200/693/…) never selects a specific
    recipe on its own — the defence against the DMARC-gets-CSP regression.
    """
    t = (title or "").lower()
    # 1. keyword hit (strongest, order-sensitive: specific rules precede generic).
    for keywords, _cwes, entry in _RULES:
        if any(k in t for k in keywords):
            return entry, True
    # 2. exact, non-generic CWE match.
    nums = _cwe_numbers(cwe)
    specific = nums - _GENERIC_CWES
    if specific:
        for _keywords, cwes, entry in _RULES:
            if specific & set(cwes):
                return entry, True
    # 3. per-category default (logged as a miss by the caller).
    slug = (category or "").strip().lower()
    if slug in _CATEGORY_DEFAULTS:
        return _CATEGORY_DEFAULTS[slug], False
    return None, False
