<div align="center">

# GraphQL-Auditor

**GraphQL security auditor and schema explorer: introspection bypasses, batching, alias overloading, CSRF and query generation.**

[![build](https://github.com/BegdeBekir/GraphQL-Auditor/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/GraphQL-Auditor/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/GraphQL-Auditor?label=release&color=orange)](https://github.com/BegdeBekir/GraphQL-Auditor/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

GraphQL Auditor detects GraphQL endpoints, pulls the schema (even when introspection is "disabled" by naive regex
filters), and runs a full security audit: introspection, field suggestions, array batching, alias overloading and
**CSRF through GET / form-encoded requests**. Its schema explorer generates ready-to-send queries for every operation.

## Features

- **Endpoint recorder**: GraphQL requests seen in Proxy are listed automatically.
- **Introspection** with **bypasses** — newline after `__schema`, GET method — plus `__typename` probing.
- **Field suggestions** (`Did you mean …?`) to reconstruct schemas when introspection is off — probes are built by misspelling fields from *your own* observed query, then common names, so they work against custom schemas.
- **Array batching** and **alias overloading** (100 aliases) — brute-force / rate-limit bypass enablers.
- **CSRF**: checks whether queries / mutations are accepted via **GET** or **`application/x-www-form-urlencoded`** POST.
- **Schema explorer**: types, queries, mutations, subscriptions; generates full queries with sample variables → Send / Send to Repeater.
- Active scan check (once per endpoint) + context menu.
- **Endpoint & IDE discovery** (new in 1.2): one click probes 30 common paths (`/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, `/graphql/console` …) with `{__typename}` and detects exposed **GraphiQL, GraphQL Playground, Altair, Voyager and Apollo Sandbox** IDEs.
- **Denial-of-service limits** (new in 1.3): field duplication (500 × the same field), directive overloading (200 directives) and query depth — a 12-level query is built automatically through a cycle in the introspected schema (`users → friends → friends …`).
- **Authorization test** (new in 1.3): right-click → *test operations without credentials*. Every query in the schema is sent with and without the request's Cookie / Authorization / API-key headers; the same data without them is reported. Mutations are only executed when you tick the checkbox.
- **Argument injection** (new in 1.4): every string argument of the observed operation — inline literals and string variables — receives `'` and then `"`. A database error that the baseline does not contain (MySQL / MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, ORM errors such as Sequelize, Prisma and Hibernate, MongoDB) is reported; when a doubled quote makes the error disappear again the SQL injection is confirmed (*High, Firm*).
- **Reports & saved results** (new in 1.3): *Export report…* (HTML / Markdown with evidence) and results that survive a Burp restart.

## Compared with similar extensions

InQL focuses on schema analysis and query generation. GraphQL Auditor (named GraphQL Raider until v1.3.0; that name belongs to an older, unrelated BApp) adds attack checks:

- **Introspection bypasses** and **schema recovery from field suggestions** when introspection is off.
- **Authorization test** of every operation with and without credentials, **CSRF** (GET / form POST), batching and alias overloading.
- **Denial-of-service limits**: field duplication, directive overloading and automatically built deep queries.
- **SQL / NoSQL injection in arguments**, confirmed by a quote that breaks the query and a doubled quote that repairs it.

## How it works

The audit sends a series of minimal, well-formed GraphQL documents and inspects JSON responses (`data`, `errors`,
suggestion messages). Schema parsing turns the introspection result into a type graph from which selection sets are generated with a
depth limit.

## Installation

### Prebuilt JAR (recommended)

1. Download **`GraphQL-Auditor.jar`** from the [latest release](https://github.com/BegdeBekir/GraphQL-Auditor/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **GraphQL Auditor** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- Right-click a GraphQL request → **GraphQL Auditor: fetch schema (introspection)** → explore operations in the tab.
- Right-click → **GraphQL Auditor: run security checks** for the audit, or let the active scanner do it.
- Right-click → **GraphQL Auditor: test arguments for SQL / NoSQL injection** to test only the operation's arguments.

## Settings

No settings required.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| GraphQL CSRF: operations accepted via GET / form | Medium |
| GraphQL introspection enabled | Low |
| GraphQL array batching enabled | Low |
| GraphQL alias overloading allowed | Low |
| GraphQL field suggestions enabled | Info |
| GraphQL IDE exposed / GraphQL endpoint discovered | Low / Information |
| GraphQL query depth not limited / directive overloading | Low |
| GraphQL field duplication not limited | Information |
| GraphQL query / mutation accessible without authentication | Medium / High |
| SQL / NoSQL injection in GraphQL argument | High (Firm when confirmed) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| GraphQL Auditor tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (records GraphQL endpoints) | ✅ | ✅ |
| Active scan check (security audit and argument injection once per endpoint) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/GraphQL-Auditor.jar`.

```bash
git clone https://github.com/BegdeBekir/GraphQL-Auditor.git
cd GraphQL-Auditor
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/GraphQL-Auditor.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.graphqlauditor` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/GraphQL-Auditor/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/graphqlauditor/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| **GraphQL-Auditor** (this one) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
