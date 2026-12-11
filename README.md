<div align="center">

# GraphQL-AccessMatrix

**A role-based access-control matrix for GraphQL: which role reaches which operation, object field and object.**

[![build](https://github.com/BegdeBekir/GraphQL-AccessMatrix/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/GraphQL-AccessMatrix/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/GraphQL-AccessMatrix?label=release&color=orange)](https://github.com/BegdeBekir/GraphQL-AccessMatrix/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

GraphQL AccessMatrix maps **who can reach what** in a GraphQL API. For every role you define it sends each
operation (query and, on request, mutation) and each object field, and records the verdict per (operation × role)
and (field × role). A cell is **ALLOWED only when the field actually returned non-null data** — GraphQL denies with
HTTP 200 and an `errors` array, so the status code is never trusted. It also decodes **Relay global ids** seen in
responses and re-requests the same object as other roles and at adjacent ids to find object-level (IDOR / BOLA)
gaps. The result is a matrix a tester can read at a glance, with Burp issues raised only for the clear-cut cases.

## Features

- **Operation × role matrix**: every query (and, opt-in, every mutation) sent as each role, classified ALLOWED / DENIED / ERROR from whether real data came back — not from the HTTP status.
- **Field × role matrix**: each scalar field of a representative object requested on its own per role, surfacing field-level (object-property) authorization gaps — a field only admins should see returned to a lower role.
- **Object-level (IDOR/BOLA) checks**: decodes Relay global ids (`Type:nnn`) from responses and re-reads the same object as other roles and at an incremented id, all read-only, to prove cross-role or enumerable object access.
- **Roles as header blocks** (`[admin]`, `[user]`, …) with header overrides and optional regex rewrite rules, plus an optional anonymous role (credentials stripped) — the same `[name]` identity format WriteProof uses.
- **Cross-role reachability is flagged, not guessed**: an operation a lower-privilege role reaches while another role is denied is annotated in the matrix for the tester to judge; Burp issues are reserved for anonymous mutations, leaked fields and cross-object access.
- **Safe by default**: runs only on an explicit context-menu action; mutations are executed only when you tick an opt-in that is off by default; IDOR checks are read-only; request delay and in-scope controls.
- Three results tables with full request/response evidence, Burp scanner issues for confirmed findings, HTML / Markdown / CSV export of the matrix, results saved in the project.

## Compared with similar extensions

InQL and GraphQL Raider are the GraphQL extensions in the BApp Store, and both focus on the schema: introspection,
browsing and generating queries/mutations, point-and-click editing, and (Raider) batching and argument injection.
Neither builds an access-control matrix. GraphQL AccessMatrix does only access control and nothing they already do:

- It sends every operation **and object field as each role** and builds an **operation×role and field×role matrix**, deciding ALLOWED strictly from returned data — because GraphQL denies with a 200 and an `errors` array, a response-/status-based view is misleading.
- It resolves **Relay global ids** to test **object-level (IDOR/BOLA)** access across roles and adjacent ids, read-only.
- It **flags** cross-role reachability for the tester to judge and raises Burp issues only for the unambiguous cases (anonymous mutation, leaked field, cross-object access), keeping false positives low.

Schema introspection, a query-building browser, batching/alias attacks and injection are intentionally left to InQL and GraphQL Raider.

## How it works

1. Define your **roles** in the GraphQL AccessMatrix tab (one `[name]` block per role, highest privilege first) and save.
2. Right-click a GraphQL request and choose **GraphQL AccessMatrix: build access matrix**.
3. The extension introspects the schema, then fills three matrices:

| Matrix | What a cell means |
|---|---|
| **Operation × role** | Did the role reach the query/mutation? ALLOWED = non-null data returned. |
| **Field × role** | Did the role get this object field? ALLOWED = the field returned data. |
| **Object access (IDOR)** | Did a role read an object that is not theirs, or an adjacent Relay id? |

A cell is **ALLOWED only when data actually came back**; a 200 with an `errors` array is **DENIED**.

## Installation

### Prebuilt JAR (recommended)

1. Download **`GraphQL-AccessMatrix.jar`** from the [latest release](https://github.com/BegdeBekir/GraphQL-AccessMatrix/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **GraphQL AccessMatrix** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Log in as each role in turn (proxied through Burp) and capture each role's `Cookie` / `Authorization` header.
2. Open the **GraphQL AccessMatrix** tab, add one `[name]` block per role (highest privilege first) with that role's headers, optionally enable the anonymous role, and **Save settings**.
3. Right-click any GraphQL request to the target endpoint → **GraphQL AccessMatrix: build access matrix**.
4. Read the three tabs. Orange/red rows and the raised issues are the gaps; open a row to see the request/response evidence per role.
5. To include mutations (they are **executed**), tick the mutations opt-in first — use it on test systems only.

## Settings

- **Roles** — one `[name]` block per role, highest privilege first; `Header: value` lines set that role's headers and `regex => replacement` lines rewrite the raw request (e.g. a tenant id).
- **Add an anonymous role** — appends a role with the auth headers stripped (the lowest privilege).
- **Headers removed for the anonymous role** — the header list stripped to build the unauthenticated variant.
- **Test mutations too** — off by default; when on, mutations are **executed** as each role (test systems only).
- **Build the field-level matrix**, **Object-level (IDOR) checks via Relay ids**, **Report confirmed findings as Burp issues**, **Delay between requests (ms)**.

Scanner issues need Burp Suite Professional; the matrices, evidence and exports work in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

GraphQL mutation executable without authentication (High) — a mutation that returned data with credentials stripped.
GraphQL field leaked to a lower-privilege role (Medium) — an object field returned to a role while another role is denied it.
GraphQL object reachable across roles (IDOR/BOLA) (High) and enumerable by incrementing a Relay id (Medium) — object-level authorization gaps proven read-only.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| GraphQL AccessMatrix tab and context-menu actions | ✅ | ✅ |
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
compiles, runs the self-tests and writes `build/GraphQL-AccessMatrix.jar`.

```bash
git clone https://github.com/BegdeBekir/GraphQL-AccessMatrix.git
cd GraphQL-AccessMatrix
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/GraphQL-AccessMatrix.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.graphqlmatrix` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/GraphQL-AccessMatrix/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/graphqlmatrix/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map the content behind a 401/403 and find children where access control is not enforced |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Map where an input resurfaces across the app: stored XSS and CSV injection sinks |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Find over-exposed and mass-assignable JSON object properties (OWASP API3:2023) |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| **GraphQL-AccessMatrix** (this one) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit stored uploads: access control, predictable names, headers, EXIF, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
