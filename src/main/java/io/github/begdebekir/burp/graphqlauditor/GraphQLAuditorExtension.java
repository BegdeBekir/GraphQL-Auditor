package io.github.begdebekir.burp.graphqlauditor;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Similarity;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** GraphQL Auditor — GraphQL discovery, schema extraction and security checks. */
public class GraphQLAuditorExtension implements BurpExtension {
    static final String NAME = "GraphQL Auditor";
    static final String BG = "GraphQL exposes a whole API through one endpoint. Introspection, verbose errors, batching and lax content-type handling "
            + "make it easy to map hidden operations, brute-force credentials past rate limits and perform CSRF.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable endpoints;
    private ResultsTable checks;
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private final AtomicInteger n1 = new AtomicInteger();
    private final AtomicInteger n2 = new AtomicInteger();

    // schema explorer
    private final DefaultListModel<Gql.Operation> opsModel = new DefaultListModel<>();
    private final JList<Gql.Operation> ops = new JList<>(opsModel);
    private JTextArea queryArea;
    private JTextArea varsArea;
    private JLabel schemaInfo;
    private HttpResponseEditor responseView;
    private volatile Gql.Schema schema;
    private volatile HttpRequest schemaTemplate;
    private JCheckBox includeMutations;

    /** Credentials removed for the authorization test. */
    static final String[] AUTH_HEADERS = {"Cookie", "Authorization", "X-Api-Key", "X-Auth-Token", "X-Access-Token"};

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "graphql", 2);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.http().registerHttpHandler(new Recorder());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded.");
    }

    private JComponent buildUi() {
        endpoints = new ResultsTable(api, new String[]{"#", "Method", "Endpoint", "Operation"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class});
        endpoints.persistIn("endpoints");
        endpoints.setColumnWidths(40, 60, 420, 300);
        checks = new ResultsTable(api, new String[]{"#", "Endpoint", "Check", "Result"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class});
        checks.persistIn("checks");
        checks.setColumnWidths(40, 380, 260, 360);

        Font mono = Ui.mono(api);
        queryArea = Ui.area(10, "", mono);
        varsArea = Ui.area(5, "{}", mono);
        schemaInfo = new JLabel("Right-click a GraphQL request → GraphQL Auditor: fetch schema.");
        responseView = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        ops.setCellRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                putClientProperty("html.disable", Boolean.TRUE);
                super.getListCellRendererComponent(l, v, i, s, f);
                if (v instanceof Gql.Operation op) setText(op.label());
                return this;
            }
        });
        ops.addListSelectionListener(e -> {
            Gql.Operation op = ops.getSelectedValue();
            if (e.getValueIsAdjusting() || op == null || schema == null) return;
            Map<String, Object> vars = new LinkedHashMap<>();
            queryArea.setText(Gql.generate(schema, op, vars));
            varsArea.setText(MiniJson.pretty(vars));
        });
        JPanel editor = new JPanel(new BorderLayout());
        editor.add(Ui.stack(Ui.titled("Query", Ui.scroll(queryArea)), Ui.titled("Variables (JSON)", Ui.scroll(varsArea)),
                Ui.row(Ui.button("Send", e -> sendExplorer(false)), Ui.button("Send to Repeater", e -> sendExplorer(true)))), BorderLayout.NORTH);
        editor.add(responseView.uiComponent(), BorderLayout.CENTER);
        JSplitPane explorer = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, Ui.scroll(ops), editor);
        explorer.setResizeWeight(0.4);
        JPanel schemaPanel = new JPanel(new BorderLayout());
        schemaPanel.add(schemaInfo, BorderLayout.NORTH);
        schemaPanel.add(explorer, BorderLayout.CENTER);

        includeMutations = new JCheckBox("Authorization test also runs mutations (they are EXECUTED — test systems only)", false);
        JPanel checksPanel = new JPanel(new BorderLayout());
        checksPanel.add(Ui.row(includeMutations), BorderLayout.NORTH);
        checksPanel.add(checks, BorderLayout.CENTER);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Endpoints", endpoints);
        tabs.addTab("Security checks", checksPanel);
        tabs.addTab("Schema explorer", schemaPanel);
        JPanel root = new JPanel(new BorderLayout());
        root.add(Ui.header("GraphQL Auditor",
                "Collects GraphQL endpoints from Proxy traffic, runs security checks (introspection, suggestions, batching, alias overloading, GET/form CSRF, "
                        + "depth / cost / directive limits), tests every operation without credentials "
                        + "and turns an introspected schema into ready-to-send queries."), BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        return root;
    }

    // ------------------------------------------------------- request builders

    static HttpRequest jsonPost(HttpRequest base, String body) {
        HttpRequest r = base.withMethod("POST").withPath(base.pathWithoutQuery());
        r = Net.setHeader(r, "Content-Type", "application/json");
        return r.withBody(body);
    }

    static HttpRequest get(HttpRequest base, String query) {
        HttpRequest r = base.withMethod("GET").withPath(base.pathWithoutQuery() + "?query=" + URLEncoder.encode(query, StandardCharsets.UTF_8));
        r = Net.removeHeaderAll(r, "Content-Type");
        return r.withBody("");
    }

    static HttpRequest formPost(HttpRequest base, String query) {
        HttpRequest r = base.withMethod("POST").withPath(base.pathWithoutQuery());
        r = Net.setHeader(r, "Content-Type", "application/x-www-form-urlencoded");
        return r.withBody("query=" + URLEncoder.encode(query, StandardCharsets.UTF_8));
    }

    // ----------------------------------------------------------- the checks

    List<AuditIssue> audit(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        String ep = Net.origin(req) + req.pathWithoutQuery();
        boolean cookies = req.hasHeader("Cookie");

        // 1. Introspection (plus bypass variants)
        String[][] intro = {
                {"JSON POST", "query{__schema{queryType{name}}}"},
                {"newline bypass", "query{__schema\n{queryType{name}}}"},
                {"GET", "query{__schema{queryType{name}}}"}};
        for (String[] v : intro) {
            HttpRequest r = v[0].equals("GET") ? get(req, v[1]) : jsonPost(req, Gql.body(v[1]));
            HttpRequestResponse rr = Net.send(http, r);
            boolean ok = rr != null && Gql.introspectionWorks(Net.body(rr));
            row(toTable, ep, "Introspection (" + v[0] + ")", ok ? "ENABLED" : "blocked / not supported", rr, ok ? ResultsTable.ORANGE : null);
            if (ok) {
                issues.add(Issues.issue("GraphQL introspection enabled",
                        "The endpoint " + Issues.code(ep) + " answers introspection queries" + (v[0].equals("JSON POST") ? "" : " (via " + Text.html(v[0]) + " — the introspection block can be bypassed)")
                                + ". The full schema, including hidden or admin operations, can be downloaded. Right-click → <b>GraphQL Auditor: fetch schema</b> to explore it.",
                        "Disable introspection in production (or restrict it to authenticated developers).", BG, base,
                        v[0].equals("JSON POST") ? AuditIssueSeverity.LOW : AuditIssueSeverity.MEDIUM, AuditIssueConfidence.CERTAIN, Issues.markResponse(rr, "__schema")));
                break;
            }
        }
        // 2. Field suggestions
        HttpRequestResponse sug = null;
        boolean sugOk = false;
        for (String typo : Gql.typoProbes(req.bodyToString(), req.query())) {
            HttpRequestResponse t = Net.send(http, jsonPost(req, Gql.body("query{" + typo + "}")));
            if (t == null) continue;
            if (sug == null) sug = t;
            if (Gql.suggestions(Net.body(t))) { sug = t; sugOk = true; break; }
        }
        row(toTable, ep, "Field suggestions", sugOk ? "ENABLED (\"Did you mean…\")" : "off", sug, sugOk ? ResultsTable.YELLOW : null);
        if (sugOk) {
            issues.add(Issues.issue("GraphQL field suggestions enabled",
                    "Error messages suggest valid field names (\"Did you mean …\"). Even with introspection disabled, the schema can be recovered with tools such as Clairvoyance.",
                    "Disable field suggestions in production.", BG, base, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, Issues.markResponse(sug, "Did you mean")));
        }
        // 3. Batching
        HttpRequestResponse bat = Net.send(http, jsonPost(req, Gql.batch("query{__typename}", 3)));
        boolean batOk = bat != null && Gql.batchWorks(Net.body(bat), 3);
        row(toTable, ep, "Array batching (3 ops)", batOk ? "SUPPORTED" : "not supported", bat, batOk ? ResultsTable.YELLOW : null);
        if (batOk) {
            issues.add(Issues.issue("GraphQL array batching enabled",
                    "Several operations can be sent in one HTTP request. This lets attackers bypass per-request rate limits (e.g. brute-force logins or OTP codes thousands at a time).",
                    "Disable batching or limit the number of operations per request, and rate-limit per operation.", BG, base,
                    AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, bat));
        }
        // 4. Alias overloading
        HttpRequestResponse ali = Net.send(http, jsonPost(req, Gql.body(Gql.aliases(100))));
        int aliases = ali == null ? 0 : Gql.aliasCount(Net.body(ali));
        row(toTable, ep, "Alias overloading (100 aliases)", aliases >= 100 ? "ALLOWED (" + aliases + ")" : "limited (" + aliases + ")", ali, aliases >= 100 ? ResultsTable.YELLOW : null);
        if (aliases >= 100) {
            issues.add(Issues.issue("GraphQL alias overloading allowed",
                    "A single query with 100 aliases was executed. Aliases can repeat expensive fields (DoS) or a login mutation many times in one request.",
                    "Enforce query cost / complexity limits and cap the number of aliases.", BG, base,
                    AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, ali));
        }
        // 5. CSRF vectors
        HttpRequestResponse g = Net.send(http, get(req, "query{__typename}"));
        boolean getOk = g != null && Gql.typenameWorks(Net.body(g));
        row(toTable, ep, "Queries over GET", getOk ? "ACCEPTED" : "rejected", g, getOk ? ResultsTable.YELLOW : null);
        HttpRequestResponse f = Net.send(http, formPost(req, "query{__typename}"));
        boolean formOk = f != null && Gql.typenameWorks(Net.body(f));
        row(toTable, ep, "Form-encoded POST", formOk ? "ACCEPTED" : "rejected", f, formOk ? (cookies ? ResultsTable.RED : ResultsTable.YELLOW) : null);
        if (formOk || getOk) {
            String how = formOk && getOk ? "GET requests and form-encoded POSTs" : formOk ? "form-encoded POSTs" : "GET requests";
            issues.add(Issues.issue("GraphQL CSRF: operations accepted via " + how,
                    "The endpoint executes operations sent as " + Text.html(how) + ". Browsers send these cross-site without a CORS preflight, "
                            + (cookies ? "and this API uses cookie authentication, so a malicious page can run mutations as the victim."
                            : "so if cookie authentication is used anywhere, mutations can be forged cross-site."),
                    "Only accept application/json POST bodies, reject GET for mutations, and use SameSite cookies plus CSRF tokens.", BG, base,
                    cookies && formOk ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, formOk ? f : g));
        }
        // 6. Denial of service: cost / depth limits
        issues.addAll(dos(base, http, toTable, ep));
        // 7. Injection in the arguments of the observed operation
        issues.addAll(injection(base, http, toTable));
        return issues;
    }

    /**
     * Argument injection: every string argument of the selected operation (inline literals and string variables) gets a single
     * quote. A database error in the response that the original request does not show, which disappears again with a doubled
     * quote (balanced), means the value is concatenated into a SQL / NoSQL query inside the resolver.
     */
    List<AuditIssue> injection(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        String ep = Net.origin(req) + req.pathWithoutQuery();
        java.util.Map<String, Object> doc = io.github.begdebekir.burp.common.MiniJson.asObject(io.github.begdebekir.burp.common.MiniJson.tryParse(req.bodyToString()));
        String query = doc != null && doc.get("query") instanceof String qs ? qs : null;
        if (query == null) return issues;
        java.util.Map<String, Object> vars = io.github.begdebekir.burp.common.MiniJson.asObject(doc.get("variables"));
        String op = doc.get("operationName") instanceof String o ? o : null;
        String baseline = Net.body(Net.ok(base) ? base : Net.send(http, req));
        List<String[]> targets = new ArrayList<>(); // label, kind, key/index
        List<int[]> lits = Gql.stringLiterals(query);
        for (int k = 0; k < lits.size() && k < 10; k++)
            targets.add(new String[]{"literal \"" + Text.truncate(query.substring(lits.get(k)[0], lits.get(k)[1]), 30) + "\"", "lit", String.valueOf(k)});
        if (vars != null) for (java.util.Map.Entry<String, Object> v : vars.entrySet())
            if (v.getValue() instanceof String && targets.size() < 20) targets.add(new String[]{"variable $" + v.getKey(), "var", v.getKey()});
        for (String[] t : targets) {
            java.util.function.Function<String, String> build = suffix -> {
                if (t[1].equals("lit")) {
                    int[] r = lits.get(Integer.parseInt(t[2]));
                    return Gql.body(query.substring(0, r[1]) + suffix.replace("\\", "\\\\").replace("\"", "\\\"") + query.substring(r[1]), vars, op);
                }
                java.util.Map<String, Object> v2 = new LinkedHashMap<>(vars);
                v2.put(t[2], vars.get(t[2]) + suffix);
                return Gql.body(query, v2, op);
            };
            String quote = "'";
            HttpRequestResponse broken = Net.send(http, jsonPost(req, build.apply(quote)));
            String engine = broken == null ? null : Gql.dbError(Net.body(broken), baseline);
            if (engine == null) {
                quote = "\"";
                broken = Net.send(http, jsonPost(req, build.apply(quote)));
                engine = broken == null ? null : Gql.dbError(Net.body(broken), baseline);
            }
            if (engine == null) {
                row(toTable, ep, "Injection: " + t[0], "no database error", broken, null);
                continue;
            }
            HttpRequestResponse balanced = Net.send(http, jsonPost(req, build.apply(quote + quote)));
            boolean confirmed = balanced != null && Gql.dbError(Net.body(balanced), baseline) == null;
            row(toTable, ep, "Injection: " + t[0], (confirmed ? "SQL/NoSQL INJECTION — " : "database error — ") + engine
                    + (confirmed ? " (error disappears with a balanced quote)" : ""), broken, confirmed ? ResultsTable.RED : ResultsTable.ORANGE);
            issues.add(Issues.issue("GraphQL argument injection (" + engine + ")",
                    "Adding a quote to the " + Text.html(t[0]) + " of the operation produced a <b>" + Text.html(engine) + "</b> error that the original request does not show"
                            + (confirmed ? ", and a doubled quote makes it disappear again: the value is concatenated into a database query inside the resolver." : ".")
                            + "<br><br>Continue with Burp Scanner or sqlmap on this request (mark the argument as the injection point).",
                    "Use parameterised queries / the ORM's bound parameters in every resolver; never build queries by string concatenation. "
                            + "Do not return raw database errors in GraphQL error messages.",
                    BG, base, AuditIssueSeverity.HIGH, confirmed ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                    broken, balanced));
        }
        return issues;
    }

    /** Introspection with the usual filter bypass (newline after __schema); null when both fail. */
    Gql.Schema introspect(HttpRequest req, Http http) {
        for (String q : new String[]{Gql.INTROSPECTION, Gql.INTROSPECTION.replace("__schema {", "__schema\n{")}) {
            HttpRequestResponse rr = Net.send(http, jsonPost(req, Gql.body(q)));
            Gql.Schema s = rr == null ? null : Gql.parse(Net.body(rr));
            if (s != null) return s;
        }
        return null;
    }

    List<AuditIssue> dos(HttpRequestResponse base, Http http, boolean toTable, String ep) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        HttpRequestResponse dup = Net.send(http, jsonPost(req, Gql.body(Gql.fieldDuplication(500))));
        boolean dupOk = dup != null && Gql.hasData(Net.body(dup), "__typename") && Gql.errorCount(Net.body(dup)) == 0;
        row(toTable, ep, "Field duplication (500 × __typename)", dupOk ? "EXECUTED — no cost limit" : "rejected / limited", dup, dupOk ? ResultsTable.YELLOW : null);
        if (dupOk) issues.add(Issues.issue("GraphQL field duplication not limited",
                "A query repeating the same field 500 times was executed. Without a query cost limit an attacker can repeat an expensive field "
                        + "thousands of times in one small request (resource exhaustion).",
                "Enforce a query cost / complexity limit and reject duplicated fields beyond a small number.", BG, base,
                AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, dup));

        HttpRequestResponse dir = Net.send(http, jsonPost(req, Gql.body(Gql.directives(200))));
        int errs = dir == null ? 0 : Gql.errorCount(Net.body(dir));
        boolean dirOk = errs >= 100;
        row(toTable, ep, "Directive overloading (200 directives)", dirOk ? "PROCESSED — " + errs + " errors returned" : "limited (" + errs + " errors)", dir, dirOk ? ResultsTable.YELLOW : null);
        if (dirOk) issues.add(Issues.issue("GraphQL directive overloading",
                "A query with 200 directives on one field produced " + errs + " validation errors: every directive is processed. Large numbers of "
                        + "directives make parsing and validation expensive (CPU exhaustion, e.g. CVE-2022-37734 style attacks).",
                "Limit the number of directives per field / query and stop validation after a few errors.", BG, base,
                AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM, dir));

        Gql.Schema s = introspect(req, http);
        String deep = s == null ? null : Gql.deepQuery(s, 12);
        if (deep == null) {
            row(toTable, ep, "Query depth (cyclic schema)", s == null ? "skipped: schema unavailable" : "skipped: no cycle in the schema", null, null);
        } else {
            HttpRequestResponse d = Net.send(http, jsonPost(req, Gql.body(deep)));
            boolean deepOk = d != null && Net.body(d).contains("\"data\"") && Gql.errorCount(Net.body(d)) == 0;
            row(toTable, ep, "Query depth (12 levels through a cycle)", deepOk ? "EXECUTED — no depth limit" : "rejected / limited", d, deepOk ? ResultsTable.YELLOW : null);
            if (deepOk) issues.add(Issues.issue("GraphQL query depth not limited",
                    "The schema contains a cycle and a query nested 12 levels deep through it was executed: " + Issues.code(Text.truncate(deep, 160))
                            + ". Each level can multiply the work done by the server, so a single request can exhaust it.",
                    "Enforce a maximum query depth (typically 7–10) and a cost limit.", BG, base,
                    AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, d));
        }
        return issues;
    }

    /**
     * Authorization: every query of the introspected schema is sent with the selected request's credentials and without
     * them. The same data without credentials means the operation is not protected. Mutations are only run (without
     * credentials) when the user ticked the checkbox, because they change data.
     */
    void authorization(HttpRequestResponse base) {
        HttpRequest req = base.request();
        String ep = Net.origin(req) + req.pathWithoutQuery();
        boolean hasCreds = false;
        HttpRequest anon = req;
        for (String h : AUTH_HEADERS) {
            if (req.hasHeader(h)) hasCreds = true;
            anon = Net.removeHeaderAll(anon, h);
        }
        if (!hasCreds) {
            row(true, ep, "Authorization", "skipped: the selected request carries no Cookie / Authorization / API key", base, null);
            return;
        }
        Gql.Schema s = introspect(req, api.http());
        if (s == null) {
            row(true, ep, "Authorization", "skipped: introspection is disabled (no schema to test)", base, null);
            return;
        }
        boolean mutations = includeMutations != null && includeMutations.isSelected();
        int tested = 0, open = 0;
        for (Gql.Operation op : Gql.operations(s)) {
            boolean mutation = op.kind().equals("mutation");
            if (mutation && !mutations) continue;
            Map<String, Object> vars = new LinkedHashMap<>();
            String q = Gql.generate(s, op, vars);
            String body = Gql.body(q, vars, null);
            String field = op.field().name();
            HttpRequestResponse authed = mutation ? null : Net.send(api, jsonPost(req, body));
            if (!mutation && (authed == null || !Gql.hasData(Net.body(authed), field))) {
                row(true, ep, "Authorization: query " + field, "skipped: no data even with credentials", authed, null);
                continue;
            }
            tested++;
            HttpRequestResponse un = Net.send(api, jsonPost(anon, body));
            boolean unData = un != null && Gql.hasData(Net.body(un), field) && Gql.errorCount(Net.body(un)) == 0;
            boolean same = mutation ? unData : unData && Similarity.samePage(Net.status(authed), Net.body(authed), Net.status(un), Net.body(un), 0.92);
            if (same) open++;
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            if (authed != null) msgs.put("With credentials", authed);
            if (un != null) msgs.put("Without credentials", un);
            if (checks != null) checks.add(new Object[]{n2.incrementAndGet(), ep, "Authorization: " + op.kind() + " " + field,
                            same ? (mutation ? "EXECUTED WITHOUT CREDENTIALS" : "BYPASSED — same data without credentials")
                                    : unData ? "partial data without credentials (review)" : "enforced"},
                    same ? ResultsTable.RED : unData ? ResultsTable.ORANGE : null, msgs);
            if (!same) continue;
            try {
                api.siteMap().add(Issues.issue("GraphQL " + op.kind() + " accessible without authentication: " + field,
                        "The " + op.kind() + " " + Issues.code(op.label()) + " was sent without the request's credentials ("
                                + String.join(", ", AUTH_HEADERS) + " removed) and "
                                + (mutation ? "was <b>executed</b>: data can be changed by anyone." : "returned the same data as with them.")
                                + "<br><br>Query: " + Issues.code(Text.truncate(q, 300)),
                        "Check authentication and authorization in every resolver (or a shared middleware), not only at the HTTP layer of selected routes.",
                        BG, un, mutation ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, authed, un));
            } catch (Exception ignored) {
                // Community edition
            }
        }
        api.logging().logToOutput("GraphQL Auditor: authorization test on " + ep + " — " + tested + " operation(s) tested, " + open + " accessible without credentials"
                + (mutations ? "." : " (mutations skipped; tick the checkbox to include them)."));
    }

    /**
     * Probes common GraphQL paths on the host of the selected request: a POST {__typename} (and a GET for IDE pages).
     * Found endpoints go to the Endpoints table; exposed in-browser IDEs are reported.
     */
    void discover(HttpRequestResponse base) {
        HttpRequest seed = base.request();
        String origin = Net.origin(seed);
        int found = 0;
        for (String path : Gql.DISCOVERY_PATHS) {
            HttpRequest post = seed.withMethod("POST").withPath(path);
            post = Net.removeHeaderAll(post, "Content-Type");
            post = post.withAddedHeader("Content-Type", "application/json").withBody(Gql.body("query{__typename}"));
            HttpRequestResponse p = Net.send(api, post);
            boolean api_ = p != null && Gql.answersGraphQL(Net.body(p));
            HttpRequest get = Net.removeHeaderAll(seed.withMethod("GET").withPath(path).withBody(""), "Content-Type");
            get = Net.setHeader(get, "Accept", "text/html,application/xhtml+xml,*/*;q=0.8");
            HttpRequestResponse g = Net.send(api, get);
            String ide = g != null && Net.status(g) == 200 ? Gql.ide(Net.body(g)) : null;
            if (!api_ && ide == null) continue;
            found++;
            String url = origin + path;
            if (api_ && seen.add("ep:" + url)) {
                endpoints.add(new Object[]{n1.incrementAndGet(), "POST", url, "discovered (answers {__typename})"}, ResultsTable.YELLOW, "Request", p);
            }
            row(true, url, "Endpoint discovery", (api_ ? "GraphQL endpoint" : "") + (api_ && ide != null ? " + " : "") + (ide != null ? ide + " IDE exposed" : ""),
                    ide != null ? g : p, ide != null ? ResultsTable.ORANGE : ResultsTable.YELLOW);
            try {
                if (ide != null) api.siteMap().add(Issues.issue("GraphQL IDE exposed (" + ide + ")",
                        "An interactive " + Text.html(ide) + " console is served at " + Issues.code(url) + ". It lets anyone explore and run operations "
                                + "against the API from a browser, often with the schema documentation built in.",
                        "Disable the in-browser IDE in production, or restrict it to authenticated internal users.", BG, g,
                        AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, g));
                else api.siteMap().add(Issues.issue("GraphQL endpoint discovered",
                        "The path " + Issues.code(path) + " answers GraphQL requests. Run GraphQL Auditor's security checks against it.",
                        "Make sure every GraphQL endpoint is intended, authenticated and hardened.", BG, p,
                        AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN, p));
            } catch (Exception ignored) {
                // Community edition
            }
        }
        api.logging().logToOutput("GraphQL Auditor: discovery on " + origin + " probed " + Gql.DISCOVERY_PATHS.size() + " paths, found " + found + ".");
    }

    private void row(boolean toTable, String ep, String check, String result, HttpRequestResponse rr, Color c) {
        if (toTable && checks != null) checks.add(new Object[]{n2.incrementAndGet(), ep, check, result}, c, "Probe", rr);
    }

    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "GraphQL Auditor"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            HttpRequest req = base.request();
            if (!Gql.looksLikeGraphQL(req.path(), req.bodyToString())) return AuditResult.auditResult();
            if (!seen.add("scan:" + Net.origin(req) + req.pathWithoutQuery())) return AuditResult.auditResult();
            return AuditResult.auditResult(audit(base, http, false));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // ------------------------------------------------------------- schema

    void fetchSchema(HttpRequestResponse base) {
        HttpRequest req = base.request();
        HttpRequestResponse rr = Net.send(api, jsonPost(req, Gql.body(Gql.INTROSPECTION)));
        Gql.Schema s = rr == null ? null : Gql.parse(Net.body(rr));
        if (s == null) {
            rr = Net.send(api, get(req, Gql.INTROSPECTION));
            s = rr == null ? null : Gql.parse(Net.body(rr));
        }
        Gql.Schema found = s;
        HttpRequestResponse evidence = rr;
        Ui.later(() -> {
            if (found == null) {
                schemaInfo.setText("Introspection failed for " + req.url() + " (disabled?). Field suggestions may still leak names.");
                if (evidence != null) responseView.setResponse(evidence.response());
                return;
            }
            schema = found;
            schemaTemplate = req;
            opsModel.clear();
            List<Gql.Operation> list = Gql.operations(found);
            for (Gql.Operation op : list) opsModel.addElement(op);
            List<String> hot = Gql.interesting(found);
            schemaInfo.setText("<html>" + Text.html(Net.origin(req) + req.pathWithoutQuery()) + ": <b>" + found.types().size() + "</b> types, <b>" + list.size()
                    + "</b> operations. Interesting: " + (hot.isEmpty() ? "none" : Text.html(Text.truncate(String.join(" | ", hot), 300))) + "</html>");
            if (evidence != null) responseView.setResponse(evidence.response());
        });
    }

    private void sendExplorer(boolean toRepeater) {
        if (schemaTemplate == null) return;
        Object vars = MiniJson.tryParse(varsArea.getText());
        Map<String, Object> v = MiniJson.asObject(vars);
        HttpRequest r = jsonPost(schemaTemplate, Gql.body(queryArea.getText(), v, null));
        if (toRepeater) {
            api.repeater().sendToRepeater(r, "GraphQL");
            return;
        }
        Workers.run(api, pool, () -> {
            HttpRequestResponse rr = Net.send(api, r);
            if (rr != null) Ui.later(() -> responseView.setResponse(rr.response()));
        });
    }

    // ------------------------------------------------------------ recorder

    private final class Recorder implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            if (endpoints != null && resp.toolSource().isFromTool(ToolType.PROXY)) {
                HttpRequest req = resp.initiatingRequest();
                if (Gql.looksLikeGraphQL(req.path(), req.bodyToString())
                        && seen.add("ep:" + req.method() + Net.origin(req) + req.pathWithoutQuery())) {
                    String op = "";
                    Map<String, Object> m = MiniJson.asObject(MiniJson.tryParse(req.bodyToString()));
                    if (m != null && m.get("operationName") != null) op = String.valueOf(m.get("operationName"));
                    else if (m != null && m.get("query") instanceof String q) op = Text.truncate(q.replaceAll("\\s+", " "), 80);
                    endpoints.add(new Object[]{n1.incrementAndGet(), req.method(), Net.origin(req) + req.pathWithoutQuery(), op},
                            null, "Request", HttpRequestResponse.httpRequestResponse(req, resp));
                }
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem schemaItem = new JMenuItem("GraphQL Auditor: fetch schema (introspection)");
            schemaItem.addActionListener(e -> Workers.run(api, pool, () -> fetchSchema(sel.get(0))));
            JMenuItem checksItem = new JMenuItem("GraphQL Auditor: run security checks (" + sel.size() + ")");
            checksItem.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> {
                for (AuditIssue i : audit(rr, api.http(), true)) {
                    try {
                        api.siteMap().add(i);
                    } catch (Exception ignored) {
                        // Community edition
                    }
                }
            })));
            JMenuItem discoverItem = new JMenuItem("GraphQL Auditor: discover GraphQL endpoints & IDEs on this host");
            discoverItem.addActionListener(e -> Workers.run(api, pool, () -> discover(sel.get(0))));
            JMenuItem authItem = new JMenuItem("GraphQL Auditor: test operations without credentials (authorization)");
            authItem.addActionListener(e -> Workers.run(api, pool, () -> authorization(sel.get(0))));
            JMenuItem injItem = new JMenuItem("GraphQL Auditor: test arguments for SQL / NoSQL injection");
            injItem.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> {
                for (AuditIssue i : injection(rr, api.http(), true)) {
                    try {
                        api.siteMap().add(i);
                    } catch (Exception ignored) {
                        // Community edition
                    }
                }
            })));
            return List.of(schemaItem, checksItem, discoverItem, authItem, injItem);
        }
    }
}
