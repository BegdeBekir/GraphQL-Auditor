package io.github.begdebekir.burp.graphqlmatrix;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * GraphQL AccessMatrix — a role-based access-control matrix for GraphQL.
 *
 * <p>For a chosen GraphQL endpoint the extension acquires the schema (introspection), then, for every role the
 * tester defines, sends each operation (and, on request, each object field) and records who actually reached it.
 * A cell is marked {@code ALLOWED} only when the field returned <b>non-null data</b> — GraphQL denies with HTTP 200
 * and an {@code errors} array, so the status code is never trusted. It additionally resolves Relay global ids seen
 * in responses and re-requests the same object as other roles / adjacent ids to find object-level (IDOR / BOLA)
 * gaps. Schema introspection, query generation as a feature, batching and injection — covered by InQL and GraphQL
 * Raider — are deliberately not part of this tool; only what access-control testing needs is kept.</p>
 */
public class GraphQLAccessMatrixExtension implements BurpExtension {
    static final String NAME = "GraphQL AccessMatrix";
    static final String BG = "GraphQL resolves authorization per field inside one endpoint. When a resolver trusts the "
            + "HTTP layer instead of checking the authenticated user, operations, object fields or individual objects "
            + "leak to roles that should not reach them (broken function- and object-level authorization).";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable opTable;
    private ResultsTable fieldTable;
    private ResultsTable idorTable;
    private final AtomicInteger opN = new AtomicInteger();
    private final AtomicInteger fieldN = new AtomicInteger();
    private final AtomicInteger idorN = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();

    private JTextArea roles;
    private JTextField stripHeaders;
    private JCheckBox testAnon;
    private JCheckBox includeMutations;
    private JCheckBox runFieldMatrix;
    private JCheckBox runIdor;
    private JCheckBox reportIssues;
    private JSpinner delayMs;
    private JLabel stats;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "graphqlmatrix", 2);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            if (opTable != null) opTable.saveNow();
            if (fieldTable != null) fieldTable.saveNow();
            if (idorTable != null) idorTable.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — define roles in the " + NAME + " tab, then right-click a GraphQL "
                + "request and choose \"" + NAME + ": build access matrix\".");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        roles = Ui.area(8, Ui.pref(api, "gam.roles",
                "# One block per role, highest privilege first. Start each with a [name] line, then the headers that\n"
                        + "# identify that role (and optional `regex => replacement` rewrite rules). Anonymous is added below.\n"
                        + "[admin]\n# Cookie: session=ADMIN_SESSION\n\n[user]\n# Cookie: session=USER_SESSION\n"), mono);
        stripHeaders = new JTextField(Ui.pref(api, "gam.strip",
                "Cookie, Authorization, X-Api-Key, X-Auth-Token, X-Access-Token"), 40);
        testAnon = new JCheckBox("Add an anonymous role (credentials stripped)", Ui.prefBool(api, "gam.anon", true));
        includeMutations = new JCheckBox("Test mutations too (they are EXECUTED — test systems only)",
                Ui.prefBool(api, "gam.mut", false));
        runFieldMatrix = new JCheckBox("Build the field-level matrix", Ui.prefBool(api, "gam.fields", true));
        runIdor = new JCheckBox("Object-level (IDOR) checks via Relay ids — read-only", Ui.prefBool(api, "gam.idor", true));
        reportIssues = new JCheckBox("Report confirmed findings as Burp issues", Ui.prefBool(api, "gam.issues", true));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "gam.delay", "0"), 0), 0, 10000, 50));
        stats = new JLabel("Operations: 0 | Fields: 0 | IDOR: 0 | Findings: 0");

        JButton save = Ui.button("Save settings", e -> saveSettings());

        JPanel left = Ui.stack(Ui.titled("Roles (highest privilege first; [name] blocks)", Ui.scroll(roles)));
        JPanel right = Ui.stack(
                Ui.field("Headers removed for the anonymous role: ", stripHeaders),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.row(testAnon, runFieldMatrix),
                Ui.row(runIdor, reportIssues),
                Ui.row(includeMutations),
                Ui.row(save, stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        opTable = new ResultsTable(api,
                new String[]{"#", "Kind", "Operation", "Role", "Access", "Note"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
        opTable.persistIn("ops");
        opTable.setReportTitle("GraphQL AccessMatrix — operation × role");
        opTable.setColumnWidths(40, 70, 300, 120, 90, 360);

        fieldTable = new ResultsTable(api,
                new String[]{"#", "Object", "Field", "Role", "Access", "Note"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
        fieldTable.persistIn("fields");
        fieldTable.setReportTitle("GraphQL AccessMatrix — field × role");
        fieldTable.setColumnWidths(40, 180, 200, 120, 90, 360);

        idorTable = new ResultsTable(api,
                new String[]{"#", "Operation", "As role", "Id tested", "Result", "Note"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
        idorTable.persistIn("idor");
        idorTable.setReportTitle("GraphQL AccessMatrix — object access (IDOR)");
        idorTable.setColumnWidths(40, 150, 110, 220, 90, 320);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Operation matrix", opTable);
        tabs.addTab("Field matrix", fieldTable);
        tabs.addTab("Object access (IDOR)", idorTable);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header(NAME + " — role-based access control for GraphQL",
                "Sends every operation and object field as each role and records who actually reached it. A cell is "
                        + "<b>ALLOWED</b> only when the field returns non-null data (GraphQL denies with 200 + an errors "
                        + "array). Resolves Relay ids to test object-level (IDOR) access. Runs on an explicit action."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Ui.savePref(api, "gam.roles", roles.getText());
        Ui.savePref(api, "gam.strip", stripHeaders.getText());
        Ui.savePrefBool(api, "gam.anon", testAnon.isSelected());
        Ui.savePrefBool(api, "gam.mut", includeMutations.isSelected());
        Ui.savePrefBool(api, "gam.fields", runFieldMatrix.isSelected());
        Ui.savePrefBool(api, "gam.idor", runIdor.isSelected());
        Ui.savePrefBool(api, "gam.issues", reportIssues.isSelected());
        Ui.savePref(api, "gam.delay", String.valueOf(delayMs.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    // ------------------------------------------------------------------ roles / requests

    List<Role> roles() {
        List<Role> list = new ArrayList<>(Role.parse(roles.getText()));
        if (testAnon.isSelected()) list.add(Role.anonymous());
        return list;
    }

    private static HttpRequest jsonPost(HttpRequest seed, String body) {
        HttpRequest r = seed.withMethod("POST").withPath(seed.pathWithoutQuery());
        r = Net.setHeader(r, "Content-Type", "application/json");
        return r.withBody(body);
    }

    private void pause() {
        int d = (Integer) delayMs.getValue();
        if (d > 0) Workers.sleep(d);
    }

    private HttpRequestResponse sendAs(HttpRequest seed, Role role, String body) {
        HttpRequestResponse rr = Net.send(api, role.apply(jsonPost(seed, body), stripHeaders.getText()));
        pause();
        return rr;
    }

    // ------------------------------------------------------------------ engine

    /** Build the whole matrix for one seed request. Runs on the worker pool. */
    void build(HttpRequestResponse base) {
        try {
            HttpRequest seed = base.request();
            List<Role> rolesList = roles();
            if (rolesList.isEmpty()) {
                log("no roles configured — add at least one [name] block (or enable the anonymous role).");
                return;
            }
            Schema.Schema0 schema = introspect(seed);
            if (schema == null) {
                log("introspection failed for " + seed.url() + " — the schema is required to enumerate operations.");
                return;
            }
            String ep = Net.origin(seed) + seed.pathWithoutQuery();
            List<String> harvested = new ArrayList<>();           // response bodies to mine for Relay ids
            operationMatrix(base, seed, schema, rolesList, ep, harvested);
            if (runFieldMatrix.isSelected()) fieldMatrix(base, seed, schema, rolesList, ep, harvested);
            if (runIdor.isSelected()) idorChecks(base, seed, schema, rolesList, ep, harvested);
            log("matrix built for " + ep + " — " + findings.get() + " finding(s). See the " + NAME + " tab.");
        } catch (Throwable t) {
            log("error building matrix for " + base.request().url() + ": " + t);
            api.logging().logToError(sw(t));
        }
    }

    private Schema.Schema0 introspect(HttpRequest seed) {
        for (String q : new String[]{Schema.INTROSPECTION, Schema.INTROSPECTION.replace("__schema {", "__schema\n{")}) {
            HttpRequestResponse rr = Net.send(api, jsonPost(seed, Schema.body(q)));
            pause();
            Schema.Schema0 s = rr == null ? null : Schema.parse(Net.body(rr));
            if (s != null) return s;
        }
        return null;
    }

    // ---- operation × role ------------------------------------------------

    private void operationMatrix(HttpRequestResponse base, HttpRequest seed, Schema.Schema0 schema, List<Role> rolesList,
                                 String ep, List<String> harvested) {
        for (Schema.Operation op : Schema.operations(schema)) {
            boolean mutation = "mutation".equals(op.kind());
            if (mutation && !includeMutations.isSelected()) continue;
            Map<String, Object> vars = new LinkedHashMap<>();
            String query = Schema.generate(schema, op, vars);
            String reqBody = Schema.body(query, vars);
            String field = op.field().name();

            Map<String, Access> verdicts = new LinkedHashMap<>();
            Map<String, HttpRequestResponse> msgByRole = new LinkedHashMap<>();
            for (Role role : rolesList) {
                HttpRequestResponse rr = sendAs(seed, role, reqBody);
                harvested.add(Net.body(rr));
                Access a = Access.classify(Net.body(rr), field);
                verdicts.put(role.name, a);
                msgByRole.put(role.name, rr);
                opRow(op, role.name, a, op.label() + " — " + a, rr);
            }
            judgeOperation(base, op, rolesList, verdicts, msgByRole);
        }
    }

    private void judgeOperation(HttpRequestResponse base, Schema.Operation op, List<Role> rolesList,
                                Map<String, Access> verdicts, Map<String, HttpRequestResponse> msgByRole) {
        boolean anyDenied = verdicts.values().stream().anyMatch(a -> a == Access.DENIED);

        // Clear finding (one of the SPEC's issue cases): a mutation the anonymous role executed.
        if ("mutation".equals(op.kind())) {
            for (Role r : rolesList) {
                if (r.unauth && verdicts.get(r.name) == Access.ALLOWED) {
                    findings.incrementAndGet();
                    reportIssue(base,
                            "GraphQL mutation executable without authentication: " + op.field().name(),
                            "The mutation " + Issues.code(op.label()) + " was <b>executed with no credentials</b> (the "
                                    + Text.html(stripHeaders.getText()) + " headers were removed) and returned data. A state-changing "
                                    + "operation reachable anonymously can be invoked by any visitor or cross-site.",
                            "Require authentication for every mutation and authorize the action against the authenticated "
                                    + "user in the resolver, denying by default.",
                            AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM,
                            msgByRole.get(r.name));
                }
            }
        }

        // Matrix flag (NOT a scanner issue — "should not reach" is the tester's call): an operation that at least
        // one role is denied, yet a lower-privilege role still reaches. Surfaced as an annotation row for review.
        if (anyDenied) {
            List<String> lower = new ArrayList<>();
            for (int i = 1; i < rolesList.size(); i++) {
                Role r = rolesList.get(i);
                if (verdicts.get(r.name) == Access.ALLOWED) lower.add(r.name);
            }
            if (!lower.isEmpty()) {
                opTable.add(new Object[]{opN.incrementAndGet(), op.kind(), op.field().name(), "cross-role",
                                "REACHABLE", "also reachable by lower-privilege role(s): " + String.join(", ", lower)
                                + " — while at least one role is denied; review whether this is intended"},
                        ResultsTable.ORANGE, new LinkedHashMap<>());
                refreshStats();
            }
        }
    }

    // ---- field × role ----------------------------------------------------

    private void fieldMatrix(HttpRequestResponse base, HttpRequest seed, Schema.Schema0 schema, List<Role> rolesList,
                             String ep, List<String> harvested) {
        Schema.Operation rep = Schema.representativeObjectQuery(schema);
        if (rep == null) { log("field matrix skipped — no suitable representative object query in the schema."); return; }
        String objectType = rep.field().type().named();
        List<Schema.Field> fields = Schema.scalarFields(schema, objectType);
        if (fields.isEmpty()) return;
        String idLiteral = firstRelayId(harvested, objectType);   // a concrete object id when one was seen

        for (Schema.Field f : fields) {
            String query = Schema.singleFieldQuery(schema, rep, f.name(), idLiteral);
            String reqBody = Schema.body(query);
            Map<String, Access> verdicts = new LinkedHashMap<>();
            Map<String, HttpRequestResponse> msgByRole = new LinkedHashMap<>();
            for (Role role : rolesList) {
                HttpRequestResponse rr = sendAs(seed, role, reqBody);
                harvested.add(Net.body(rr));
                Access a = Access.classify(Net.body(rr), rep.field().name(), f.name());
                verdicts.put(role.name, a);
                msgByRole.put(role.name, rr);
                fieldRow(objectType, f.name(), role.name, a, objectType + "." + f.name() + " — " + a, rr);
            }
            judgeField(base, ep, objectType, rep, f, rolesList, verdicts, msgByRole);
        }
    }

    private void judgeField(HttpRequestResponse base, String ep, String objectType, Schema.Operation rep,
                            Schema.Field f, List<Role> rolesList, Map<String, Access> verdicts,
                            Map<String, HttpRequestResponse> msgByRole) {
        boolean anyDenied = verdicts.values().stream().anyMatch(a -> a == Access.DENIED);
        if (!anyDenied) return;                                       // not an access-controlled field
        String topRole = rolesList.get(0).name;
        for (int i = 1; i < rolesList.size(); i++) {
            Role r = rolesList.get(i);
            if (verdicts.get(r.name) != Access.ALLOWED) continue;     // a lower role that still got the field
            findings.incrementAndGet();
            reportIssue(base,
                    "GraphQL field leaked to a lower-privilege role: " + objectType + "." + f.name(),
                    "The field " + Issues.code(objectType + "." + f.name()) + " of <b>" + Text.html(rep.field().name())
                            + "</b> returned data to the role <b>" + Text.html(r.name) + "</b> while at least one other role "
                            + "was denied it. A field that is restricted for some roles but returned to " + Text.html(r.name)
                            + " is a field-level (object property) authorization gap — confirm whether " + Text.html(r.name)
                            + " should see it.",
                    "Authorize sensitive object fields in the resolver against the authenticated user; return an error for "
                            + "roles that may not read them rather than the value.",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE,
                    msgByRole.get(topRole), msgByRole.get(r.name));
            break;                                                    // one issue per field
        }
    }

    // ---- object level (IDOR) --------------------------------------------

    private void idorChecks(HttpRequestResponse base, HttpRequest seed, Schema.Schema0 schema, List<Role> rolesList,
                            String ep, List<String> harvested) {
        Schema.Operation byId = Schema.byIdObjectQuery(schema, "node");
        if (byId == null) byId = Schema.byIdObjectQuery(schema, "user");
        if (byId == null) { log("IDOR checks skipped — no by-id object query in the schema."); return; }
        Schema.RelayId target = firstRelay(harvested);
        if (target == null) { log("IDOR checks skipped — no Relay global id seen in responses to pivot on."); return; }

        Role top = rolesList.get(0);
        String baseQuery = Schema.idSelectionQuery(schema, byId, target.raw());
        HttpRequestResponse baseRr = sendAs(seed, top, Schema.body(baseQuery));
        Access baseAccess = Access.classify(Net.body(baseRr), byId.field().name());
        String baseId = objectId(Net.body(baseRr), byId.field().name());
        idorRow(byId, top.name, target.raw(), baseAccess, "baseline object for " + top.name, baseRr);
        if (baseAccess != Access.ALLOWED) return;                     // nothing to compare against

        // Cross-role: can a different role read the SAME object the top role read?
        for (int i = 1; i < rolesList.size(); i++) {
            Role r = rolesList.get(i);
            HttpRequestResponse rr = sendAs(seed, r, Schema.body(baseQuery));
            Access a = Access.classify(Net.body(rr), byId.field().name());
            boolean cross = a == Access.ALLOWED;
            idorRow(byId, r.name, target.raw(), a,
                    cross ? "reads the SAME object as " + top.name : "object not returned", rr);
            if (cross) {
                findings.incrementAndGet();
                reportIssue(base,
                        "GraphQL object reachable across roles (IDOR/BOLA): " + byId.field().name(),
                        "The object with Relay id " + Issues.code(target.raw()) + " ("
                                + Issues.code(target.type() + ":" + target.num()) + ") was returned to the role <b>"
                                + Text.html(r.name) + "</b> as well as to <b>" + Text.html(top.name) + "</b> via "
                                + Issues.code(byId.field().name() + "(id: …)") + ". The resolver does not restrict the object "
                                + "to its owner, so a user can read another user's object by id.",
                        "Check object-level authorization in the resolver: verify the authenticated user owns or may access "
                                + "the requested object before returning it.",
                        AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, baseRr, rr);
            }
        }

        // Enumeration: does incrementing the id return a different object to the same (top) role?
        String nextId = target.incremented();
        HttpRequestResponse incRr = sendAs(seed, top, Schema.body(Schema.idSelectionQuery(schema, byId, nextId)));
        Access incAccess = Access.classify(Net.body(incRr), byId.field().name());
        String incId = objectId(Net.body(incRr), byId.field().name());
        boolean enumerable = incAccess == Access.ALLOWED && incId != null && !incId.equals(baseId);
        idorRow(byId, top.name, nextId, incAccess,
                enumerable ? "incremented id returns a DIFFERENT object" : "incremented id not a new object", incRr);
        if (enumerable) {
            findings.incrementAndGet();
            reportIssue(base,
                    "GraphQL object enumerable by incrementing a Relay id: " + byId.field().name(),
                    "Incrementing the numeric part of the Relay id " + Issues.code(target.raw()) + " to "
                            + Issues.code(nextId) + " returned a <b>different object</b> through "
                            + Issues.code(byId.field().name() + "(id: …)") + ". Relay global ids are not access tokens; "
                            + "if ownership is not enforced, every object can be walked by id.",
                    "Enforce object-level authorization in the resolver regardless of how the object is addressed; do not "
                            + "rely on the opacity of the global id.",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, baseRr, incRr);
        }
    }

    private String firstRelayId(List<String> bodies, String preferredType) {
        Schema.RelayId best = null;
        for (String b : bodies) {
            for (Schema.RelayId id : Schema.relayIds(b)) {
                if (preferredType != null && preferredType.equals(id.type())) return id.raw();
                if (best == null) best = id;
            }
        }
        return best == null ? "1" : best.raw();
    }

    private Schema.RelayId firstRelay(List<String> bodies) {
        for (String b : bodies) {
            List<Schema.RelayId> ids = Schema.relayIds(b);
            if (!ids.isEmpty()) return ids.get(0);
        }
        return null;
    }

    private String objectId(String body, String opField) {
        Map<String, Object> root = io.github.begdebekir.burp.common.MiniJson.asObject(
                io.github.begdebekir.burp.common.MiniJson.tryParse(body));
        Map<String, Object> data = root == null ? null : io.github.begdebekir.burp.common.MiniJson.asObject(root.get("data"));
        Map<String, Object> obj = data == null ? null : io.github.begdebekir.burp.common.MiniJson.asObject(data.get(opField));
        Object id = obj == null ? null : obj.get("id");
        return id == null ? null : String.valueOf(id);
    }

    // ------------------------------------------------------------------ table rows

    private void opRow(Schema.Operation op, String role, Access a, String noteText, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(role, rr);
        opTable.add(new Object[]{opN.incrementAndGet(), op.kind(), op.field().name(), role, a.toString(), noteText},
                colorFor(a, "mutation".equals(op.kind())), m);
        refreshStats();
    }

    private void fieldRow(String object, String field, String role, Access a, String noteText, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(role, rr);
        fieldTable.add(new Object[]{fieldN.incrementAndGet(), object, field, role, a.toString(), noteText},
                a == Access.ALLOWED ? ResultsTable.YELLOW : null, m);
        refreshStats();
    }

    private void idorRow(Schema.Operation op, String role, String id, Access a, String noteText, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(role, rr);
        Color c = noteText.contains("SAME object") || noteText.contains("DIFFERENT object") ? ResultsTable.RED : null;
        idorTable.add(new Object[]{idorN.incrementAndGet(), op.field().name(), role, Text.truncate(id, 60), a.toString(), noteText}, c, m);
        refreshStats();
    }

    private static Color colorFor(Access a, boolean mutation) {
        if (a != Access.ALLOWED) return null;
        return mutation ? ResultsTable.ORANGE : ResultsTable.YELLOW;
    }

    private void refreshStats() {
        Ui.later(() -> stats.setText("Operations: " + opN.get() + " | Fields: " + fieldN.get()
                + " | IDOR: " + idorN.get() + " | Findings: " + findings.get()));
    }

    // ------------------------------------------------------------------ issues

    private void reportIssue(HttpRequestResponse base, String name, String detailHtml, String remediationHtml,
                             AuditIssueSeverity severity, AuditIssueConfidence confidence, HttpRequestResponse... evidence) {
        if (!reportIssues.isSelected()) return;
        try {
            api.siteMap().add(Issues.issue(name, detailHtml, remediationHtml, BG, base, severity, confidence, evidence));
        } catch (Exception e) {
            // Community edition: scanner issues are unavailable; the tables still show the result.
        }
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    // ------------------------------------------------------------------ context menu

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            HttpRequestResponse target = null;
            for (HttpRequestResponse rr : sel) {
                if (rr != null && Schema.looksLikeGraphQL(rr.request().path(), rr.request().bodyToString())) { target = rr; break; }
            }
            if (target == null) return List.of();
            HttpRequestResponse chosen = target;
            JMenuItem item = new JMenuItem(NAME + ": build access matrix");
            item.addActionListener(e -> Workers.run(api, pool, () -> {
                HttpRequestResponse b = Net.ok(chosen) ? chosen : Net.send(api, chosen.request());
                if (b != null) build(b);
            }));
            return List.of(item);
        }
    }

    // ------------------------------------------------------------------ test seam

    /** Lowercased method name helper kept for symmetry with other extensions' tests. */
    static boolean isGraphQL(HttpRequest req) {
        return Schema.looksLikeGraphQL(req.path() == null ? "" : req.path().toLowerCase(Locale.ROOT), req.bodyToString());
    }
}
