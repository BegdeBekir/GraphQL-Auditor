package io.github.begdebekir.burp.graphqlauditor;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Pure GraphQL logic: detection, introspection parsing and query generation. */
public final class Gql {
    private Gql() {}

    public static final String INTROSPECTION = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } "
            + "types { kind name description fields(includeDeprecated: true) { name args { name type { ...TypeRef } defaultValue } type { ...TypeRef } } "
            + "inputFields { name type { ...TypeRef } } enumValues(includeDeprecated: true) { name } } } } "
            + "fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }";

    /** Does this request look like a GraphQL call? */
    public static boolean looksLikeGraphQL(String path, String body) {
        String p = path == null ? "" : path.toLowerCase(Locale.ROOT);
        if (p.contains("graphql") || p.contains("/gql") || p.contains("graphiql")) return true;
        if (body == null || body.isBlank()) return p.contains("query=") && (p.contains("%7b") || p.contains("{"));
        Object o = MiniJson.tryParse(body);
        if (o instanceof List<?> l && !l.isEmpty()) o = l.get(0);
        Map<String, Object> m = MiniJson.asObject(o);
        if (m == null) return false;
        Object q = m.get("query");
        return q instanceof String s && (s.contains("{") || s.trim().startsWith("query") || s.trim().startsWith("mutation"));
    }

    public static String body(String query) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("query", query);
        return MiniJson.compact(m);
    }

    public static String body(String query, Map<String, Object> variables, String opName) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("query", query);
        if (opName != null) m.put("operationName", opName);
        if (variables != null && !variables.isEmpty()) m.put("variables", variables);
        return MiniJson.compact(m);
    }

    public static String batch(String query, int n) {
        List<Object> l = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("query", query);
            l.add(m);
        }
        return MiniJson.compact(l);
    }

    public static String aliases(int n) {
        StringBuilder sb = new StringBuilder("query {");
        for (int i = 0; i < n; i++) sb.append(" a").append(i).append(":__typename");
        return sb.append(" }").toString();
    }

    /** Introspection answered with a real schema. */
    public static boolean introspectionWorks(String responseBody) {
        Map<String, Object> m = MiniJson.asObject(MiniJson.tryParse(responseBody));
        if (m == null) return responseBody != null && responseBody.contains("\"__schema\"") && responseBody.contains("queryType");
        Map<String, Object> data = MiniJson.asObject(m.get("data"));
        return data != null && MiniJson.asObject(data.get("__schema")) != null;
    }

    /** Common locations of GraphQL endpoints and in-browser IDEs. */
    public static final List<String> DISCOVERY_PATHS = List.of(
            "/graphql", "/api/graphql", "/graphql/api", "/v1/graphql", "/v2/graphql", "/api/v1/graphql", "/api/v2/graphql", "/graphql/v1",
            "/gql", "/api/gql", "/query", "/api/query", "/graphql.php", "/graphql/graphql", "/admin/graphql", "/internal/graphql",
            "/hasura/v1/graphql", "/v1/api/graphql", "/graph", "/api/graph", "/graphiql", "/graphiql.php", "/playground", "/graphql/playground",
            "/graphql/console", "/altair", "/explorer", "/voyager", "/subscriptions", "/api/subscriptions");

    private static final java.util.regex.Pattern GQL_ERROR = java.util.regex.Pattern.compile(
            "(?is)\"errors\"\\s*:\\s*\\[\\s*\\{\\s*\"message\"|must provide (a )?query string|GraphQL (operations|requests?) must|"
                    + "Syntax Error: |Cannot query field|query (is )?missing|POST body missing|no query (string )?(was )?(present|provided)");

    private static final java.util.regex.Pattern IDE = java.util.regex.Pattern.compile(
            "(?i)graphiql|graphql[- ]playground|GraphQLPlayground|altair-graphql|altair_graphql|graphql-voyager|apollo sandbox|embeddable-sandbox|EmbeddedSandbox");

    /** Does the response come from a GraphQL server (a __typename answer or a GraphQL-style error)? */
    public static boolean answersGraphQL(String responseBody) {
        if (responseBody == null || responseBody.isEmpty()) return false;
        return typenameWorks(responseBody) || GQL_ERROR.matcher(responseBody).find();
    }

    /** Name of an exposed in-browser GraphQL IDE in an HTML page, or null. */
    public static String ide(String html) {
        if (html == null) return null;
        java.util.regex.Matcher m = IDE.matcher(html);
        if (!m.find()) return null;
        String s = m.group().toLowerCase(Locale.ROOT);
        if (s.contains("graphiql")) return "GraphiQL";
        if (s.contains("playground")) return "GraphQL Playground";
        if (s.contains("altair")) return "Altair";
        if (s.contains("voyager")) return "GraphQL Voyager";
        return "Apollo Sandbox";
    }

    public static boolean typenameWorks(String responseBody) {
        return responseBody != null && responseBody.replace(" ", "").contains("\"__typename\":\"");
    }

    /**
     * Misspelled field names for the suggestion probe. Servers only suggest names that are close to a real field, so the
     * first fields of the observed query are misspelled (last letter dropped) before falling back to common names.
     */
    public static List<String> typoProbes(String body, String urlQuery) {
        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        Object parsed = MiniJson.tryParse(body == null ? "" : body);
        if (parsed instanceof List<?> l && !l.isEmpty()) parsed = l.get(0);
        Map<String, Object> m = MiniJson.asObject(parsed);
        String q;
        if (m != null && m.get("query") instanceof String s) q = s;
        else {
            q = (body == null ? "" : body) + "&" + (urlQuery == null ? "" : urlQuery);
            try { q = java.net.URLDecoder.decode(q, java.nio.charset.StandardCharsets.UTF_8); } catch (IllegalArgumentException ignored) { }
        }
        java.util.regex.Matcher fm = java.util.regex.Pattern.compile("[{(,]\\s*(?:\\w+\\s*:\\s*)?([A-Za-z_]\\w{2,})").matcher(q);
        while (fm.find() && out.size() < 2) {
            String f = fm.group(1);
            if (f.startsWith("__") || f.equals("query") || f.equals("mutation")) continue;
            out.add(f.substring(0, f.length() - 1));
        }
        for (String f : List.of("usr", "nam", "emai", "__typenam")) { if (out.size() >= 5) break; out.add(f); }
        return new java.util.ArrayList<>(out);
    }

    public static boolean suggestions(String responseBody) {
        return responseBody != null && responseBody.matches("(?s).*Did you mean.*");
    }

    /** Batch of n operations answered as an array of n results. */
    public static boolean batchWorks(String responseBody, int n) {
        List<Object> l = MiniJson.asList(MiniJson.tryParse(responseBody));
        return l != null && l.size() == n;
    }

    public static int aliasCount(String responseBody) {
        Map<String, Object> m = MiniJson.asObject(MiniJson.tryParse(responseBody));
        if (m == null) return 0;
        Map<String, Object> data = MiniJson.asObject(m.get("data"));
        return data == null ? 0 : data.size();
    }

    // -------------------------------------------------------------- schema

    public record TypeRef(String kind, String name, TypeRef ofType) {
        public String named() {
            return name != null ? name : ofType == null ? "?" : ofType.named();
        }

        public String sdl() {
            if (kind == null) return "?";
            return switch (kind) {
                case "NON_NULL" -> (ofType == null ? "?" : ofType.sdl()) + "!";
                case "LIST" -> "[" + (ofType == null ? "?" : ofType.sdl()) + "]";
                default -> name == null ? "?" : name;
            };
        }

        public String baseKind() {
            return (kind.equals("NON_NULL") || kind.equals("LIST")) && ofType != null ? ofType.baseKind() : kind;
        }
    }

    public record Arg(String name, TypeRef type) {}

    public record Field(String name, List<Arg> args, TypeRef type) {}

    public record Type(String kind, String name, List<Field> fields, List<Arg> inputFields, List<String> enumValues) {}

    public record Schema(String queryType, String mutationType, Map<String, Type> types) {}

    public record Operation(String kind, Field field) {
        public String label() {
            List<String> a = new ArrayList<>();
            for (Arg x : field.args()) a.add(x.name() + ": " + x.type().sdl());
            return kind + " " + field.name() + (a.isEmpty() ? "" : "(" + String.join(", ", a) + ")") + ": " + field.type().sdl();
        }
    }

    public static Schema parse(String introspectionResponse) {
        Map<String, Object> root = MiniJson.asObject(MiniJson.tryParse(introspectionResponse));
        if (root == null) return null;
        Map<String, Object> data = MiniJson.asObject(root.get("data"));
        Map<String, Object> s = data == null ? null : MiniJson.asObject(data.get("__schema"));
        if (s == null) return null;
        Map<String, Type> types = new LinkedHashMap<>();
        List<Object> tl = MiniJson.asList(s.get("types"));
        if (tl != null) {
            for (Object o : tl) {
                Map<String, Object> t = MiniJson.asObject(o);
                if (t == null || t.get("name") == null) continue;
                List<Field> fields = new ArrayList<>();
                List<Object> fl = MiniJson.asList(t.get("fields"));
                if (fl != null) for (Object f : fl) fields.add(field(MiniJson.asObject(f)));
                List<Arg> inputs = new ArrayList<>();
                List<Object> il = MiniJson.asList(t.get("inputFields"));
                if (il != null) for (Object f : il) inputs.add(arg(MiniJson.asObject(f)));
                List<String> enums = new ArrayList<>();
                List<Object> el = MiniJson.asList(t.get("enumValues"));
                if (el != null) for (Object e : el) enums.add(String.valueOf(MiniJson.asObject(e).get("name")));
                types.put(String.valueOf(t.get("name")), new Type(String.valueOf(t.get("kind")), String.valueOf(t.get("name")), fields, inputs, enums));
            }
        }
        return new Schema(name(s.get("queryType")), name(s.get("mutationType")), types);
    }

    private static String name(Object o) {
        Map<String, Object> m = MiniJson.asObject(o);
        return m == null || m.get("name") == null ? null : String.valueOf(m.get("name"));
    }

    private static Field field(Map<String, Object> f) {
        List<Arg> args = new ArrayList<>();
        List<Object> al = MiniJson.asList(f.get("args"));
        if (al != null) for (Object a : al) args.add(arg(MiniJson.asObject(a)));
        return new Field(String.valueOf(f.get("name")), args, ref(MiniJson.asObject(f.get("type"))));
    }

    private static Arg arg(Map<String, Object> a) {
        return new Arg(String.valueOf(a.get("name")), ref(MiniJson.asObject(a.get("type"))));
    }

    private static TypeRef ref(Map<String, Object> t) {
        if (t == null) return null;
        Object n = t.get("name");
        return new TypeRef(String.valueOf(t.get("kind")), n == null ? null : String.valueOf(n), ref(MiniJson.asObject(t.get("ofType"))));
    }

    public static List<Operation> operations(Schema s) {
        List<Operation> out = new ArrayList<>();
        if (s == null) return out;
        Type q = s.queryType() == null ? null : s.types().get(s.queryType());
        if (q != null) for (Field f : q.fields()) out.add(new Operation("query", f));
        Type m = s.mutationType() == null ? null : s.types().get(s.mutationType());
        if (m != null) for (Field f : m.fields()) out.add(new Operation("mutation", f));
        return out;
    }

    /** Ready-to-send query for one operation, with variables and a scalar selection set. */
    public static String generate(Schema s, Operation op, Map<String, Object> variablesOut) {
        StringBuilder vars = new StringBuilder();
        StringBuilder args = new StringBuilder();
        for (Arg a : op.field().args()) {
            if (vars.length() > 0) { vars.append(", "); args.append(", "); }
            vars.append('$').append(a.name()).append(": ").append(a.type().sdl());
            args.append(a.name()).append(": $").append(a.name());
            variablesOut.put(a.name(), sample(s, a.type(), 0));
        }
        String opName = Character.toUpperCase(op.field().name().charAt(0)) + op.field().name().substring(1);
        return op.kind() + " " + opName + (vars.length() > 0 ? "(" + vars + ")" : "") + " { " + op.field().name()
                + (args.length() > 0 ? "(" + args + ")" : "") + selection(s, op.field().type(), 0) + " }";
    }

    static String selection(Schema s, TypeRef t, int depth) {
        if (t == null) return "";
        String k = t.baseKind();
        if (!k.equals("OBJECT") && !k.equals("INTERFACE") && !k.equals("UNION")) return "";
        Type type = s.types().get(t.named());
        if (type == null || type.fields().isEmpty()) return " { __typename }";
        List<String> parts = new ArrayList<>();
        for (Field f : type.fields()) {
            String fk = f.type().baseKind();
            boolean requiredArgs = f.args().stream().anyMatch(a -> a.type().kind().equals("NON_NULL"));
            if (requiredArgs) continue;
            if (fk.equals("SCALAR") || fk.equals("ENUM")) parts.add(f.name());
            else if (depth < 1) {
                String sub = selection(s, f.type(), depth + 1);
                if (!sub.isEmpty() && !sub.equals(" { __typename }")) parts.add(f.name() + sub);
            }
            if (parts.size() >= 25) break;
        }
        if (parts.isEmpty()) parts.add("__typename");
        return " { " + String.join(" ", parts) + " }";
    }

    static Object sample(Schema s, TypeRef t, int depth) {
        if (t == null) return null;
        if (t.kind().equals("NON_NULL")) return sample(s, t.ofType(), depth);
        if (t.kind().equals("LIST")) {
            List<Object> l = new ArrayList<>();
            l.add(sample(s, t.ofType(), depth));
            return l;
        }
        String n = t.name() == null ? "" : t.name();
        switch (n) {
            case "Int", "Long": return 1L;
            case "Float": return 1.0;
            case "Boolean": return Boolean.TRUE;
            case "ID": return "1";
            case "String": return "test";
            default: break;
        }
        Type type = s.types().get(n);
        if (type == null) return "test";
        if (type.kind().equals("ENUM")) return type.enumValues().isEmpty() ? "" : type.enumValues().get(0);
        if (type.kind().equals("INPUT_OBJECT") && depth < 3) {
            Map<String, Object> m = new LinkedHashMap<>();
            for (Arg f : type.inputFields()) m.put(f.name(), sample(s, f.type(), depth + 1));
            return m;
        }
        return "test";
    }

    // ------------------------------------------------ denial of service probes

    /** The same field repeated n times (no aliases): servers without a cost limit resolve every copy. */
    public static String fieldDuplication(int n) {
        return "query{" + "__typename ".repeat(n) + "}";
    }

    /** One field carrying n unknown directives: vulnerable servers produce one validation error per directive. */
    public static String directives(int n) {
        return "query{__typename" + " @raider".repeat(n) + "}";
    }

    /** Number of entries in the response's errors array (0 when there is none). */
    public static int errorCount(String responseBody) {
        Map<String, Object> root = MiniJson.asObject(MiniJson.tryParse(responseBody));
        List<Object> errors = root == null ? null : MiniJson.asList(root.get("errors"));
        return errors == null ? 0 : errors.size();
    }

    /** True when data.{field} is present and not null. */
    public static boolean hasData(String responseBody, String field) {
        Map<String, Object> root = MiniJson.asObject(MiniJson.tryParse(responseBody));
        Map<String, Object> data = root == null ? null : MiniJson.asObject(root.get("data"));
        return data != null && data.get(field) != null;
    }

    /**
     * A query nested {@code depth} levels through a cycle in the schema (e.g. users → friends → friends …), or null when the
     * schema has no reachable cycle. Accepted at depth 10+ means there is no depth limit: exponential work for the server.
     */
    public static String deepQuery(Schema s, int depth) {
        Type q = s == null || s.queryType() == null ? null : s.types().get(s.queryType());
        if (q == null) return null;
        for (Field root : q.fields()) {
            if (root.args().stream().anyMatch(a -> a.type().kind().equals("NON_NULL"))) continue;
            String start = objectName(s, root.type());
            if (start == null) continue;
            List<String> cycle = cycleFrom(s, start);
            if (cycle == null) continue;
            StringBuilder open = new StringBuilder("query{" + root.name());
            int levels = 0;
            for (int i = 0; levels < depth; i = (i + 1) % cycle.size(), levels++) open.append('{').append(cycle.get(i));
            return open.append("{__typename}").append("}".repeat(levels)).append('}').toString();
        }
        return null;
    }

    private static String objectName(Schema s, TypeRef t) {
        if (t == null || !t.baseKind().equals("OBJECT")) return null;
        return t.named();
    }

    /** Field names leading from type {@code start} back to itself (length 1 or 2), or null. */
    private static List<String> cycleFrom(Schema s, String start) {
        Type t = s.types().get(start);
        if (t == null) return null;
        for (Field f : t.fields()) {
            if (f.args().stream().anyMatch(a -> a.type().kind().equals("NON_NULL"))) continue;
            String next = objectName(s, f.type());
            if (next == null) continue;
            if (next.equals(start)) return List.of(f.name());
            Type n = s.types().get(next);
            if (n == null) continue;
            for (Field g : n.fields()) {
                if (g.args().stream().anyMatch(a -> a.type().kind().equals("NON_NULL"))) continue;
                if (start.equals(objectName(s, g.type()))) return List.of(f.name(), g.name());
            }
        }
        return null;
    }

    /** Field names that hint at sensitive data or dangerous actions. */
    public static List<String> interesting(Schema s) {
        List<String> out = new ArrayList<>();
        for (Operation op : operations(s)) {
            String n = op.field().name().toLowerCase(Locale.ROOT);
            if (n.matches(".*(admin|debug|internal|delete|remove|update.*(role|user|password|email)|reset|token|secret|password|"
                    + "impersonat|sudo|exec|upload|import|export|config|setting|flag|grant|permission|role|user[s]?$|all.*user|system).*")) {
                out.add(op.label());
            }
        }
        return out;
    }

    /** Database / back-end error signatures that leak through GraphQL "errors" when an argument breaks a query. */
    static final Map<String, java.util.regex.Pattern> DB_ERRORS = new java.util.LinkedHashMap<>();

    static {
        DB_ERRORS.put("MySQL / MariaDB", java.util.regex.Pattern.compile("(?i)you have an error in your sql syntax|mysql_fetch|mariadb server version|SQLSTATE\\[42000\\]"));
        DB_ERRORS.put("PostgreSQL", java.util.regex.Pattern.compile("(?i)syntax error at or near|unterminated quoted string at or near|pg_query\\(|PSQLException"));
        DB_ERRORS.put("Microsoft SQL Server", java.util.regex.Pattern.compile("(?i)unclosed quotation mark after the character string|incorrect syntax near|SqlException"));
        DB_ERRORS.put("Oracle", java.util.regex.Pattern.compile("ORA-0(0933|1756|0923)|quoted string not properly terminated"));
        DB_ERRORS.put("SQLite", java.util.regex.Pattern.compile("(?i)SQLITE_ERROR|sqlite3\\.OperationalError|unrecognized token:"));
        DB_ERRORS.put("Generic SQL", java.util.regex.Pattern.compile("(?i)SequelizeDatabaseError|QueryFailedError|PrismaClientKnownRequestError|org\\.hibernate\\.|SQLSyntaxErrorException"));
        DB_ERRORS.put("MongoDB", java.util.regex.Pattern.compile("(?i)MongoServerError|MongoError|\\$where|BSONTypeError|CastError: Cast to ObjectId failed"));
    }

    /** Back-end engine whose error signature is in body but not in the baseline; null when none. */
    public static String dbError(String body, String baseline) {
        if (body == null) return null;
        for (Map.Entry<String, java.util.regex.Pattern> e : DB_ERRORS.entrySet())
            if (e.getValue().matcher(body).find() && (baseline == null || !e.getValue().matcher(baseline).find())) return e.getKey();
        return null;
    }

    /** Offsets [start, end) of the contents of string literals in a GraphQL document (block strings are skipped). */
    public static List<int[]> stringLiterals(String query) {
        List<int[]> out = new ArrayList<>();
        if (query == null) return out;
        int i = 0;
        while (i < query.length()) {
            char c = query.charAt(i);
            if (c == '#') { while (i < query.length() && query.charAt(i) != '\n') i++; continue; }
            if (query.startsWith("\"\"\"", i)) { int e = query.indexOf("\"\"\"", i + 3); i = e < 0 ? query.length() : e + 3; continue; }
            if (c == '"') {
                int start = i + 1, j = start;
                while (j < query.length() && query.charAt(j) != '"') j += query.charAt(j) == '\\' ? 2 : 1;
                if (j <= query.length()) out.add(new int[]{start, Math.min(j, query.length())});
                i = j + 1;
                continue;
            }
            i++;
        }
        return out;
    }
}
