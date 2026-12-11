package io.github.begdebekir.burp.graphqlmatrix;

import io.github.begdebekir.burp.common.MiniJson;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure GraphQL logic for the access matrix: endpoint detection, introspection, schema parsing, enumeration of
 * operations and object fields, query generation, and Relay global-id decoding. No Montoya or Swing types are used
 * here so the whole file is exercised by the offline {@code SelfTest}.
 *
 * <p>The schema model is intentionally the same shape the previous GraphQL-Auditor extension used, so a server's
 * introspection response is parsed identically; the query/CSRF/batching machinery of that tool is dropped — only
 * what access-control testing needs (operation and field enumeration, query generation, Relay ids) is kept.</p>
 */
public final class Schema {
    private Schema() {}

    /** Standard introspection query (schema types, their fields and argument/return type references). */
    public static final String INTROSPECTION =
            "query IntrospectionQuery { __schema { queryType { name } mutationType { name } "
            + "types { kind name fields(includeDeprecated: true) { name args { name type { ...TypeRef } } type { ...TypeRef } } "
            + "inputFields { name type { ...TypeRef } } enumValues(includeDeprecated: true) { name } } } } "
            + "fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }";

    // ------------------------------------------------------------------ detection

    /** Does this request look like a GraphQL call (so the matrix action is offered)? */
    public static boolean looksLikeGraphQL(String path, String body) {
        String p = path == null ? "" : path.toLowerCase(Locale.ROOT);
        if (p.contains("graphql") || p.contains("/gql") || p.contains("graphiql")) return true;
        if (body == null || body.isBlank()) return false;
        Object o = MiniJson.tryParse(body);
        if (o instanceof List<?> l && !l.isEmpty()) o = l.get(0);
        Map<String, Object> m = MiniJson.asObject(o);
        if (m == null) return false;
        Object q = m.get("query");
        return q instanceof String s && (s.contains("{") || s.trim().startsWith("query") || s.trim().startsWith("mutation"));
    }

    /** Introspection answered with a real schema. */
    public static boolean introspectionWorks(String responseBody) {
        Map<String, Object> m = MiniJson.asObject(MiniJson.tryParse(responseBody));
        if (m == null) return false;
        Map<String, Object> data = MiniJson.asObject(m.get("data"));
        return data != null && MiniJson.asObject(data.get("__schema")) != null;
    }

    // ------------------------------------------------------------------ request bodies

    public static String body(String query) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("query", query);
        return MiniJson.compact(m);
    }

    public static String body(String query, Map<String, Object> variables) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("query", query);
        if (variables != null && !variables.isEmpty()) m.put("variables", variables);
        return MiniJson.compact(m);
    }

    // ------------------------------------------------------------------ schema model

    public record TypeRef(String kind, String name, TypeRef ofType) {
        public String named() {
            return name != null ? name : ofType == null ? "?" : ofType.named();
        }

        public String sdl() {
            if (kind == null) return name == null ? "?" : name;
            return switch (kind) {
                case "NON_NULL" -> (ofType == null ? "?" : ofType.sdl()) + "!";
                case "LIST" -> "[" + (ofType == null ? "?" : ofType.sdl()) + "]";
                default -> name == null ? "?" : name;
            };
        }

        public String baseKind() {
            return (("NON_NULL".equals(kind) || "LIST".equals(kind)) && ofType != null) ? ofType.baseKind() : kind;
        }

        public boolean required() {
            return "NON_NULL".equals(kind);
        }
    }

    public record Arg(String name, TypeRef type) {}

    public record Field(String name, List<Arg> args, TypeRef type) {}

    public record Type(String kind, String name, List<Field> fields, List<Arg> inputFields, List<String> enumValues) {}

    public record Schema0(String queryType, String mutationType, Map<String, Type> types) {}

    public record Operation(String kind, Field field) {
        public String label() {
            List<String> a = new ArrayList<>();
            for (Arg x : field.args()) a.add(x.name() + ": " + x.type().sdl());
            return kind + " " + field.name() + (a.isEmpty() ? "" : "(" + String.join(", ", a) + ")") + ": " + field.type().sdl();
        }
    }

    public static Schema0 parse(String introspectionResponse) {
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
                if (el != null) for (Object e : el) {
                    Map<String, Object> em = MiniJson.asObject(e);
                    if (em != null && em.get("name") != null) enums.add(String.valueOf(em.get("name")));
                }
                types.put(String.valueOf(t.get("name")),
                        new Type(String.valueOf(t.get("kind")), String.valueOf(t.get("name")), fields, inputs, enums));
            }
        }
        return new Schema0(name(s.get("queryType")), name(s.get("mutationType")), types);
    }

    private static String name(Object o) {
        Map<String, Object> m = MiniJson.asObject(o);
        return m == null || m.get("name") == null ? null : String.valueOf(m.get("name"));
    }

    private static Field field(Map<String, Object> f) {
        if (f == null) return new Field("?", List.of(), null);
        List<Arg> args = new ArrayList<>();
        List<Object> al = MiniJson.asList(f.get("args"));
        if (al != null) for (Object a : al) args.add(arg(MiniJson.asObject(a)));
        return new Field(String.valueOf(f.get("name")), args, ref(MiniJson.asObject(f.get("type"))));
    }

    private static Arg arg(Map<String, Object> a) {
        if (a == null) return new Arg("?", null);
        return new Arg(String.valueOf(a.get("name")), ref(MiniJson.asObject(a.get("type"))));
    }

    private static TypeRef ref(Map<String, Object> t) {
        if (t == null) return null;
        Object n = t.get("name");
        return new TypeRef(t.get("kind") == null ? null : String.valueOf(t.get("kind")),
                n == null ? null : String.valueOf(n), ref(MiniJson.asObject(t.get("ofType"))));
    }

    // ------------------------------------------------------------------ enumeration

    public static List<Operation> operations(Schema0 s) {
        List<Operation> out = new ArrayList<>();
        if (s == null) return out;
        Type q = s.queryType() == null ? null : s.types().get(s.queryType());
        if (q != null) for (Field f : q.fields()) if (!f.name().startsWith("__")) out.add(new Operation("query", f));
        Type m = s.mutationType() == null ? null : s.types().get(s.mutationType());
        if (m != null) for (Field f : m.fields()) if (!f.name().startsWith("__")) out.add(new Operation("mutation", f));
        return out;
    }

    public static List<Operation> queries(Schema0 s) {
        List<Operation> out = new ArrayList<>();
        for (Operation op : operations(s)) if ("query".equals(op.kind())) out.add(op);
        return out;
    }

    /** True if the base type of {@code t} is an object/interface with selectable fields. */
    public static boolean isObject(Schema0 s, TypeRef t) {
        if (t == null) return false;
        String k = t.baseKind();
        if (!"OBJECT".equals(k) && !"INTERFACE".equals(k)) return false;
        Type type = s.types().get(t.named());
        return type != null && !type.fields().isEmpty();
    }

    /** Scalar/enum fields of {@code objectType} that take no required arguments (safe to request on their own). */
    public static List<Field> scalarFields(Schema0 s, String objectType) {
        List<Field> out = new ArrayList<>();
        Type type = s == null ? null : s.types().get(objectType);
        if (type == null) return out;
        for (Field f : type.fields()) {
            if (f.name().startsWith("__")) continue;
            if (f.args().stream().anyMatch(a -> a.type() != null && a.type().required())) continue;
            String k = f.type() == null ? "" : f.type().baseKind();
            if ("SCALAR".equals(k) || "ENUM".equals(k)) out.add(f);
        }
        return out;
    }

    /**
     * Pick a representative object query to drive the field-level matrix: a query field returning an OBJECT with
     * scalar fields, preferring a by-id lookup (one scalar argument) because those are typically reachable by more
     * roles and are also the Relay/IDOR targets, then no-argument queries. Operations whose arguments are not plain
     * scalars are skipped (they cannot be filled with a simple literal). Returns null when none is suitable.
     */
    public static Operation representativeObjectQuery(Schema0 s) {
        Operation best = null;
        int bestRank = Integer.MAX_VALUE;
        for (Operation op : queries(s)) {
            TypeRef rt = op.field().type();
            if (rt == null || !"OBJECT".equals(rt.baseKind())) continue; // direct object only (not a list)
            if (!isObject(s, rt)) continue;
            if (!allArgsScalar(op.field())) continue;
            if (scalarFields(s, rt.named()).isEmpty()) continue;
            long required = op.field().args().stream().filter(a -> a.type() != null && a.type().required()).count();
            int rank;
            if (op.field().args().size() == 1 && required == 1) rank = 0;      // by-id lookup
            else if (op.field().args().isEmpty()) rank = 1;                     // me / viewer
            else rank = 2;
            if (rank < bestRank) { bestRank = rank; best = op; }
        }
        return best;
    }

    /** A read query field taking exactly one id-like scalar argument and returning an object (an IDOR target). */
    public static Operation byIdObjectQuery(Schema0 s, String preferredName) {
        Operation fallback = null;
        for (Operation op : queries(s)) {
            TypeRef rt = op.field().type();
            if (rt == null || !"OBJECT".equals(rt.baseKind()) || !isObject(s, rt)) continue;
            if (op.field().args().size() != 1) continue;
            Arg a = op.field().args().get(0);
            if (a.type() == null) continue;
            String base = a.type().baseKind();
            if (!"SCALAR".equals(base)) continue;
            if (preferredName != null && preferredName.equalsIgnoreCase(op.field().name())) return op;
            if (fallback == null) fallback = op;
        }
        return fallback;
    }

    private static boolean allArgsScalar(Field f) {
        for (Arg a : f.args()) {
            if (a.type() == null) return false;
            String k = a.type().baseKind();
            if (!"SCALAR".equals(k) && !"ENUM".equals(k)) return false;
        }
        return true;
    }

    // ------------------------------------------------------------------ query generation

    /** Full query/mutation for an operation (scalar selection set), with variables filled from samples. */
    public static String generate(Schema0 s, Operation op, Map<String, Object> variablesOut) {
        StringBuilder vars = new StringBuilder();
        StringBuilder args = new StringBuilder();
        for (Arg a : op.field().args()) {
            if (a.type() == null) continue;
            if (vars.length() > 0) { vars.append(", "); args.append(", "); }
            vars.append('$').append(a.name()).append(": ").append(a.type().sdl());
            args.append(a.name()).append(": $").append(a.name());
            variablesOut.put(a.name(), sample(s, a.type(), 0));
        }
        String opName = Character.toUpperCase(op.field().name().charAt(0)) + op.field().name().substring(1);
        return op.kind() + " " + opName + (vars.length() > 0 ? "(" + vars + ")" : "") + " { " + op.field().name()
                + (args.length() > 0 ? "(" + args + ")" : "") + selection(s, op.field().type(), 0) + " }";
    }

    /** A query that requests a single scalar {@code fieldName} of {@code op}'s object, with {@code idLiteral}
     *  substituted for its id-like argument (other scalar args filled with samples rendered as literals). */
    public static String singleFieldQuery(Schema0 s, Operation op, String fieldName, String idLiteral) {
        return "query { " + op.field().name() + argLiterals(s, op.field(), idLiteral) + " { " + fieldName + " } }";
    }

    /** A query that requests a small identifying selection of {@code op}'s object (id + first scalar). */
    public static String idSelectionQuery(Schema0 s, Operation op, String idLiteral) {
        List<Field> fs = scalarFields(s, op.field().type().named());
        StringBuilder sel = new StringBuilder();
        for (Field f : fs) { if (sel.length() > 0) sel.append(' '); sel.append(f.name()); if (sel.length() > 40) break; }
        if (sel.length() == 0) sel.append("__typename");
        return "query { " + op.field().name() + argLiterals(s, op.field(), idLiteral) + " { " + sel + " } }";
    }

    private static String argLiterals(Schema0 s, Field f, String idLiteral) {
        if (f.args().isEmpty()) return "";
        List<String> parts = new ArrayList<>();
        for (Arg a : f.args()) {
            if (a.type() == null) continue;
            boolean idLike = idLiteral != null && (a.name().toLowerCase(Locale.ROOT).contains("id")
                    || "ID".equals(a.type().named()));
            String lit = idLike ? jsonLiteral(idLiteral) : literal(sample(s, a.type(), 0));
            parts.add(a.name() + ": " + lit);
        }
        return parts.isEmpty() ? "" : "(" + String.join(", ", parts) + ")";
    }

    private static String jsonLiteral(String raw) {
        return MiniJson.quote(raw);
    }

    private static String literal(Object sample) {
        if (sample == null) return "null";
        if (sample instanceof Number || sample instanceof Boolean) return String.valueOf(sample);
        return MiniJson.quote(String.valueOf(sample));
    }

    static String selection(Schema0 s, TypeRef t, int depth) {
        if (t == null) return "";
        String k = t.baseKind();
        if (!"OBJECT".equals(k) && !"INTERFACE".equals(k) && !"UNION".equals(k)) return "";
        Type type = s.types().get(t.named());
        if (type == null || type.fields().isEmpty()) return " { __typename }";
        List<String> parts = new ArrayList<>();
        for (Field f : type.fields()) {
            if (f.name().startsWith("__")) continue;
            if (f.args().stream().anyMatch(a -> a.type() != null && a.type().required())) continue;
            String fk = f.type() == null ? "" : f.type().baseKind();
            if ("SCALAR".equals(fk) || "ENUM".equals(fk)) parts.add(f.name());
            else if (depth < 1) {
                String sub = selection(s, f.type(), depth + 1);
                if (!sub.isEmpty() && !sub.equals(" { __typename }")) parts.add(f.name() + sub);
            }
            if (parts.size() >= 25) break;
        }
        if (parts.isEmpty()) parts.add("__typename");
        return " { " + String.join(" ", parts) + " }";
    }

    static Object sample(Schema0 s, TypeRef t, int depth) {
        if (t == null) return "1";
        if ("NON_NULL".equals(t.kind())) return sample(s, t.ofType(), depth);
        if ("LIST".equals(t.kind())) {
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
        Type type = s == null ? null : s.types().get(n);
        if (type == null) return "1";
        if ("ENUM".equals(type.kind())) return type.enumValues().isEmpty() ? "" : type.enumValues().get(0);
        if ("INPUT_OBJECT".equals(type.kind()) && depth < 3) {
            Map<String, Object> m = new LinkedHashMap<>();
            for (Arg f : type.inputFields()) m.put(f.name(), sample(s, f.type(), depth + 1));
            return m;
        }
        return "1";
    }

    // ------------------------------------------------------------------ Relay global ids

    /** A decoded Relay global id of the form {@code Type:number}. */
    public record RelayId(String raw, String type, long num) {
        public String incremented() {
            return encode(type, num + 1);
        }
    }

    /** base64("Type:number"). */
    public static String encode(String type, long num) {
        return Base64.getEncoder().encodeToString((type + ":" + num).getBytes(StandardCharsets.UTF_8));
    }

    /** Decode a single base64 token to a Relay id, or null when it is not {@code Type:number}. */
    public static RelayId decode(String token) {
        if (token == null || token.length() < 4) return null;
        byte[] dec;
        try {
            dec = Base64.getDecoder().decode(token);
        } catch (IllegalArgumentException e) {
            try { dec = Base64.getUrlDecoder().decode(token); } catch (IllegalArgumentException e2) { return null; }
        }
        String plain = new String(dec, StandardCharsets.UTF_8);
        int colon = plain.indexOf(':');
        if (colon <= 0 || colon == plain.length() - 1) return null;
        String type = plain.substring(0, colon);
        String rest = plain.substring(colon + 1);
        if (!type.matches("[A-Za-z_][A-Za-z0-9_]*")) return null;
        if (!rest.matches("\\d{1,18}")) return null;
        return new RelayId(token, type, Long.parseLong(rest));
    }

    /** Distinct Relay global ids found among the quoted string values of a JSON response body, first seen first. */
    public static List<RelayId> relayIds(String body) {
        List<RelayId> out = new ArrayList<>();
        if (body == null) return out;
        java.util.LinkedHashSet<String> seen = new java.util.LinkedHashSet<>();
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"([A-Za-z0-9+/_=-]{8,})\"").matcher(body);
        while (m.find()) {
            String tok = m.group(1);
            if (!seen.add(tok)) continue;
            RelayId id = decode(tok);
            if (id != null) out.add(id);
        }
        return out;
    }
}
