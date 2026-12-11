package io.github.begdebekir.burp.graphqlmatrix;

import io.github.begdebekir.burp.test.T;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Offline unit tests of the pure logic: role parsing, the ALLOWED/DENIED/ERROR classifier (the core "200 is not
 * allowed" rule), schema parsing / operation and field enumeration, query generation, representative-object and
 * by-id selection, and Relay global-id decoding. Request-level behaviour is covered by the end-to-end test.
 */
public final class SelfTest {

    static final String SCHEMA = """
            {"data":{"__schema":{
              "queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
              "types":[
                {"kind":"OBJECT","name":"Query","fields":[
                  {"name":"me","args":[],"type":{"kind":"OBJECT","name":"User","ofType":null}},
                  {"name":"users","args":[],"type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"User","ofType":null}}},
                  {"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],
                   "type":{"kind":"OBJECT","name":"User","ofType":null}},
                  {"name":"node","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],
                   "type":{"kind":"OBJECT","name":"User","ofType":null}},
                  {"name":"adminStats","args":[],"type":{"kind":"OBJECT","name":"AdminStats","ofType":null}}
                ],"inputFields":null,"enumValues":null},
                {"kind":"OBJECT","name":"Mutation","fields":[
                  {"name":"deleteUser","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}}}],
                   "type":{"kind":"OBJECT","name":"User","ofType":null}}
                ],"inputFields":null,"enumValues":null},
                {"kind":"OBJECT","name":"User","fields":[
                  {"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID","ofType":null}},
                  {"name":"name","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}},
                  {"name":"email","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}},
                  {"name":"role","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}},
                  {"name":"auditLog","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}}
                ],"inputFields":null,"enumValues":null},
                {"kind":"OBJECT","name":"AdminStats","fields":[
                  {"name":"count","args":[],"type":{"kind":"SCALAR","name":"Int","ofType":null}}
                ],"inputFields":null,"enumValues":null}
              ]}}}
            """;

    public static void main(String[] args) {
        roleParsing();
        classifier();
        schema();
        relay();
        T.done();
    }

    // ---------------------------------------------------------------- roles

    static void roleParsing() {
        List<Role> one = Role.parse("Cookie: session=abc\n");
        T.eq("single role defaults to 'role'", "role", one.get(0).name);
        T.eq("single role header count", 1, one.get(0).headers.size());
        T.check("single role is not unauth", !one.get(0).unauth);

        List<Role> multi = Role.parse("# roles, highest first\n[admin]\nCookie: session=a\n[user]\nCookie: session=u\ntenant=1 => tenant=2\n");
        T.eq("two roles parsed", 2, multi.size());
        T.eq("first role name (highest priv)", "admin", multi.get(0).name);
        T.eq("second role name", "user", multi.get(1).name);
        T.eq("second role rewrite rule parsed", 1, multi.get(1).rules.size());
        T.eq("rule regex", "tenant=1", multi.get(1).rules.get(0)[0]);
        T.eq("rule replacement", "tenant=2", multi.get(1).rules.get(0)[1]);
        T.check("a colon line is a header, not a rule", multi.get(0).headers.size() == 1 && multi.get(0).rules.isEmpty());
        T.check("blank/comment text yields no roles", Role.parse("# only a comment\n\n").isEmpty());

        Role anon = Role.anonymous();
        T.check("anonymous role is unauth", anon.unauth);
        T.eq("anonymous role name", "anonymous", anon.name);
    }

    // ---------------------------------------------------------------- classifier

    static void classifier() {
        T.eq("non-null data at path = ALLOWED", Access.ALLOWED,
                Access.classify("{\"data\":{\"adminStats\":{\"count\":42}}}", "adminStats"));
        T.eq("200 with errors array = DENIED (status is not trusted)", Access.DENIED,
                Access.classify("{\"data\":{\"adminStats\":null},\"errors\":[{\"message\":\"forbidden\"}]}", "adminStats"));
        T.eq("null data with no error = DENIED (executed, nothing returned)", Access.DENIED,
                Access.classify("{\"data\":{\"adminStats\":null}}", "adminStats"));
        T.eq("errors only, no data key = DENIED", Access.DENIED,
                Access.classify("{\"errors\":[{\"message\":\"must be authenticated\"}]}", "adminStats"));
        T.eq("non-JSON body = ERROR", Access.ERROR, Access.classify("<html>502 Bad Gateway</html>", "adminStats"));
        T.eq("empty body = ERROR", Access.ERROR, Access.classify("", "adminStats"));
        T.eq("nested field path ALLOWED", Access.ALLOWED,
                Access.classify("{\"data\":{\"user\":{\"auditLog\":\"xyz\"}}}", "user", "auditLog"));
        T.eq("nested field null + error = DENIED", Access.DENIED,
                Access.classify("{\"data\":{\"user\":{\"auditLog\":null}},\"errors\":[{\"message\":\"admin only\"}]}", "user", "auditLog"));
        T.eq("object itself null (owner check) = DENIED", Access.DENIED,
                Access.classify("{\"data\":{\"user\":null},\"errors\":[{\"message\":\"forbidden\"}]}", "user", "auditLog"));
        T.check("allowed() helper", Access.ALLOWED.allowed() && !Access.DENIED.allowed() && !Access.ERROR.allowed());
    }

    // ---------------------------------------------------------------- schema

    static void schema() {
        T.check("path detection", Schema.looksLikeGraphQL("/api/graphql", ""));
        T.check("body detection", Schema.looksLikeGraphQL("/api", "{\"query\":\"query { me { id } }\"}"));
        T.check("plain JSON is not GraphQL", !Schema.looksLikeGraphQL("/api/users", "{\"name\":\"x\"}"));
        T.check("introspection works", Schema.introspectionWorks(SCHEMA));
        T.check("introspection blocked", !Schema.introspectionWorks("{\"errors\":[{\"message\":\"disabled\"}]}"));

        Schema.Schema0 s = Schema.parse(SCHEMA);
        T.check("schema parsed", s != null);
        T.eq("types parsed", 4, s.types().size());

        List<Schema.Operation> ops = Schema.operations(s);
        T.eq("operations enumerated (5 query + 1 mutation)", 6, ops.size());
        T.check("queries only excludes the mutation", Schema.queries(s).stream().noneMatch(o -> o.kind().equals("mutation")));
        T.eq("by-id lookup label", "query user(id: ID!): User",
                ops.stream().filter(o -> o.field().name().equals("user")).findFirst().orElseThrow().label());

        // generate(): full query with variables for a by-id operation
        Map<String, Object> vars = new LinkedHashMap<>();
        String q = Schema.generate(s, ops.stream().filter(o -> o.field().name().equals("user")).findFirst().orElseThrow(), vars);
        T.eq("generated by-id query", "query User($id: ID!) { user(id: $id) { id name email role auditLog } }", q);
        T.eq("id variable sampled", "1", vars.get("id"));

        // representative object query prefers the by-id lookup (user) over me / node, never a list
        Schema.Operation rep = Schema.representativeObjectQuery(s);
        T.check("representative chosen", rep != null);
        T.check("representative is a direct-object by-id query", rep.field().name().equals("user") || rep.field().name().equals("node"));
        T.eq("representative object type", "User", rep.field().type().named());

        // scalar fields of the object (no __typename, no fields needing required args)
        List<String> names = Schema.scalarFields(s, "User").stream().map(Schema.Field::name).toList();
        T.check("scalar fields include auditLog", names.contains("auditLog"));
        T.check("scalar fields include name/email/role/id", names.containsAll(List.of("id", "name", "email", "role")));

        // single-field query: requests exactly one field, with the id literal substituted
        String sfq = Schema.singleFieldQuery(s, rep, "auditLog", "VXNlcjox");
        T.check("single-field query selects only auditLog", sfq.contains("auditLog") && !sfq.contains("email"));
        T.check("single-field query carries the id literal", sfq.contains("\"VXNlcjox\""));

        // by-id object query selection (node preferred)
        Schema.Operation byId = Schema.byIdObjectQuery(s, "node");
        T.eq("by-id query prefers node", "node", byId.field().name());
        String isq = Schema.idSelectionQuery(s, byId, "VXNlcjoy");
        T.check("id-selection query addresses node by id", isq.contains("node(id: \"VXNlcjoy\")"));
        T.check("id-selection query selects id", isq.contains("id"));
    }

    // ---------------------------------------------------------------- Relay ids

    static void relay() {
        String raw = Schema.encode("User", 1);
        T.eq("encode User:1", "VXNlcjox", raw);
        Schema.RelayId id = Schema.decode(raw);
        T.check("decode round-trips", id != null && id.type().equals("User") && id.num() == 1);
        T.eq("increment encodes the next id", Schema.encode("User", 2), id.incremented());
        T.check("plain text is not a Relay id", Schema.decode("aGVsbG8gd29ybGQ=") == null);     // "hello world"
        T.check("non-base64 is not a Relay id", Schema.decode("not*base64*") == null);
        String noNumber = java.util.Base64.getEncoder().encodeToString("User:".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        T.check("missing number is not a Relay id", Schema.decode(noNumber) == null);

        String body = "{\"data\":{\"users\":[{\"id\":\"" + Schema.encode("User", 1) + "\"},{\"id\":\"" + Schema.encode("User", 2) + "\"}]}}";
        List<Schema.RelayId> ids = Schema.relayIds(body);
        T.eq("two Relay ids harvested from a response", 2, ids.size());
        T.check("harvested ids decode to User:1 and User:2",
                ids.get(0).num() == 1 && ids.get(1).num() == 2 && ids.get(0).type().equals("User"));
        T.check("response with no Relay ids yields none",
                Schema.relayIds("{\"data\":{\"adminStats\":{\"count\":42}}}").isEmpty());
    }
}
