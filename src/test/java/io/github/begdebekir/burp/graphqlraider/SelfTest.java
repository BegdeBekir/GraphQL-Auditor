package io.github.begdebekir.burp.graphqlraider;

import io.github.begdebekir.burp.common.MiniJson;
import io.github.begdebekir.burp.test.T;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class SelfTest {
    static final String SCHEMA = """
            {"data":{"__schema":{
              "queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"subscriptionType":null,
              "types":[
                {"kind":"OBJECT","name":"Query","fields":[
                  {"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"ID","ofType":null}},"defaultValue":null}],
                   "type":{"kind":"OBJECT","name":"User","ofType":null}},
                  {"name":"allUsers","args":[],"type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"User","ofType":null}}}
                ],"inputFields":null,"enumValues":null},
                {"kind":"OBJECT","name":"Mutation","fields":[
                  {"name":"updateUserRole","args":[{"name":"input","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"INPUT_OBJECT","name":"RoleInput","ofType":null}},"defaultValue":null}],
                   "type":{"kind":"OBJECT","name":"User","ofType":null}}
                ],"inputFields":null,"enumValues":null},
                {"kind":"OBJECT","name":"User","fields":[
                  {"name":"id","args":[],"type":{"kind":"SCALAR","name":"ID","ofType":null}},
                  {"name":"email","args":[],"type":{"kind":"SCALAR","name":"String","ofType":null}},
                  {"name":"role","args":[],"type":{"kind":"ENUM","name":"Role","ofType":null}},
                  {"name":"friends","args":[],"type":{"kind":"LIST","name":null,"ofType":{"kind":"OBJECT","name":"User","ofType":null}}}
                ],"inputFields":null,"enumValues":null},
                {"kind":"INPUT_OBJECT","name":"RoleInput","fields":null,"inputFields":[
                  {"name":"userId","type":{"kind":"SCALAR","name":"ID","ofType":null}},
                  {"name":"role","type":{"kind":"ENUM","name":"Role","ofType":null}}],"enumValues":null},
                {"kind":"ENUM","name":"Role","fields":null,"inputFields":null,"enumValues":[{"name":"USER"},{"name":"ADMIN"}]}
              ]}}}
            """;

    public static void main(String[] args) {
        T.check("path detection", Gql.looksLikeGraphQL("/api/graphql", ""));
        T.check("body detection", Gql.looksLikeGraphQL("/api", "{\"query\":\"query { me { id } }\"}"));
        T.check("batched body detection", Gql.looksLikeGraphQL("/api", "[{\"query\":\"{ me { id } }\"}]"));
        T.check("normal JSON is not GraphQL", !Gql.looksLikeGraphQL("/api/users", "{\"name\":\"x\"}"));

        T.check("introspection works", Gql.introspectionWorks(SCHEMA));
        T.check("introspection blocked", !Gql.introspectionWorks("{\"errors\":[{\"message\":\"introspection disabled\"}]}"));
        T.check("suggestions", Gql.suggestions("{\"errors\":[{\"message\":\"Cannot query field '__typenam'. Did you mean '__typename'?\"}]}"));
        T.check("batch", Gql.batchWorks("[{\"data\":{}},{\"data\":{}},{\"data\":{}}]", 3));
        T.eq("alias count", 3, Gql.aliasCount("{\"data\":{\"a0\":\"Query\",\"a1\":\"Query\",\"a2\":\"Query\"}}"));
        T.check("typename", Gql.typenameWorks("{\"data\":{\"__typename\":\"Query\"}}"));
        T.check("aliases query", Gql.aliases(3).equals("query { a0:__typename a1:__typename a2:__typename }"));
        T.check("batch body parses", MiniJson.asList(MiniJson.tryParse(Gql.batch("{a}", 2))).size() == 2);

        Gql.Schema s = Gql.parse(SCHEMA);
        T.check("schema parsed", s != null);
        T.eq("types", 5, s.types().size());
        List<Gql.Operation> ops = Gql.operations(s);
        T.eq("operations", 3, ops.size());
        T.eq("label", "query user(id: ID!): User", ops.get(0).label());

        Map<String, Object> vars = new LinkedHashMap<>();
        String q = Gql.generate(s, ops.get(0), vars);
        T.eq("generated query", "query User($id: ID!) { user(id: $id) { id email role friends { id email role } } }", q);
        T.eq("variable sample", "1", vars.get("id"));

        vars.clear();
        String m = Gql.generate(s, ops.get(2), vars);
        T.check("mutation generated", m.startsWith("mutation UpdateUserRole($input: RoleInput!)"));
        T.eq("input object sample", "{\"userId\":\"1\",\"role\":\"USER\"}", MiniJson.compact(vars.get("input")));
        T.check("interesting operations flagged", Gql.interesting(s).stream().anyMatch(x -> x.contains("updateUserRole")));
        T.check("allUsers flagged", Gql.interesting(s).stream().anyMatch(x -> x.contains("allUsers")));
        List<String> typos = Gql.typoProbes("{\"query\":\"{ product(id: 1) { title price } }\"}", null);
        T.check("typo probes from observed query", typos.get(0).equals("produc") && typos.get(1).equals("titl"));
        T.check("typo probes fall back to common fields", Gql.typoProbes("", null).contains("usr"));
        T.check("typo probes from GET query string", Gql.typoProbes(null, "query=%7Bviewer%7Blogin%7D%7D").contains("viewe"));
        T.check("typo probes skip introspection fields", Gql.typoProbes("{\"query\":\"{__schema{types{name}}}\"}", null).stream().noneMatch(x -> x.startsWith("__sch")));
        T.check("discovery: __typename answer", Gql.answersGraphQL("{\"data\":{\"__typename\":\"Query\"}}"));
        T.check("discovery: GraphQL error shape", Gql.answersGraphQL("{\"errors\":[{\"message\":\"Must provide query string.\"}]}"));
        T.check("discovery: express-graphql GET error", Gql.answersGraphQL("Must provide query string."));
        T.check("discovery: plain 404 page is not GraphQL", !Gql.answersGraphQL("<html><h1>Not Found</h1></html>"));
        T.check("discovery: generic JSON error is not GraphQL", !Gql.answersGraphQL("{\"error\":\"not found\",\"status\":404}"));
        T.eq("IDE: GraphiQL", "GraphiQL", Gql.ide("<div id=\"graphiql\">Loading...</div><script src=\"graphiql.min.js\">"));
        T.eq("IDE: Playground", "GraphQL Playground", Gql.ide("<title>GraphQL Playground</title>"));
        T.check("IDE: none", Gql.ide("<html>welcome</html>") == null);
        T.check("discovery paths include common ones", Gql.DISCOVERY_PATHS.contains("/graphql") && Gql.DISCOVERY_PATHS.contains("/api/graphql"));
        // DoS helpers
        T.eq("field duplication repeats the field", 500, Gql.fieldDuplication(500).split("__typename", -1).length - 1);
        T.check("directive overloading carries the directives", Gql.directives(3).equals("query{__typename @raider @raider @raider}"));
        T.eq("error count", 2, Gql.errorCount("{\"errors\":[{\"message\":\"a\"},{\"message\":\"b\"}]}"));
        T.eq("no errors", 0, Gql.errorCount("{\"data\":{\"__typename\":\"Query\"}}"));
        T.check("hasData true", Gql.hasData("{\"data\":{\"users\":[]}}", "users"));
        T.check("hasData false for null", !Gql.hasData("{\"data\":{\"user\":null}}", "user"));
        Gql.TypeRef userRef = new Gql.TypeRef("OBJECT", "User", null);
        Gql.TypeRef usersRef = new Gql.TypeRef("LIST", null, userRef);
        Gql.Type query = new Gql.Type("OBJECT", "Query", List.of(new Gql.Field("users", List.of(), usersRef)), List.of(), List.of());
        Gql.Type user = new Gql.Type("OBJECT", "User", List.of(new Gql.Field("name", List.of(), new Gql.TypeRef("SCALAR", "String", null)),
                new Gql.Field("friends", List.of(), usersRef)), List.of(), List.of());
        Map<String, Gql.Type> types = new LinkedHashMap<>();
        types.put("Query", query);
        types.put("User", user);
        String deep = Gql.deepQuery(new Gql.Schema("Query", null, types), 4);
        T.eq("deep query through the friends cycle", "query{users{friends{friends{friends{friends{__typename}}}}}}", deep);
        Map<String, Gql.Type> acyclic = new LinkedHashMap<>();
        acyclic.put("Query", query);
        acyclic.put("User", new Gql.Type("OBJECT", "User", List.of(new Gql.Field("name", List.of(), new Gql.TypeRef("SCALAR", "String", null))), List.of(), List.of()));
        T.check("no cycle = no deep query", Gql.deepQuery(new Gql.Schema("Query", null, acyclic), 4) == null);
        T.done();
    }
}
