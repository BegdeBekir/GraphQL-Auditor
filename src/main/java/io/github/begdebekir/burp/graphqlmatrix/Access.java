package io.github.begdebekir.burp.graphqlmatrix;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.List;
import java.util.Map;

/**
 * The verdict for one matrix cell: whether a role actually reached an operation or field.
 *
 * <p>GraphQL answers with HTTP 200 even when access is denied — the denial is an entry in the {@code errors} array
 * and/or a {@code null} in {@code data}. A cell is therefore {@link #ALLOWED} only when the requested field actually
 * returned <b>non-null</b> data; {@link #DENIED} when the data is absent and the server reported an error (or the
 * operation executed but returned nothing); and {@link #ERROR} when neither data nor an error could be read (a
 * network failure or a non-GraphQL response).</p>
 */
public enum Access {
    ALLOWED,
    DENIED,
    ERROR;

    public boolean allowed() { return this == ALLOWED; }

    /**
     * Classify a response body by looking up {@code path} inside {@code data}. {@code path} is the chain of keys from
     * {@code data} to the field whose value decides the verdict (e.g. {@code ["adminStats"]} for an operation, or
     * {@code ["user", "auditLog"]} for a field of an object query).
     */
    public static Access classify(String body, String... path) {
        if (body == null || body.isBlank()) return ERROR;
        Map<String, Object> root = MiniJson.asObject(MiniJson.tryParse(body));
        if (root == null) return ERROR;
        List<Object> errors = MiniJson.asList(root.get("errors"));
        boolean hasErrors = errors != null && !errors.isEmpty();
        boolean hasDataKey = root.containsKey("data");

        Object node = root.get("data");
        for (String key : path) {
            Map<String, Object> m = MiniJson.asObject(node);
            if (m == null || !m.containsKey(key)) { node = null; break; }
            node = m.get(key);
        }
        if (node != null) return ALLOWED;        // field returned real data
        if (hasErrors) return DENIED;            // null/absent data + an error (auth, forbidden, not found…)
        if (hasDataKey) return DENIED;           // executed, returned an explicit null
        return ERROR;                            // no data and no errors — not a usable GraphQL answer
    }
}
