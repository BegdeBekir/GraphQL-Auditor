package io.github.begdebekir.burp.graphqlmatrix;

import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.begdebekir.burp.common.Net;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.PatternSyntaxException;

/**
 * One role (identity) in the access matrix: a set of header overrides and optional regex rewrite rules that turn the
 * seed GraphQL request into a request made as that role. The text format is the same {@code [name]} block format
 * WriteProof uses for identities — a {@code [name]} line starts a role, {@code Header: value} lines add header
 * overrides and {@code regex => replacement} lines rewrite the raw request. Lines before the first {@code [name]}
 * belong to a single default role called {@code role}.
 *
 * <p>The listed order is read as highest privilege first; the optional anonymous role (credentials stripped) is
 * always the lowest. "Highest first" lets the matrix flag an operation or field that a lower-privilege role reaches
 * in addition to a higher one.</p>
 */
public final class Role {
    public final String name;
    public final List<String[]> headers;   // {name, value}
    public final List<String[]> rules;      // {regex, replacement}
    public final boolean unauth;            // strip auth headers instead of replacing them

    public Role(String name, List<String[]> headers, List<String[]> rules, boolean unauth) {
        this.name = name;
        this.headers = headers;
        this.rules = rules;
        this.unauth = unauth;
    }

    /** Parse role blocks. A {@code [name]} line starts a new role; {@code Header: value} adds a header override;
     *  {@code regex => replacement} adds a rewrite rule; blank lines and {@code #} comments are ignored. */
    public static List<Role> parse(String text) {
        List<Role> out = new ArrayList<>();
        if (text == null) return out;
        String name = "role";
        List<String[]> headers = new ArrayList<>();
        List<String[]> rules = new ArrayList<>();
        boolean started = false;
        for (String raw : text.split("\r?\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("[") && line.endsWith("]")) {
                if (started) out.add(new Role(name, headers, rules, false));
                name = line.substring(1, line.length() - 1).trim();
                if (name.isEmpty()) name = "role";
                headers = new ArrayList<>();
                rules = new ArrayList<>();
                started = true;
                continue;
            }
            started = true;
            int arrow = line.indexOf("=>");
            if (arrow > 0 && line.indexOf(':') < 0) {
                rules.add(new String[]{line.substring(0, arrow).trim(), line.substring(arrow + 2).trim()});
                continue;
            }
            int colon = line.indexOf(':');
            if (colon > 0) headers.add(new String[]{line.substring(0, colon).trim(), line.substring(colon + 1).trim()});
        }
        if (started) out.add(new Role(name, headers, rules, false));
        return out;
    }

    /** Apply this role to the seed request: replace the named headers and run the rewrite rules. */
    public HttpRequest apply(HttpRequest seed, String stripHeaders) {
        if (unauth) return stripAuth(seed, stripHeaders);
        HttpRequest r = seed;
        for (String[] h : headers) r = Net.removeHeaderAll(r, h[0]).withAddedHeader(h[0], h[1]);
        if (!rules.isEmpty()) {
            String rawReq = r.toString();
            boolean changed = false;
            for (String[] rule : rules) {
                try {
                    String next = rawReq.replaceAll(rule[0], rule[1]);
                    if (!next.equals(rawReq)) { rawReq = next; changed = true; }
                } catch (PatternSyntaxException | IndexOutOfBoundsException ignored) {
                    // a bad rule is skipped
                }
            }
            if (changed) r = HttpRequest.httpRequest(r.httpService(), rawReq);
        }
        return r;
    }

    /** Strip common auth-carrying headers to build an unauthenticated variant. */
    public static HttpRequest stripAuth(HttpRequest seed, String headerList) {
        HttpRequest r = seed;
        if (headerList != null) {
            for (String n : headerList.split("\\s*,\\s*")) if (!n.isBlank()) r = Net.removeHeaderAll(r, n.trim());
        }
        return r;
    }

    public static Role anonymous() {
        return new Role("anonymous", List.of(), List.of(), true);
    }
}
