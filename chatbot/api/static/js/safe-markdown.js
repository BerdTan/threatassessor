/**
 * safeMarkdown(text) -> HTML string. Report markdown contains text from user diagrams and LLM
 * output (IoPC T5.003), so raw HTML is escaped and only http(s)/mailto/relative/# links survive.
 * Use this instead of marked.parse() anywhere the result goes to innerHTML.
 */
(function (root) {
    const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    const okUrl = u => !u || /^(https?:|mailto:|#|\/|\.\/|\.\.\/)/i.test(u.trim()) || !/^[a-z][a-z0-9+.-]*:/i.test(u.trim());

    function safeMarkdown(text, markedLib) {
        const m = markedLib || root.marked;
        if (!m) return '<pre style="white-space: pre-wrap;">' + esc(text) + '</pre>';
        const r = new m.Renderer();
        r.html = h => esc(typeof h === 'string' ? h : h.text);
        r.link = function (href, title, body) {
            if (!okUrl(href)) return body;
            return '<a href="' + esc(href) + '"' + (title ? ' title="' + esc(title) + '"' : '') +
                ' rel="noopener noreferrer">' + body + '</a>';
        };
        r.image = function (href, title, alt) {
            return okUrl(href) ? '<img src="' + esc(href) + '" alt="' + esc(alt) + '">' : esc(alt);
        };
        return m.parse(String(text), { renderer: r });
    }
    root.safeMarkdown = safeMarkdown;
    if (typeof module !== 'undefined') module.exports = safeMarkdown;
})(typeof window !== 'undefined' ? window : globalThis);
