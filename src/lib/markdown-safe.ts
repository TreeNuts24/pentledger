export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&" + "amp;")
    .replace(/</g, "&" + "lt;")
    .replace(/>/g, "&" + "gt;")
    .replace(/"/g, "&" + "quot;");
}

function inline(source: string): string {
  let text = source;
  text = text.replace(/`([^`]+)`/g, (_match, code: string) => `<code>${code}</code>`);
  text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/(^|[^*])\*([^*]+)\*/g, "$1<em>$2</em>");
  text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_match, label: string, href: string) => {
    if (!/^(https?:\/\/|mailto:)/i.test(href)) return label;
    return `<a href="${href}" rel="noopener noreferrer">${label}</a>`;
  });
  return text;
}

function renderPlain(escaped: string): string {
  const lines = escaped.split("\n");
  const blocks: string[] = [];
  let list: string[] = [];
  let kind: "ul" | "ol" | null = null;
  const flushList = () => {
    if (!list.length || !kind) return;
    blocks.push(`<${kind}>${list.map((item) => `<li>${inline(item)}</li>`).join("")}</${kind}>`);
    list = [];
    kind = null;
  };
  const pushItem = (next: "ul" | "ol", item: string) => {
    if (kind && kind !== next) flushList();
    kind = next;
    list.push(item);
  };
  for (const line of lines) {
    const heading = /^(#{1,4})\s+(.+)$/.exec(line);
    if (heading?.[1] && heading[2]) {
      flushList();
      const level = heading[1].length;
      blocks.push(`<h${level}>${inline(heading[2])}</h${level}>`);
      continue;
    }
    const ordered = /^\d+\.\s+(.+)$/.exec(line);
    if (ordered?.[1]) {
      pushItem("ol", ordered[1]);
      continue;
    }
    const item = /^[-*]\s+(.+)$/.exec(line);
    if (item?.[1]) {
      pushItem("ul", item[1]);
      continue;
    }
    flushList();
    if (line.trim() === "") continue;
    blocks.push(`<p>${inline(line)}</p>`);
  }
  flushList();
  return blocks.join("");
}

/** Render a small Markdown subset. Raw HTML is escaped and cannot execute. */
export function renderMarkdown(source: string): string {
  const text = source.replace(/\r\n/g, "\n");
  const chunks = text.split("```");
  let html = "";
  chunks.forEach((chunk, index) => {
    if (index % 2 === 1) {
      const nl = chunk.indexOf("\n");
      const body = nl === -1 ? chunk : chunk.slice(nl + 1);
      html += `<pre><code>${escapeHtml(body.replace(/\n$/, ""))}</code></pre>`;
      return;
    }
    html += renderPlain(escapeHtml(chunk));
  });
  return html;
}
