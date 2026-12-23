import type { CorpusDocument, GopherNode } from "./types.js";

export class GopherDirectory {
  constructor(private root: GopherNode, private docs: Map<string, CorpusDocument>) {}

  node(path: string): GopherNode | null {
    const clean = path.replace(/^\/+|\/+$/g, "");
    if (!clean) return this.root;
    const parts = clean.split("/");
    let cur: GopherNode | undefined = this.root;
    for (const part of parts) {
      cur = cur?.children?.find((c) => c.name === part || c.path === clean || c.path.endsWith("/" + part));
      if (!cur) {
        return this.findByPath(this.root, clean);
      }
    }
    return cur || this.findByPath(this.root, clean);
  }

  private findByPath(node: GopherNode, path: string): GopherNode | null {
    if (node.path === path) return node;
    for (const child of node.children || []) {
      const hit = this.findByPath(child, path);
      if (hit) return hit;
    }
    return null;
  }

  list(path = ""): { path: string; menus: Array<{ name: string; path: string }>; documents: CorpusDocument[] } {
    const node = this.node(path) || this.root;
    const menus = (node.children || []).map((c) => ({ name: c.name, path: c.path }));
    const documents = (node.documents || []).map((id) => this.docs.get(id)).filter((d): d is CorpusDocument => Boolean(d));
    return { path: node.path, menus, documents };
  }

  route(query: string): { path: string; score: number } | null {
    const q = query.toLowerCase();
    let best: { path: string; score: number } | null = null;
    const walk = (node: GopherNode) => {
      const hay = `${node.name} ${node.path}`.toLowerCase();
      let score = 0;
      for (const tok of q.split(/\s+/)) if (tok && hay.includes(tok)) score += 1;
      if (score && (!best || score > best.score)) best = { path: node.path, score };
      for (const child of node.children || []) walk(child);
    };
    walk(this.root);
    return best;
  }
}
