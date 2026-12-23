export class PrefixTrie {
  private root: TrieNode = { children: new Map(), terminal: false, weight: 0 };

  insert(phrase: string, weight = 1): void {
    const text = phrase.toLowerCase().trim();
    if (!text) return;
    let node = this.root;
    for (const ch of text) {
      if (!node.children.has(ch)) node.children.set(ch, { children: new Map(), terminal: false, weight: 0 });
      node = node.children.get(ch)!;
    }
    node.terminal = true;
    node.weight += weight;
    node.phrase = text;
  }

  complete(prefix: string, limit = 8): string[] {
    const p = prefix.toLowerCase();
    let node = this.root;
    for (const ch of p) {
      const next = node.children.get(ch);
      if (!next) return [];
      node = next;
    }
    const out: Array<{ phrase: string; weight: number }> = [];
    const walk = (n: TrieNode) => {
      if (n.terminal && n.phrase) out.push({ phrase: n.phrase, weight: n.weight });
      for (const child of n.children.values()) walk(child);
    };
    walk(node);
    return out.sort((a, b) => b.weight - a.weight || a.phrase.localeCompare(b.phrase)).slice(0, limit).map((x) => x.phrase);
  }
}

interface TrieNode {
  children: Map<string, TrieNode>;
  terminal: boolean;
  weight: number;
  phrase?: string;
}

export class NgramPredictor {
  private bigrams = new Map<string, Map<string, number>>();

  observe(tokens: string[]): void {
    for (let i = 0; i < tokens.length - 1; i++) {
      const a = tokens[i];
      const b = tokens[i + 1];
      if (!this.bigrams.has(a)) this.bigrams.set(a, new Map());
      const m = this.bigrams.get(a)!;
      m.set(b, (m.get(b) || 0) + 1);
    }
  }

  next(token: string, limit = 5): string[] {
    const m = this.bigrams.get(token.toLowerCase());
    if (!m) return [];
    return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit).map(([w]) => w);
  }

  expand(query: string): string[] {
    const toks = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
    if (!toks.length) return [];
    const last = toks[toks.length - 1];
    return this.next(last).map((n) => `${query.trim()} ${n}`);
  }
}
