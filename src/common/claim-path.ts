const TOKEN = /\[\s*'([^']+)'\s*\]|\[\s*"([^"]+)"\s*\]|\[\s*(\*|\d+)\s*\]|([^.[\]]+)/g;

type Segment = { kind: 'key'; key: string } | { kind: 'wild' } | { kind: 'index'; index: number };

/**
 * Parser de un JSONPath reducido: `a.b.c`, `a.*.c`, `a[*]`, `a[0]`, `$.a` y claves con puntos o URLs
 * entre corchetes (`['https://ejemplo.test/roles']`).
 */
export function parseClaimPath(path: string): Segment[] {
  const trimmed = path.trim().replace(/^\$\.?/, '');
  const segments: Segment[] = [];
  for (const match of trimmed.matchAll(TOKEN)) {
    const quoted = match[1] ?? match[2];
    const bracket = match[3];
    const plain = match[4];
    if (quoted !== undefined) segments.push({ kind: 'key', key: quoted });
    else if (bracket === '*') segments.push({ kind: 'wild' });
    else if (bracket !== undefined) segments.push({ kind: 'index', index: Number(bracket) });
    else if (plain === '*') segments.push({ kind: 'wild' });
    else if (plain !== undefined) segments.push({ kind: 'key', key: plain });
  }
  return segments;
}

/** Evalúa la ruta sobre `source` y devuelve todos los valores `string` encontrados (aplana arrays). */
export function extractStrings(source: unknown, path: string): string[] {
  let current: unknown[] = [source];
  for (const segment of parseClaimPath(path)) {
    const next: unknown[] = [];
    for (const node of current) {
      if (segment.kind === 'key') {
        if (isRecord(node) && Object.hasOwn(node, segment.key)) next.push(node[segment.key]);
      } else if (segment.kind === 'index') {
        if (Array.isArray(node) && node[segment.index] !== undefined)
          next.push(node[segment.index]);
      } else if (Array.isArray(node)) {
        next.push(...node);
      } else if (isRecord(node)) {
        next.push(...Object.values(node));
      }
    }
    current = next;
  }
  const out: string[] = [];
  const collect = (value: unknown): void => {
    if (typeof value === 'string') out.push(value);
    else if (Array.isArray(value)) value.forEach(collect);
  };
  current.forEach(collect);
  return [...new Set(out)];
}

/** Primer valor escalar (string) de la ruta, o `undefined`. */
export function extractFirst(source: unknown, path: string): string | undefined {
  return extractStrings(source, path)[0];
}

export function extractBoolean(source: unknown, path: string): boolean | undefined {
  let current: unknown = source;
  for (const segment of parseClaimPath(path)) {
    if (segment.kind !== 'key' || !isRecord(current)) return undefined;
    current = current[segment.key];
  }
  if (typeof current === 'boolean') return current;
  if (current === 'true') return true;
  if (current === 'false') return false;
  return undefined;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
