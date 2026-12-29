// JSON with comments, as DNS app configurations and record data allow (`//` and `/* */`).

/** The text without comments (outside strings); newlines are kept. A port of `util::strip_comments`. */
export function stripJsonComments(text: string): string {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      out += c;
      if (c === "\\") out += text[++i] ?? "";
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') {
      inString = true;
      out += c;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      if (i < text.length) out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i++;
    } else {
      out += c;
    }
  }
  return out;
}

/** The parsed text; `{}` for empty text, `undefined` when it is not valid JSON. */
export function parseJsonc(text: string): unknown | undefined {
  const clean = stripJsonComments(text.replace(/^\uFEFF/, "")).trim();
  if (clean === "") return {};
  try {
    return JSON.parse(clean);
  } catch {
    return undefined;
  }
}

/** Whether the text has a comment (a form would drop it when saving). */
export function hasComments(text: string): boolean {
  return stripJsonComments(text) !== text;
}
