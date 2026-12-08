/**
 * Minimal next-intl translator mock supporting `{name}` interpolation and
 * single-branch `{count, plural, =1 {...} other {...}}` templates.
 */
export function createTranslator(messages: Record<string, string>) {
  return (key: string, values?: Record<string, unknown>): string => {
    const template = messages[key] ?? key;
    const plural = template.match(/^\{(\w+), plural, =1 \{(.*?)\} other \{(.*?)\}\}$/);
    if (plural) {
      const count = values?.[plural[1]];
      const branch = count === 1 ? plural[2] : plural[3];
      return branch.replace(/#/g, String(count ?? ""));
    }
    return template.replace(/\{(\w+)\}/g, (_, name: string) => String(values?.[name] ?? `{${name}}`));
  };
}
