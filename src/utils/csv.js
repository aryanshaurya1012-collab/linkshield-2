/**
 * Neutralize CSV formula injection (=, +, -, @, tab, CR) and quote per RFC 4180.
 */
export function sanitizeCsvCell(value) {
  const str = value == null ? '' : String(value);
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${neutralized.replace(/"/g, '""')}"`;
}
