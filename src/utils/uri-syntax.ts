/**
 * The `URI` of RFC 3986 §3, the form SPEC.md §6.6 gives an absolute URL: a scheme, `:` and a
 * hierarchical part, then an optional query and fragment, each written only in the characters the
 * RFC's grammar allows (§2). Such a string is never a relative reference (§4.2), and never holds
 * white space, a character outside ASCII, or a `%` that does not open two hexadecimal digits.
 *
 * The grammar decides syntax alone. A host it allows may name nothing a reader can reach, such as a
 * port past 65535 or an IPvFuture literal, and a read of it then fails as any read that cannot
 * reach its host fails; the URL is still one an entry may name. Pure: no parsing past the grammar.
 */

const UNRESERVED = 'A-Za-z0-9\\-._~';
const SUB_DELIMS = "!$&'()*+,;=";
const PCT_ENCODED = '%[0-9A-Fa-f]{2}';
const PCHAR = `(?:[${UNRESERVED}${SUB_DELIMS}:@]|${PCT_ENCODED})`;

const DEC_OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])';
const IPV4_ADDRESS = `${DEC_OCTET}\\.${DEC_OCTET}\\.${DEC_OCTET}\\.${DEC_OCTET}`;
const H16 = '[0-9A-Fa-f]{1,4}';
const LS32 = `(?:${H16}:${H16}|${IPV4_ADDRESS})`;
/** RFC 3986 §3.2.2 `IPv6address`, one alternative per line of its grammar. */
const IPV6_ADDRESS = [
  `(?:${H16}:){6}${LS32}`,
  `::(?:${H16}:){5}${LS32}`,
  `(?:${H16})?::(?:${H16}:){4}${LS32}`,
  `(?:(?:${H16}:){0,1}${H16})?::(?:${H16}:){3}${LS32}`,
  `(?:(?:${H16}:){0,2}${H16})?::(?:${H16}:){2}${LS32}`,
  `(?:(?:${H16}:){0,3}${H16})?::${H16}:${LS32}`,
  `(?:(?:${H16}:){0,4}${H16})?::${LS32}`,
  `(?:(?:${H16}:){0,5}${H16})?::${H16}`,
  `(?:(?:${H16}:){0,6}${H16})?::`,
].map((alternative) => `(?:${alternative})`).join('|');
const IPV_FUTURE = `v[0-9A-Fa-f]+\\.[${UNRESERVED}${SUB_DELIMS}:]+`;
const IP_LITERAL = `\\[(?:${IPV6_ADDRESS}|${IPV_FUTURE})\\]`;
/** `reg-name`, whose characters include every `IPv4address`, so the grammar needs no other alternative for one. */
const REG_NAME = `(?:[${UNRESERVED}${SUB_DELIMS}]|${PCT_ENCODED})*`;
const USERINFO = `(?:[${UNRESERVED}${SUB_DELIMS}:]|${PCT_ENCODED})*`;
const AUTHORITY = `(?:${USERINFO}@)?(?:${IP_LITERAL}|${REG_NAME})(?::[0-9]*)?`;

const SEGMENT = `${PCHAR}*`;
const SEGMENT_NZ = `${PCHAR}+`;
const PATH_ABEMPTY = `(?:/${SEGMENT})*`;
const PATH_ABSOLUTE = `/(?:${SEGMENT_NZ}(?:/${SEGMENT})*)?`;
const PATH_ROOTLESS = `${SEGMENT_NZ}(?:/${SEGMENT})*`;
const HIER_PART = `(?://${AUTHORITY}${PATH_ABEMPTY}|${PATH_ABSOLUTE}|${PATH_ROOTLESS}|)`;
const QUERY_OR_FRAGMENT = `(?:${PCHAR}|[/?])*`;
const SCHEME = '[A-Za-z][A-Za-z0-9+\\-.]*';

const URI = new RegExp(`^${SCHEME}:${HIER_PART}(?:\\?${QUERY_OR_FRAGMENT})?(?:#${QUERY_OR_FRAGMENT})?$`);

const FRAGMENT = new RegExp(`^${QUERY_OR_FRAGMENT}$`);

/** Whether `value` is a `fragment` as RFC 3986 §3.5 writes one, the part of a URI after its `#`. */
export function isFragment(value: string): boolean {
  return FRAGMENT.test(value);
}

/** Whether `value` is a `URI` as RFC 3986 §3 writes one, so an absolute URL as SPEC.md §6.6 reads one. */
export function isUri(value: string): boolean {
  return URI.test(value);
}
