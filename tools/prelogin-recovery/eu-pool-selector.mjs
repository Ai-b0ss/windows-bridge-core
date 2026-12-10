export const DEFAULT_HY2_ORDER = [
  'Hysteria 2 | Нидерланды',
  'Hysteria 2 | Германия',
  'Hysteria 2 | Польша',
  'Hysteria 2 | Австрия',
];

export const DEFAULT_FAST_EU_COUNTRIES = [
  'Польша',
  'Финляндия',
  'Великобритания',
  'Нидерланды',
  'Швеция',
  'Германия',
  'Франция',
  'Австрия',
  'Италия',
  'Норвегия',
];

export const DEFAULT_LEGACY_GRE_ORDER = [
  'DE-2', 'NL-1', 'FI-5', 'PL-1', 'GB-5', 'FR-1', 'AT-2',
  'DE-3', 'NL-4', 'FI-4', 'PL-4', 'GB-4', 'FR-4', 'AT-4',
];

export function normProxyName(name) {
  return String(name || '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function chooseEuPoolNodes(cfg, options = {}) {
  const hy2Order = options.hy2Order ?? DEFAULT_HY2_ORDER;
  const fastEuCountries = options.fastEuCountries ?? DEFAULT_FAST_EU_COUNTRIES;
  const legacyGreOrder = options.legacyGreOrder ?? DEFAULT_LEGACY_GRE_ORDER;
  const emergencyName = options.emergencyName ?? 'Hy2-RU';

  const all = (cfg?.proxies || []).filter((x) => x && typeof x.name === 'string');

  const hy2 = hy2Order
    .map((label) => all.find((p) => normProxyName(p.name).includes(label)))
    .filter(Boolean)
    .map((p) => p.name);

  const fastEu = fastEuCountries
    .map((country) =>
      all.find((p) => {
        const n = normProxyName(p.name);
        return (
          p.type === 'vless' &&
          n.includes('⚡ ' + country) &&
          !n.endsWith(' WS') &&
          !n.includes('Россия') &&
          !n.includes('Беларусь')
        );
      })
    )
    .filter(Boolean)
    .map((p) => p.name);

  const torrent = all.find(
    (p) => p.type === 'vless' && normProxyName(p.name).includes('Германия Torrent')
  )?.name;

  const legacyGre = legacyGreOrder
    .map((code) => all.find((p) => p.name.startsWith('🌐 Gre-' + code + ' ')))
    .filter(Boolean)
    .map((p) => p.name);

  const emergency = emergencyName
    ? all.find((p) => normProxyName(p.name) === emergencyName)?.name
    : undefined;

  return [...new Set([...hy2, ...fastEu, torrent, ...legacyGre, emergency].filter(Boolean))];
}

export function shouldRefreshLastGoodCache(profileOrigin, nodes, minNodes = 10) {
  return (
    profileOrigin === 'current' &&
    Array.isArray(nodes) &&
    nodes.length >= minNodes &&
    new Set(nodes).size === nodes.length
  );
}
