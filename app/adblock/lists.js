'use strict';
// Block categories and their lists (HaGeZi DNS blocklists, https://github.com/hagezi/dns-blocklists, GPL-3.0).
// "onlydomains" format: one domain per line; a domain also blocks all of its subdomains.
const H = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/';

const CATEGORIES = [
  // Ads: Strict (Pro++) also blocks Google's own ad servers; Balanced (Pro) leaves a few that ad and email links go through.
  { id: 'ads', name: 'Ads and trackers', desc: 'Ads, trackers, analytics and pop-ups in every browser, app and game.', on: true, lists: [H + 'pro.plus-onlydomains.txt'], balanced: [H + 'pro-onlydomains.txt'] },
  { id: 'threats', name: 'Malware, phishing and scams', desc: 'Fake login pages, scam shops, malware downloads, crypto miners and the servers spyware reports to.', on: true, lists: [H + 'tif.medium-onlydomains.txt'] },
  { id: 'telemetry', name: 'Windows and Apple tracking', desc: 'Usage reports Windows, Office and macOS send home. Updates and sign-in keep working.', on: false, lists: [H + 'native.winoffice-onlydomains.txt', H + 'native.apple-onlydomains.txt'] },
  { id: 'gambling', name: 'Gambling', desc: 'Betting and casino sites.', on: false, lists: [H + 'gambling.medium-onlydomains.txt'] },
  { id: 'adult', name: 'Adult content', desc: 'Porn and other adult sites.', on: false, lists: [H + 'nsfw-onlydomains.txt'] },
];

// Encrypted DNS used for everything that isn't blocked (DNS over HTTPS, so your provider can't see or change lookups).
const UPSTREAMS = [
  { id: 'quad9', name: 'Quad9', desc: 'Non-profit, Swiss privacy law, also blocks known malware', url: 'https://dns.quad9.net/dns-query', ip: ['9.9.9.9', '149.112.112.112'] },
  { id: 'cloudflare', name: 'Cloudflare', desc: 'Fastest in most places, no logs kept', url: 'https://cloudflare-dns.com/dns-query', ip: ['1.1.1.1', '1.0.0.1'] },
  { id: 'mullvad', name: 'Mullvad', desc: 'Privacy-focused, no logs', url: 'https://dns.mullvad.net/dns-query', ip: ['194.242.2.2'] },
  { id: 'google', name: 'Google', desc: 'Very reliable', url: 'https://dns.google/dns-query', ip: ['8.8.8.8', '8.8.4.4'] },
];

// Never blocked, whatever a list says: things that would make the internet look broken.
const NEVER_BLOCK = [
  'raw.githubusercontent.com', 'github.com', 'api.github.com', 'objects.githubusercontent.com', // list and app updates
  'msftconnecttest.com', 'msftncsi.com', 'captive.apple.com', 'connectivitycheck.gstatic.com', // "connected to the internet" checks
  'windowsupdate.com', 'update.microsoft.com', 'delivery.mp.microsoft.com', 'swscan.apple.com', 'mesu.apple.com',
  'dns.quad9.net', 'cloudflare-dns.com', 'dns.mullvad.net', 'dns.google',
];

// Answering "no such domain" for these tells browsers and Apple devices to stop sending DNS around the blocker.
const CANARY = ['use-application-dns.net', 'mask.icloud.com', 'mask-h2.icloud.com'];

const DEFAULT_CONFIG = { enabled: false, level: 'strict', categories: Object.fromEntries(CATEGORIES.map((c) => [c.id, c.on])), upstream: 'quad9', allow: [], block: [], pausedUntil: 0 };

const listsFor = (c, cfg) => (c.balanced && cfg && cfg.level === 'balanced' ? c.balanced : c.lists);

module.exports = { listsFor, CATEGORIES, UPSTREAMS, NEVER_BLOCK, CANARY, DEFAULT_CONFIG };
