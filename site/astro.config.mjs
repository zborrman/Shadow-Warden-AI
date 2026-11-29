// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';
import { fileURLToPath } from 'node:url';
import { ROUTES, TRANSLATED, localePath } from './i18n/engine.mjs';
import { publishLocales } from './i18n/translate.mjs';

const SITE = 'https://shadow-warden-ai.com';

// i18n phase 2 (docs/i18n-plan.md): FR/DE/ES/IT copies of the seller routes are
// written from the built English pages, after the build, by i18n/translate.mjs.
const i18nPages = {
  name: 'sw-i18n-pages',
  hooks: {
    'astro:build:done': ({ dir, logger }) => {
      const { written } = publishLocales(fileURLToPath(dir));
      logger.info(`${written.length} translated pages`);
    },
  },
};

export default defineConfig({
  site: SITE,
  // Astro 7 changed the default to 'jsx', which drops the single space between
  // inline elements that sit on separate source lines. 75 of 77 pages lost
  // spaces between adjacent links and labels under that default. `true` is the
  // Astro 6 behaviour: lossless, HTML-aware compression.
  compressHTML: true,
  integrations: [
    sitemap({
      // The translated copies are written after the build, so the sitemap is told.
      customPages: TRANSLATED.flatMap((l) => ROUTES.map((r) => SITE + localePath(l, r))),
      // vercel.json sets trailingSlash: false, so `/x/` answers 308 -> `/x`.
      // Every URL in the sitemap carried the slash, i.e. every entry was a
      // redirect. Emit the canonical form (the layouts' rel=canonical already
      // strips it); the site root keeps its slash.
      serialize(item) {
        const u = new URL(item.url);
        if (u.pathname.length > 1 && u.pathname.endsWith('/')) {
          u.pathname = u.pathname.slice(0, -1);
          item.url = u.toString();
        }
        return item;
      },
    }),
    i18nPages,
  ],
  vite: {
    plugins: [tailwindcss()],
  },
});
