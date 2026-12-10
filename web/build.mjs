// Builds the web panel into ../internal/webui/dist, which the Go binary embeds.
import * as esbuild from 'esbuild';
import { cpSync, mkdirSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const out = '../internal/webui/dist';
for (const f of existsSync(out) ? readdirSync(out) : []) if (f !== '.gitkeep') rmSync(join(out, f), { recursive: true, force: true });
mkdirSync(join(out, 'assets/js'), { recursive: true });

const pages = readdirSync('src/pages').filter(f => f.endsWith('.ts'));
await esbuild.build({
  entryPoints: pages.map(f => join('src/pages', f)),
  outdir: join(out, 'assets/js'),
  bundle: true, minify: true, format: 'iife', target: ['es2020'], legalComments: 'none',
  logLevel: 'warning',
});
for (const f of readdirSync('css')) cpSync(join('css', f), join(out, 'assets', f));
cpSync('static/logo.svg', join(out, 'assets/logo.svg'));
for (const icon of ['icon-192.png', 'icon-512.png']) {
  if (existsSync(join('static', icon))) cpSync(join('static', icon), join(out, 'assets', icon));
}
cpSync('node_modules/flag-icons/flags/4x3', join(out, 'assets/flags'), { recursive: true });
for (const f of readdirSync('pages')) cpSync(join('pages', f), join(out, f));
writeFileSync(join(out, '.gitkeep'), '');
console.log('web panel built:', pages.length, 'pages');
