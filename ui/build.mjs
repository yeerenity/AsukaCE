import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const outHtmlPath = path.join(rootDir, 'ce_agent', 'panel.html');

const bundleResult = await esbuild.build({
  entryPoints: [path.join(__dirname, 'src', 'app.js')],
  bundle: true,
  minify: true,
  format: 'iife',
  target: ['es2020'],
  write: false,
  legalComments: 'none',
});

const jsCode = bundleResult.outputFiles[0].text;
const cssCode = fs.readFileSync(path.join(__dirname, 'src', 'styles.css'), 'utf8');
const template = fs.readFileSync(path.join(__dirname, 'src', 'template.html'), 'utf8');

// Avoid literal </script> closing tags inside inlined JS
const safeJs = jsCode.replace(/<\/script/gi, '<\\/script');

const html = template
  .replace('/*__INLINE_CSS__*/', () => cssCode)
  .replace('/*__INLINE_JS__*/', () => safeJs);

fs.writeFileSync(outHtmlPath, html, 'utf8');
const sizeKb = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
console.log(`Built ${outHtmlPath} (${sizeKb} KB)`);
