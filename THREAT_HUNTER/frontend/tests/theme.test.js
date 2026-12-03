import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const css = await readFile(resolve(here, '../src/styles.css'), 'utf8');
const ui = await readFile(resolve(here, '../src/ui.jsx'), 'utf8');

test('Theme 1 palette tokens are defined centrally', () => {
  for (const color of ['#101B2D', '#1C3045', '#0E9F86', '#42CFC0', '#E5A64B', '#F1F5F9', '#A8B6C8']) {
    assert.ok(css.includes(color), `missing theme color ${color}`);
  }
});

test('severity styles distinguish low, medium, high and critical', () => {
  for (const level of ['low', 'medium', 'high', 'critical']) {
    assert.ok(css.includes(`.level-${level}`), `missing ${level} severity style`);
  }
  assert.match(ui, /Critical:\s*"level-critical"/);
  assert.match(ui, /High:\s*"level-high"/);
});

test('responsive layout safeguards are present without a theme toggle', () => {
  assert.match(css, /@media\s*\(max-width:\s*760px\)/);
  assert.match(css, /overflow-x:\s*hidden/);
  assert.doesNotMatch(ui, /theme-toggle|dark-mode-toggle|light-mode-toggle/i);
});

test('legacy light and blue palette values are absent from the active stylesheet', () => {
  const legacyHex = [
    '101827', '1B2940', '2563EB', '1D4ED8', '06B6D4', 'F59E0B', 'DC2626',
    '94A3B8', 'EEF1F5', 'F0F3F7', 'F5F8FC', 'E9F0FA', 'F8FAFC', 'EFF6FF',
    '3B82F6', '60A5FA',
  ];
  for (const hex of legacyHex) {
    const oldColor = `#${hex}`;
    assert.equal(css.toLowerCase().includes(oldColor.toLowerCase()), false, `legacy color remains: ${oldColor}`);
  }
  assert.match(css, /--card:\s*#1C3045/i);
  assert.match(css, /--sidebar:\s*#1C3045/i);
});

test('all nine dashboard modules share the single global stylesheet', async () => {
  const app = await readFile(resolve(here, '../src/App.jsx'), 'utf8');
  const entry = await readFile(resolve(here, '../src/main.jsx'), 'utf8');
  for (const moduleName of ['LiveOverview', 'DatasetAnalysis', 'RealTimeMonitoring', 'AgentsPage', 'AlertsPage', 'InvestigationsPage', 'CloudPage', 'ModelPerformance', 'SettingsPage']) {
    assert.match(app, new RegExp(`import ${moduleName} from`), `missing module import ${moduleName}`);
  }
  assert.match(entry, /import\s+"\.\/styles\.css"/);
});
