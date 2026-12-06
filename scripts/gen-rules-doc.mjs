// Regenerates docs/rules.md from the built rule metadata.
import { writeFileSync } from 'node:fs';
import { allRules } from '../dist/index.js';
import { renderRuleCatalog } from '../dist/docs/rule-catalog.js';

writeFileSync(new URL('../docs/rules.md', import.meta.url), renderRuleCatalog(allRules()));
console.log(`docs/rules.md: ${allRules().length} rules`);
