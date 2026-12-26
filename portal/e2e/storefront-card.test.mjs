// The storefront card helpers in the buyer's language (PR #983).
// Run: node --test e2e/storefront-card.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const compile = f => ts.transpileModule(readFileSync(new URL(f, import.meta.url), 'utf8'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
const url = js => `data:text/javascript;base64,${Buffer.from(js).toString('base64')}`
const swap = (js, name, to) => js.replace(new RegExp(`(['"])\\./${name}\\1`, 'g'), JSON.stringify(to))
const more = url(compile('../src/lib/storefront/i18n-more.ts').replace(/^import .*'\.\/i18n'.*$/m, ''))
const I = await import(url(swap(compile('../src/lib/storefront/i18n.ts'), 'i18n-more', more)))
const C = await import(url(compile('../src/lib/storefront/card.ts').replace(/(['"])react\1/, JSON.stringify(import.meta.resolve('react')))))

const products = [
  { id: 'a', specs: { organic: true, origin: 'CH' } },
  { id: 'b', specs: { organic: false, origin: 'FR' } },
  { id: 'c', specs: { organic: true, origin: 'CH' } },
]

test('a picked boolean filter keeps matching when the buyer changes language', () => {
  const [organic] = C.buildFacets(products).filter(f => f.key === 'organic')
  assert.deepEqual(organic.values, [C.FACET_FALSE, C.FACET_TRUE])   // language-neutral values
  const picked = [C.FACET_TRUE]                               // picked while reading English
  for (const lang of I.UI_LOCALES) {                          // ... and still the same products in every language
    const t = I.dict(lang)
    const shown = products.filter(p => C.productFacetValues(p, 'organic').some(v => picked.includes(v)))
    assert.deepEqual(shown.map(p => p.id), ['a', 'c'], lang)
    assert.equal(C.facetLabel(t, C.FACET_TRUE), t.yes, lang)   // only the label is translated
    assert.equal(C.facetLabel(t, 'Yes'), 'Yes', lang)          // a seller's own "Yes" stays as written
    assert.equal(C.facetLabel(t, 'CH'), 'CH', lang)            // a seller's value is shown as written
  }
  assert.equal(C.facetLabel(I.dict('de'), C.FACET_FALSE), 'Nein')
  assert.deepEqual(C.productFacetValues({ id: 'x', specs: { organic: C.FACET_TRUE } }, 'organic'), [])   // no seller text poses as a boolean
})

test('a seller\'s "Yes" joins the boolean option in a boolean spec and stays text elsewhere', () => {
  const mixed = [
    { id: 'a', specs: { organic: true, finish: 'Yes' } },
    { id: 'b', specs: { organic: ' yes ', finish: 'No' } },
    { id: 'c', specs: { organic: false, finish: 'Matte' } },
  ]
  const facets = Object.fromEntries(C.buildFacets(mixed).map(f => [f.key, f]))
  assert.deepEqual(facets.organic.values, [C.FACET_FALSE, C.FACET_TRUE])   // one "Yes", not two
  assert.equal(facets.organic.boolean, true)
  const shown = mixed.filter(p => C.productFacetValues(p, 'organic', true).includes(C.FACET_TRUE))
  assert.deepEqual(shown.map(p => p.id), ['a', 'b'])
  assert.deepEqual(facets.finish.values, ['Matte', 'No', 'Yes'])           // no boolean here: seller text
  assert.equal(facets.finish.boolean, false)
  assert.equal(C.facetLabel(I.dict('ru'), 'Yes'), 'Yes')
})

test('spec tables read booleans in the buyer\'s words', () => {
  assert.equal(C.specText(true, I.dict('ru')), '\u0414\u0430')
  assert.equal(C.specText([true, false], I.dict('ja')), '\u306f\u3044, \u3044\u3044\u3048')
  assert.equal(C.specText(true), 'Yes')
})

test('quick question chips are translated, unknown questions are shown as sent', () => {
  const de = I.dict('de')
  for (const [q, key] of Object.entries(C.QUICK_PROMPT_KEYS)) {
    assert.equal(I.dict('en')[key], q)                        // the English label is the question the agent is asked
    assert.equal(C.quickPromptLabel(de, q), de[key])
  }
  assert.equal(C.quickPromptLabel(de, 'Custom question?'), 'Custom question?')
})

test('common selling units are translated, symbols and the seller\'s own words stay', () => {
  assert.equal(C.unitLabel(I.dict('fr'), 'piece'), 'pi\u00e8ce')
  assert.equal(C.unitLabel(I.dict('fr'), ' Piece '), 'pi\u00e8ce')
  assert.equal(C.unitLabel(I.dict('fr'), 'kg'), 'kg')
  assert.equal(C.unitLabel(I.dict('fr'), 'jar of 6'), 'jar of 6')
})
