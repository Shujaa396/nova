# Add your first NOVA detection rule

This walkthrough shows how the bundled YARA-X rules are organised and how to test a rule with harmless, synthetic text. It is a learning example, not a claim that the marker represents a real threat.

## 1. Clone the repository and install dependencies

Use a supported Node.js version (the CI workflow tests Node.js 22 and 24).

```bash
git clone https://github.com/mouadhhhallem/nova.git
cd nova
npm install
```

No threat-intelligence API keys are needed for the local test suite. Tests use local fixtures and mocked provider responses.

## 2. Find the rule engine, rules, and tests

The relevant files are:

- `server/rules/nova.yar` — the YARA-X rules loaded by NOVA.
- `server/src/scanners/yara.js` — initialises the YARA-X WebAssembly engine, compiles the rules, and returns match metadata.
- `server/test/file.test.js` — tests the file scanner and confirms that the bundled rules load and match expected content.
- `server/test-support/fixtures.js` — shared synthetic test fixtures.

Read a few existing rules and the related tests before editing. Keep the rule's purpose, metadata, and expected result consistent with the current conventions.

## 3. Understand an existing rule

For example, `Nova_EICAR_Test_File` in `server/rules/nova.yar` is a deliberately recognisable antivirus test-string rule. It has:

- a unique rule identifier;
- metadata describing the match, severity, author, and category;
- a string to look for; and
- a condition that states when the rule matches.

NOVA compiles the rules during scanner initialisation. A syntax or compilation error can make the YARA-X ruleset unavailable, so always run the tests after editing it.

## 4. Add a small synthetic rule

For learning purposes, imagine adding this exact marker to the end of `server/rules/nova.yar`:

```yara
rule Nova_Demo_Training_Marker : training
{
    meta:
        description = "Synthetic marker used to demonstrate a deterministic rule"
        severity = "low"
        author = "NOVA contributor"
        category = "training"
    strings:
        $marker = "NOVA-DEMO-MARKER-ONLY-2026"
    condition:
        $marker
}
```

This rule matches only the exact fictional marker. It is not a malware signature and must not be presented as one. In a real contribution, explain why the chosen indicator is meaningful, keep it as narrow as possible, and discuss likely benign matches. Do not add broad words or ordinary phrases that could create false positives.

YARA-X rules are static pattern matching: NOVA does not execute the scanned content.

## 5. Add a positive and a benign non-match test

In `server/test/file.test.js`, the test can call the existing `scanWithYara` function directly. Add the import:

```js
import { scanWithYara } from '../src/scanners/yara.js'
```

Then add a test like this:

```js
test('the demo rule matches its synthetic marker but not ordinary text', async () => {
  const matching = await scanWithYara(
    Buffer.from('NOVA-DEMO-MARKER-ONLY-2026', 'utf8'),
  )

  assert.equal(matching.available, true, matching.error || 'YARA unavailable')
  assert.ok(
    matching.matches.some((match) => match.rule === 'Nova_Demo_Training_Marker'),
  )

  const benign = await scanWithYara(
    Buffer.from('Ordinary meeting notes for Monday.', 'utf8'),
  )

  assert.equal(benign.available, true, benign.error || 'YARA unavailable')
  assert.ok(
    !benign.matches.some((match) => match.rule === 'Nova_Demo_Training_Marker'),
  )
})
```

The first assertion proves the intended synthetic match. The second protects against matching an ordinary benign phrase. Keep both sides of this test when adapting the example to a real, narrowly scoped rule.

## 6. Run the checks

Run the focused file-scanner tests while iterating:

```bash
node --test --test-timeout 180000 server/test/file.test.js
```

Then run the full test suite and frontend build before opening a pull request:

```bash
npm test
npm run build
```

The project scripts are defined in `package.json`. The full tests use synthetic fixtures and mocked reputation providers; they do not require live malicious URLs, malware samples, or API keys.

## 7. Open a focused pull request

1. Create a branch for one change.
2. Keep the rule and its tests focused on the same behaviour.
3. Describe the exact condition that triggers the rule and why it is sufficiently specific.
4. Include the positive match and benign non-match test results.
5. State known limitations and plausible false positives.
6. Link the issue and explain what you ran.

Never commit real malware, live phishing destinations, private messages, credentials, or personal data. Do not execute submitted content. A clean scan is not proof that a file is safe.
