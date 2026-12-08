import assert from 'node:assert/strict';
import test from 'node:test';
import { numberInputValue } from '../web/policy-number.js';

test('formats numeric settings for native inputs without rounding Java longs', () => {
    assert.equal(numberInputValue('  +75\n'), '75');
    assert.equal(numberInputValue('-00020'), '-20');
    assert.equal(numberInputValue('9223372036854775807'), '9223372036854775807');
    assert.equal(numberInputValue('-9223372036854775808'), '-9223372036854775808');
    assert.equal(numberInputValue('0'.repeat(400) + '75'), '75');
    assert.equal(numberInputValue(''), '');
});

test('leaves unusual numeric text available in its original spelling', () => {
    for (const raw of ['7 5', '7\n5', '+', '1e3', '１２', '\u00a075', '9'.repeat(400)]) {
        assert.equal(numberInputValue(raw), null);
    }
});
