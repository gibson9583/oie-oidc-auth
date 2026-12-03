import assert from 'node:assert/strict';
import test from 'node:test';
import { policyBoolean } from '../web/policy-boolean.js';

test('maps stored and pinned booleans to the value of the matching option', () => {
    for (const value of [' true ', 'YES', 'on', '1', true]) {
        assert.equal(policyBoolean(value), 'true');
    }
    for (const value of [' FALSE ', 'no', 'OFF', '0', false]) {
        assert.equal(policyBoolean(value), 'false');
    }
    for (const value of ['', 'of', null]) {
        assert.equal(policyBoolean(value), '');
    }
});
